"""Read memory bytes and capture metadata for MemDiver's inspection tools."""

import bisect
import logging
from pathlib import Path
from typing import TYPE_CHECKING, List, Optional, Tuple

from memdiver.core.dump_source import (
    ViewMode, distinct_views, find_all_in, supported_views,
)
from memdiver.core.needle import detect_needle_format, parse_needle
from memdiver.core.entropy import compute_entropy_profile, find_high_entropy_regions, shannon_entropy
from memdiver.core.service_errors import (
    CapabilityError,
    FileNotFoundServiceError,
    OffsetOutOfRangeError,
    UnsupportedFormatError,
)
from memdiver.core.strings import extract_strings
from memdiver.engine.consensus import MAX_CONSENSUS_WINDOW

from .key_material import key_material_kwargs, open_dump_source, open_msl_reader
from .session import ToolSession

if TYPE_CHECKING:  # annotations only; the *_result producers import it at runtime in-body
    from memdiver.core.service_result import ServiceResult

logger = logging.getLogger("memdiver.app.tools_inspect")

MAX_HEX_LENGTH = 4096
MAX_ENTROPY_SAMPLES = 200
#: Hard ceiling on sliding-window positions one entropy profile may compute.
#:
#: The valve that stops the entropy tab from monopolising the process. With the
#: default window/step, a 220 MB dump asks for ~13.75 MILLION window positions
#: in order to return `MAX_ENTROPY_SAMPLES` (200) of them -- minutes of GIL-held
#: CPU and a multi-GB transient list, in a single-process backend, on a request
#: no analyst explicitly made (the tab fires it on mount).
#:
#: The cap raises the effective STEP rather than truncating the read, so the
#: profile still spans the whole file and `overall_entropy` still describes all
#: of it. Only the resolution degrades, and only above ~4 MB of input (at the
#: default window=32/step=16) -- below that the requested step is used unchanged
#: and nothing about the existing behaviour moves. Chosen to leave the dumps an
#: analyst actually opens at full resolution while still cutting the 220 MB case
#: by ~52x; 262144 positions is over 1300x what the 200-point sample plots.
MAX_ENTROPY_PROFILE_POSITIONS = 1 << 18
MAX_STRING_RESULTS = 500
#: Hard ceiling on offsets collected by one byte-search scan.
#:
#: Not a page size -- `max_results` is that. This is the valve that stops a
#: one-byte needle over a huge dump from building a list of every match before
#: the page cap can apply. ~1M ints is ~40 MB, survivable; the searches an
#: analyst actually runs land orders of magnitude below it, so `count` remains
#: an exact total in every realistic case (`count_exact` says which).
MAX_SEARCH_SCAN_HITS = 1_000_000
# Bytes of read-back overlap between consecutive chunks, so strings that
# straddle a chunk boundary are still recovered by the next scan. The first
# TAIL_OVERLAP bytes of every non-initial chunk have already been scanned by
# the previous chunk, so matches landing inside that prefix are discarded as
# duplicates. 256 bytes comfortably exceeds any realistic printable run that
# an operator would reasonably want split across chunks.
TAIL_OVERLAP = 256


def _tag_status_error(reader_or_source) -> Optional[dict]:
    """Return a structured error if the source reports failed or missing decryption."""
    from memdiver.core.service_result import KeyStatus

    key = KeyStatus.from_source(reader_or_source)
    if not key.decrypted:
        return key.locked_error_dict()
    return None


# The 12 deprecated shims were relocated to memdiver.app.tools_inspect_legacy (P3.1)
# and are re-exported at the bottom of this module.


def _scan_window_for_strings(
    source,
    window_start: int,
    window_end: int,
    min_length: int,
    encoding: str,
    max_results: int,
    chunk_size: int,
) -> tuple[list[dict], Optional[int], bool]:
    """Scan overlapping chunks and return string matches, the next cursor, and the truncation flag."""
    results: List[dict] = []
    pos = window_start
    next_cursor: Optional[int] = None
    truncated = False

    while pos < window_end:
        read_len = min(chunk_size + TAIL_OVERLAP, window_end - pos)
        buf = source.read_range(pos, read_len)
        if not buf:
            break

        is_first_chunk = (pos == window_start)
        matches = extract_strings(buf, min_length=min_length, encoding=encoding)
        stopped_early, next_cursor = _collect_chunk_matches(
            matches, pos, is_first_chunk, results, max_results,
        )
        if stopped_early:
            truncated = True
            break

        pos += chunk_size

    return results, next_cursor, truncated


def _collect_chunk_matches(
    matches,
    pos: int,
    is_first_chunk: bool,
    results: List[dict],
    max_results: int,
) -> tuple[bool, Optional[int]]:
    """Append new matches and return a resume offset when the result limit is reached."""
    for m in matches:
        if not is_first_chunk and m.offset < TAIL_OVERLAP:
            continue  # already reported by the previous chunk's tail overlap
        absolute_offset = pos + m.offset
        results.append({
            "offset": absolute_offset,
            "value": m.value,
            "encoding": m.encoding,
            "length": m.length,
        })
        if len(results) >= max_results:
            return True, absolute_offset + m.length
    return False, None


def _format_hex_lines(data: bytes, base_offset: int = 0) -> List[str]:
    """Format bytes as traditional hex dump lines (16 bytes per line)."""
    lines = []
    for i in range(0, len(data), 16):
        chunk = data[i:i + 16]
        addr = f"{base_offset + i:08x}"
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{addr}  {hex_part:<48s}  |{ascii_part}|")
    return lines


# ---------------------------------------------------------------------------
# ServiceResult producers (step 2a — purely additive)
#
# Each ``<publicname>_result`` mirrors its sibling above MINUS the
# ``report_key_status`` guard: the read/collect is ALWAYS performed, the SAME
# success payload dict is built, and the encrypted/locked state is carried in
# the ``status`` block rather than replacing the payload with an error dict.
# Hard errors (missing file, wrong format, out-of-range offset, invalid
# pattern) are RAISED as transport-agnostic ``CapabilityError`` subclasses.
# ---------------------------------------------------------------------------


def _view_is_keyed(view=None) -> bool:
    """Apply the key status check to the VAS view and requests that omit the view."""
    return view is None or view == "vas"


def _view_locked(src, view=None) -> bool:
    """Return true if this keyed view reports that decryption failed or needs a key."""
    if not _view_is_keyed(view):
        return False
    from memdiver.core.service_result import KeyStatus

    return not KeyStatus.from_source(src).decrypted


def _finalize_inspect(payload: dict, src, *, view=None) -> "ServiceResult":
    """Attach key status to the payload and mark locked keyed views as unresolved."""
    from memdiver.core.service_result import (
        KeyStatus,
        Resolution,
        ServiceResult,
        StatusBlock,
    )

    key = KeyStatus.from_source(src) if _view_is_keyed(view) else KeyStatus()
    res = Resolution.UNRESOLVED if not key.decrypted else Resolution.OK
    return ServiceResult(payload=payload, status=StatusBlock(resolution=res, key=key))


def _require_msl_path(path_str: str) -> Path:
    """Require an existing file with the ``.msl`` suffix."""
    path = Path(path_str)
    if not path.is_file():
        raise FileNotFoundServiceError(f"File not found: {path_str}")
    if path.suffix != ".msl":
        raise UnsupportedFormatError(f"Not an MSL file: {path_str}")
    return path


def _require_supported_view(source: object, view: str) -> None:
    """Raise an unsupported-format error with the source's available views."""
    available = supported_views(source)
    if view in available:
        return
    format_name = getattr(source, "format_name", "unknown")
    raise UnsupportedFormatError(
        f"view {view!r} is not available for {format_name} dumps",
        details={
            "view": view,
            "format": format_name,
            "supported_views": list(available),
        },
    )


def _checked_region_filter(region_filter: Optional[str]) -> Optional[str]:
    """Normalise a view filter, turning an unknown name into INVALID_INPUT."""
    from memdiver.core.region_view_filter import region_filter_note
    from memdiver.core.service_errors import ErrorCategory

    try:
        return region_filter_note(region_filter)
    except ValueError as exc:
        raise CapabilityError(
            f"Invalid region filter: {exc}", category=ErrorCategory.INVALID_INPUT,
        ) from exc


def read_hex_result(
    session: ToolSession,
    dump_path: str,
    offset: int = 0,
    length: int = 256,
    view: ViewMode = "raw",
    key_file: Optional[str] = None,
    passphrase: Optional[str] = None,
    kem_key_file: Optional[str] = None,
    region_filter: Optional[str] = None,
) -> "ServiceResult":
    """Read a bounded byte range and return formatted hex lines.

    Use ``region_filter`` to read from the MSL projection of a filtered
    consensus. Give the offset in the selected view.
    """
    length = min(length, MAX_HEX_LENGTH)
    km = key_material_kwargs(key_file, passphrase, kem_key_file)
    region_filter = _checked_region_filter(region_filter)
    try:
        with open_dump_source(dump_path, km, region_filter=region_filter) as source:
            # BEFORE size_for(): that call raises a bare ValueError for a view
            # the source cannot serve, which is the 500 this guard replaces.
            _require_supported_view(source, view)
            file_size = source.size_for(view)
            format_name = source.format_name
            # Surface a locked/undecryptable keyed view before the offset-bounds
            # check (see _view_locked): matches the legacy tag-status-first order.
            if not _view_locked(source, view) and (offset < 0 or offset > file_size):
                raise OffsetOutOfRangeError(
                    "offset out of range",
                    details={
                        "offset": offset,
                        "file_size": file_size,
                        "view": view,
                        "format": format_name,
                    },
                )
            data = source.read_range(offset, length, view=view)
            payload = {
                "hex_lines": _format_hex_lines(data, offset),
                "offset": offset,
                "length": len(data),
                "file_size": file_size,
                "format": format_name,
                "view": view,
            }
            return _finalize_inspect(payload, source, view=view)
    except FileNotFoundError:
        raise FileNotFoundServiceError(f"File not found: {dump_path}")


def read_hex_raw_result(
    session: ToolSession,
    dump_path: str,
    offset: int = 0,
    length: int = 8192,
    view: ViewMode = "raw",
    key_file: Optional[str] = None,
    passphrase: Optional[str] = None,
    kem_key_file: Optional[str] = None,
    region_filter: Optional[str] = None,
) -> "ServiceResult":
    """Read a bounded range as base64 and report the source's distinct byte views."""
    import base64

    length = min(length, MAX_CONSENSUS_WINDOW)  # one shared 16 KiB window cap
    km = key_material_kwargs(key_file, passphrase, kem_key_file)
    region_filter = _checked_region_filter(region_filter)
    try:
        with open_dump_source(dump_path, km, region_filter=region_filter) as source:
            # BEFORE size_for(): that call raises a bare ValueError for a view
            # the source cannot serve, which is the 500 this guard replaces.
            _require_supported_view(source, view)
            file_size = source.size_for(view)
            format_name = source.format_name
            # Surface a locked/undecryptable keyed view before the offset-bounds
            # check (see _view_locked): matches the legacy tag-status-first order.
            if not _view_locked(source, view) and (offset < 0 or offset > file_size):
                raise OffsetOutOfRangeError(
                    "offset out of range",
                    details={
                        "offset": offset,
                        "file_size": file_size,
                        "view": view,
                        "format": format_name,
                    },
                )
            actual_length = max(0, min(length, file_size - offset))
            data = source.read_range(offset, actual_length, view=view)
            payload = {
                "offset": offset,
                "length": len(data),
                "file_size": file_size,
                "format": format_name,
                "view": view,
                # The views that show different bytes, so the SPA offers a
                # view switch from what the backend detected, not from the
                # file extension (a gcore core has raw + vas; a flat dump one).
                "distinct_views": list(distinct_views(source)),
                "bytes": base64.b64encode(data).decode("ascii"),
            }
            return _finalize_inspect(payload, source, view=view)
    except FileNotFoundError:
        raise FileNotFoundServiceError(f"File not found: {dump_path}")


def resolve_va_result(
    session: ToolSession,
    dump_path: str,
    va: int,
    key_file: Optional[str] = None,
    passphrase: Optional[str] = None,
    kem_key_file: Optional[str] = None,
) -> "ServiceResult":
    """Translate an MSL virtual address to file and VAS offsets and identify its containing module or region."""
    km = key_material_kwargs(key_file, passphrase, kem_key_file)
    try:
        with open_dump_source(dump_path, km) as source:
            if source.format_name != "msl":
                raise UnsupportedFormatError("VA translation requires an MSL dump")
            file_offset = source.va_to_file_offset(va)
            vas_offset = source.va_to_vas_offset(va)

            module_path = None
            region_base = None
            reader = source.get_reader()
            for m in reader.collect_modules():
                if m.base_addr <= va < m.base_addr + m.module_size:
                    module_path = m.path
                    region_base = m.base_addr
                    break
            if region_base is None:
                for r in reader.collect_regions():
                    if r.base_addr <= va < r.base_addr + r.region_size:
                        region_base = r.base_addr
                        break
            payload = {
                "va": va,
                "file_offset": file_offset,
                "vas_offset": vas_offset,
                "module_path": module_path,
                "region_base": region_base,
            }
            return _finalize_inspect(payload, source, view=None)
    except FileNotFoundError:
        raise FileNotFoundServiceError(f"File not found: {dump_path}")


def search_bytes_result(
    session: ToolSession,
    dump_path: str,
    pattern_hex: str,
    view: ViewMode = "raw",
    max_results: int = 500,
    cursor: int = 0,
    key_file: Optional[str] = None,
    passphrase: Optional[str] = None,
    kem_key_file: Optional[str] = None,
    pattern_format: str = "hex",
) -> "ServiceResult":
    """Search the selected byte view and return a page of match offsets.

    The default pattern format is hex. Set ``pattern_format="auto"``
    to detect the format from the input. The response identifies the
    resolved bytes and format. If the scan reaches its match cap, the
    reported count is a lower bound. The cursor indexes the matches.
    """
    # Resolve BEFORE parsing so the payload can echo the format that was
    # actually used. Echoing "auto" back would tell the caller only what they
    # asked, not what they got -- and "what did this actually search for?" is
    # the whole question a multi-format box has to keep answering.
    resolved_format = (
        detect_needle_format(pattern_hex)
        if pattern_format == "auto" else pattern_format
    )
    needle = parse_needle(pattern_hex, resolved_format)

    km = key_material_kwargs(key_file, passphrase, kem_key_file)
    try:
        with open_dump_source(dump_path, km) as source:
            # BEFORE size_for(): that call raises a bare ValueError for a view
            # the source cannot serve, which is the 500 this guard replaces.
            _require_supported_view(source, view)
            file_size = source.size_for(view)
            # Bounded so a SHORT needle cannot OOM the process. The page cap
            # has always been applied by slicing a list that was already fully
            # materialised, which is fine for a 32-byte key and fatal for a
            # one-byte pattern over a multi-gigabyte dump (hundreds of millions
            # of Python ints). The valve is deliberately far above any real
            # query, so `count` stays an exact total for every sane search and
            # only a pathological one is reported as a lower bound.
            offsets = find_all_in(
                source, needle, view=view, limit=MAX_SEARCH_SCAN_HITS)
            count_exact = len(offsets) < MAX_SEARCH_SCAN_HITS
            page = offsets[cursor:cursor + max_results]
            truncated = len(offsets) > cursor + max_results
            next_cursor = cursor + max_results if truncated else 0
            payload = {
                # The RESOLVED bytes, whatever spelling arrived. For a text or
                # base64 needle this is the only place the caller can see what
                # was actually searched for.
                "pattern_hex": needle.hex(),
                "pattern_format": resolved_format,
                "pattern_format_requested": pattern_format,
                "pattern_len": len(needle),
                "offsets": page,
                # A LOWER BOUND when `count_exact` is false: the scan stopped
                # at the valve, so saying "N hits" flatly would be a claim the
                # search never checked.
                "count": len(offsets),
                "count_exact": count_exact,
                "truncated": truncated,
                "next_cursor": next_cursor,
                "view": view,
                "file_size": file_size,
            }
            return _finalize_inspect(payload, source, view=view)
    except FileNotFoundError:
        raise FileNotFoundServiceError(f"File not found: {dump_path}")


def session_info_result(
    session: ToolSession,
    msl_path: str,
    key_file: Optional[str] = None,
    passphrase: Optional[str] = None,
    kem_key_file: Optional[str] = None,
) -> "ServiceResult":
    """Return the MSL session metadata, capture counts, coverage, and import provenance."""
    _require_msl_path(msl_path)

    from memdiver.msl.session_extract import extract_session_report

    km = key_material_kwargs(key_file, passphrase, kem_key_file)
    with open_msl_reader(msl_path, km) as reader:
        report = extract_session_report(reader)
        total_pages = sum(r.num_pages for r in reader.collect_regions())
        coverage = (
            report.captured_page_count / total_pages if total_pages else 0.0
        )
        payload = {
            "dump_uuid": str(report.dump_uuid),
            "pid": report.pid,
            "os_type": report.os_type,
            "arch_type": report.arch_type,
            "timestamp_iso": report.timestamp_iso,
            "exe_path": (
                report.process_identity.exe_path
                if report.process_identity else None
            ),
            "modules": [
                {"path": m.path, "base_addr": m.base_addr, "size": m.module_size}
                for m in report.modules
            ],
            "region_count": report.region_count,
            "total_region_size": report.total_region_size,
            "captured_page_count": report.captured_page_count,
            "key_hint_count": report.key_hint_count,
            "key_hints_by_type": dict(report.key_hints_by_type),
            "vas_entries": [
                {"base_addr": e.base_addr, "size": e.region_size, "type": e.region_type}
                for e in report.vas_entries
            ],
            "vas_coverage": dict(report.vas_coverage),
            "string_count": report.string_count,
            "total_pages": total_pages,
            "coverage": coverage,
            "import_provenance": [
                _provenance_record(p) for p in reader.collect_import_provenance()
            ],
        }
        return _finalize_inspect(payload, reader, view=None)


class _CapturedIntervals:
    """Sorted, merged [start, end) intervals of the captured MEMORY_REGIONs."""

    def __init__(self, intervals: List[Tuple[int, int]]):
        self._starts = [start for start, _ in intervals]
        self._ends = [end for _, end in intervals]

    @classmethod
    def from_reader(cls, reader) -> Optional["_CapturedIntervals"]:
        """Build from region headers; None when no region is readable."""
        spans = sorted(
            (r.base_addr, r.base_addr + r.region_size)
            for r in reader.iter_region_headers()
        )
        if not spans:
            return None
        merged: List[Tuple[int, int]] = []
        for start, end in spans:
            if merged and start <= merged[-1][1]:
                merged[-1] = (merged[-1][0], max(merged[-1][1], end))
            else:
                merged.append((start, end))
        return cls(merged)

    def overlaps(self, base: int, size: int) -> bool:
        """Return true when [base, base+size) intersects any captured interval."""
        idx = bisect.bisect_right(self._starts, base) - 1
        if idx >= 0 and self._ends[idx] > base:
            return True
        nxt = idx + 1
        return nxt < len(self._starts) and self._starts[nxt] < base + size


def vas_regions_result(
    session: ToolSession,
    msl_path: str,
    *,
    key_file: Optional[str] = None,
    passphrase: Optional[str] = None,
    kem_key_file: Optional[str] = None,
) -> "ServiceResult":
    """Read the entries of the effective MSL virtual address map.

    Use the last VAS map in file order. Count and sum the ranges in
    that map. When captured memory-region headers are available,
    set ``captured`` for each range that overlaps a region header.
    This flag records range overlap. Use page states to check which
    pages have captured bytes.
    """
    _require_msl_path(msl_path)

    from collections import Counter

    from memdiver.msl.enums import RegionType
    from memdiver.msl.session_extract import _safe_enum_name

    km = key_material_kwargs(key_file, passphrase, kem_key_file)
    with open_msl_reader(msl_path, km) as reader:
        vas_map = reader.effective_vas_map()
        entries = vas_map.entries if vas_map is not None else []
        captured_index = _CapturedIntervals.from_reader(reader)
        vas_entries = []
        for e in entries:
            row = {
                "base_addr": e.base_addr,
                "region_size": e.region_size,
                "region_type": e.region_type,
                "protection": e.protection,
                "mapped_path": e.mapped_path,
            }
            if captured_index is not None:
                row["captured"] = captured_index.overlaps(
                    e.base_addr, e.region_size)
            vas_entries.append(row)
        payload = {
            "vas_entries": vas_entries,
            "region_count": len(entries),
            "total_region_size": sum(e.region_size for e in entries),
            "vas_coverage": dict(Counter(
                _safe_enum_name(RegionType, e.region_type) for e in entries
            )),
        }
        return _finalize_inspect(payload, reader, view=None)


def page_states_result(
    session: ToolSession,
    msl_path: str,
    key_file: Optional[str] = None,
    passphrase: Optional[str] = None,
    kem_key_file: Optional[str] = None,
    view: str = "va",
) -> "ServiceResult":
    """Report page-state runs and packed offsets for captured pages.

    For MSL, build the same table for the VA and VAS views. For a
    process or kernel image view, use its run table. Request ``vas``
    when the source does not offer ``va``. A consumer of virtual
    addresses above 2^53 must parse the response losslessly.
    """
    if view not in ("va", "vas"):
        raise UnsupportedFormatError(f"page states describe the 'va' or 'vas' view, not {view!r}")
    if Path(msl_path).suffix == IMAGE_VIEW_SUFFIX:
        return _image_page_states_result(
            msl_path, key_material_kwargs(key_file, passphrase, kem_key_file), view)
    _require_msl_path(msl_path)

    from memdiver.msl.enums import PageState
    from memdiver.msl.page_map import _states_to_intervals

    km = key_material_kwargs(key_file, passphrase, kem_key_file)
    with open_msl_reader(msl_path, km) as reader:
        regions = reader.collect_regions()
        regions.sort(key=lambda r: r.base_addr)

        vas_offset = 0
        total_pages = 0
        captured_pages = 0
        out_regions: List[dict] = []
        for region in regions:
            intervals = region.page_intervals or _states_to_intervals(
                region.page_states
            )
            entries: List[dict] = []
            for iv in intervals:
                if iv.state == PageState.CAPTURED:
                    state_name = "CAPTURED"
                elif iv.state == PageState.UNMAPPED:
                    state_name = "UNMAPPED"
                elif iv.state == PageState.NOT_RESIDENT:
                    state_name = "NOT_RESIDENT"
                else:  # FAILED
                    state_name = "FAILED"
                entry = {
                    "va": region.base_addr + iv.start_page * region.page_size,
                    "length": iv.count * region.page_size,
                    "state": state_name,
                    "page_count": iv.count,
                }
                if iv.state == PageState.CAPTURED:
                    entry["vas_offset"] = vas_offset
                    vas_offset += iv.count * region.page_size
                    captured_pages += iv.count
                total_pages += iv.count
                entries.append(entry)
            out_regions.append({
                "base_addr": region.base_addr,
                "region_size": region.region_size,
                "page_size": region.page_size,
                "intervals": entries,
            })

        payload = {
            "regions": out_regions,
            "total_pages": total_pages,
            "captured_pages": captured_pages,
            "coverage": captured_pages / total_pages if total_pages else 0.0,
            "vas_size": vas_offset,
        }
        return _finalize_inspect(payload, reader, view=None)


IMAGE_VIEW_SUFFIX = ".mdview"


def _image_page_states_result(path_str: str, km: dict, view: str = "va") -> "ServiceResult":
    """Page states of an image view, from its run table (``view``: see the caller)."""
    from memdiver.app.page_state_runs import image_page_states_payload

    if not Path(path_str).is_file():
        raise FileNotFoundServiceError(f"File not found: {path_str}")
    with open_dump_source(path_str, km) as source:
        if getattr(source, "format_name", "") != "image_view":
            raise UnsupportedFormatError(f"Not an image view: {path_str}")
        # A view whose addresses a browser cannot hold exactly offers no "va".
        _require_supported_view(source, view)
        payload = image_page_states_payload(source.layer_runs())
        return _finalize_inspect(payload, source, view=None)


def processes_result(
    session: ToolSession,
    msl_path: str,
    key_file: Optional[str] = None,
    passphrase: Optional[str] = None,
    kem_key_file: Optional[str] = None,
) -> "ServiceResult":
    """List the entries from the MSL process tables."""
    _require_msl_path(msl_path)

    km = key_material_kwargs(key_file, passphrase, kem_key_file)
    with open_msl_reader(msl_path, km) as reader:
        tables = reader.collect_processes()
        processes: List[dict] = []
        for table in tables:
            for e in table.entries:
                processes.append({
                    "pid": e.pid,
                    "ppid": e.ppid,
                    "uid": e.uid,
                    "is_target": e.is_target,
                    "start_time_ns": e.start_time_ns,
                    "rss": e.rss,
                    "exe_name": e.exe_name,
                    "cmd_line": e.cmd_line,
                    "user": e.user,
                })
        return _finalize_inspect({"processes": processes}, reader, view=None)


def modules_result(
    session: ToolSession,
    msl_path: str,
    key_file: Optional[str] = None,
    passphrase: Optional[str] = None,
    kem_key_file: Optional[str] = None,
) -> "ServiceResult":
    """List the captured MSL modules with their addresses, sizes, and versions."""
    _require_msl_path(msl_path)

    km = key_material_kwargs(key_file, passphrase, kem_key_file)
    with open_msl_reader(msl_path, km) as reader:
        collected = reader.collect_modules()
        modules = [
            {
                "path": m.path,
                "base_addr": m.base_addr,
                "size": m.module_size,
                "version": m.version,
            }
            for m in collected
        ]
        return _finalize_inspect({"modules": modules}, reader, view=None)


def handles_result(
    session: ToolSession,
    msl_path: str,
    key_file: Optional[str] = None,
    passphrase: Optional[str] = None,
    kem_key_file: Optional[str] = None,
) -> "ServiceResult":
    """List MSL handle entries, including a readable name for each handle type."""
    _require_msl_path(msl_path)

    from memdiver.msl.enums import HandleType

    def handle_type_name(value: int) -> str:
        try:
            return HandleType(value).name.capitalize()
        except ValueError:
            return "Unknown"

    km = key_material_kwargs(key_file, passphrase, kem_key_file)
    with open_msl_reader(msl_path, km) as reader:
        tables = reader.collect_handles()
        handles: List[dict] = []
        for table in tables:
            for e in table.entries:
                handles.append({
                    "pid": e.pid,
                    "fd": e.fd,
                    "handle_type": e.handle_type,
                    "handle_type_name": handle_type_name(e.handle_type),
                    "path": e.path,
                })
        return _finalize_inspect({"handles": handles}, reader, view=None)


def connections_result(
    session: ToolSession,
    msl_path: str,
    key_file: Optional[str] = None,
    passphrase: Optional[str] = None,
    kem_key_file: Optional[str] = None,
) -> "ServiceResult":
    """ServiceResult producer listing CONNECTION_TABLE entries (spec §6.4, 0x0052)."""
    _require_msl_path(msl_path)

    import ipaddress

    def format_addr(family: int, raw: bytes) -> str:
        """Format an IPv4 or IPv6 address, or return the first 16 bytes as hex."""
        try:
            if family == 0x02:  # AF_INET
                return str(ipaddress.IPv4Address(bytes(raw[:4])))
            if family == 0x0A:  # AF_INET6
                return str(ipaddress.IPv6Address(bytes(raw[:16])))
        except (ValueError, ipaddress.AddressValueError):
            pass
        return raw[:16].hex()

    km = key_material_kwargs(key_file, passphrase, kem_key_file)
    with open_msl_reader(msl_path, km) as reader:
        tables = reader.collect_connections()
        connections: List[dict] = []
        for table in tables:
            for e in table.entries:
                connections.append({
                    "pid": e.pid,
                    "family": e.family,
                    "protocol": e.protocol,
                    "state": e.state,
                    "local_addr": format_addr(e.family, e.local_addr),
                    "local_port": e.local_port,
                    "remote_addr": format_addr(e.family, e.remote_addr),
                    "remote_port": e.remote_port,
                })
        return _finalize_inspect({"connections": connections}, reader, view=None)


def module_index_result(
    session: ToolSession,
    msl_path: str,
    key_file: Optional[str] = None,
    passphrase: Optional[str] = None,
    kem_key_file: Optional[str] = None,
) -> "ServiceResult":
    """ServiceResult producer listing MODULE_LIST_INDEX entries (spec §5.3, 0x0010)."""
    _require_msl_path(msl_path)

    km = key_material_kwargs(key_file, passphrase, kem_key_file)
    with open_msl_reader(msl_path, km) as reader:
        tables = reader.collect_module_list_index()
        entries: List[dict] = []
        for table in tables:
            for e in table.entries:
                entries.append({
                    "module_uuid": str(e.module_uuid),
                    "base_addr": e.base_addr,
                    "size": e.module_size,
                    "path": e.path,
                })
        return _finalize_inspect({"module_index": entries}, reader, view=None)


def _source_format_name(value: int, tool_name: str = "", note: str = "") -> str:
    """Effective (legacy-aware, see msl/source_format.py) format name."""
    from memdiver.msl.source_format import effective_source_format

    effective = effective_source_format(value, tool_name, note)
    return "UNKNOWN" if effective is None else effective.name


def _provenance_record(prov) -> dict:
    """One IMPORT_PROVENANCE block as JSON, with its note parsed."""
    from memdiver.msl.region_select import parse_provenance_note

    return {
        "source_format": prov.source_format,
        "source_format_name": _source_format_name(
            prov.source_format, prov.tool_name, prov.note),
        "tool_name": prov.tool_name,
        "import_time_ns": prov.import_time_ns,
        "orig_file_size": prov.orig_file_size,
        "source_hash": bytes(prov.source_hash).hex(),
        "note": prov.note,
        **parse_provenance_note(prov.note).to_dict(),
    }


def import_provenance_result(
    session: ToolSession,
    msl_path: str,
    key_file: Optional[str] = None,
    passphrase: Optional[str] = None,
    kem_key_file: Optional[str] = None,
) -> "ServiceResult":
    """Read the MSL import provenance records and parse their notes.

    Return an empty list for existing files with other suffixes.
    Raise a file-not-found error for a missing path.
    """
    from memdiver.core.service_result import ServiceResult

    path = Path(msl_path)
    if not path.is_file():
        raise FileNotFoundServiceError(f"File not found: {msl_path}")
    if path.suffix != ".msl":
        return ServiceResult.ok({"provenance": []})

    km = key_material_kwargs(key_file, passphrase, kem_key_file)
    with open_msl_reader(msl_path, km) as reader:
        records = [_provenance_record(p) for p in reader.collect_import_provenance()]
        return _finalize_inspect({"provenance": records}, reader, view=None)


def blocks_result(
    session: ToolSession,
    msl_path: str,
    key_file: Optional[str] = None,
    passphrase: Optional[str] = None,
    kem_key_file: Optional[str] = None,
) -> "ServiceResult":
    """List MSL blocks by category, preserving their file order within each category."""
    _require_msl_path(msl_path)

    from memdiver.msl.block_tree import group_blocks, list_blocks

    km = key_material_kwargs(key_file, passphrase, kem_key_file)
    with open_msl_reader(msl_path, km) as reader:
        groups = group_blocks(list_blocks(reader))
        block_groups: List[dict] = []
        for category, nodes in groups.items():
            block_groups.append({
                "category": category,
                "blocks": [
                    {
                        "label": n.type_name,
                        "block_type": n.type_code,
                        "offset": n.file_offset,
                        "size": n.payload_size,
                        "detail": n.block_uuid,
                    }
                    for n in nodes
                ],
            })
        return _finalize_inspect({"blocks": block_groups}, reader, view=None)


def _bounded_entropy_step(
    data_len: int, window: int, step: int, max_positions: int | None = None
) -> int:
    """Increase the step when necessary to cap the number of windows.

    Calculate positions across the full requested range. A caller can
    reduce the cap with ``max_positions``.
    """
    if step < 1:
        step = 1
    # A caller may ask for LESS work than the ceiling, never more: the cap is a
    # server-side guarantee, so a client cannot raise it by asking nicely.
    cap = MAX_ENTROPY_PROFILE_POSITIONS
    if max_positions is not None and 1 <= max_positions < cap:
        cap = max_positions
    positions = data_len - window + 1
    if positions <= 0:
        return step
    # Ceiling division: the number of positions an arithmetic walk by `step`
    # actually visits.
    visited = (positions + step - 1) // step
    if visited <= cap:
        return step
    return (positions + cap - 1) // cap


def _entropy_byte_view(source, view: Optional[ViewMode]):
    """Return the view name, size, and range reader for one consistent byte projection."""
    from memdiver.app.pipeline.analysis_buffer import (
        flat_view, flat_view_size, read_flat_range,
    )

    if view is None:
        return (flat_view(source) or "raw", flat_view_size(source),
                lambda offset, length: read_flat_range(source, offset, length))
    _require_supported_view(source, view)
    return (view, int(source.size_for(view)),
            lambda offset, length: source.read_range(offset, length, view=view))


def entropy_result(
    session: ToolSession,
    dump_path: str,
    offset: int = 0,
    length: int = 0,
    window: int = 32,
    step: int = 16,
    threshold: Optional[float] = None,
    max_positions: Optional[int] = None,
    key_file: Optional[str] = None,
    passphrase: Optional[str] = None,
    kem_key_file: Optional[str] = None,
    view: Optional[ViewMode] = None,
    buckets: Optional[int] = None,
    resolution: str = "auto",
) -> "ServiceResult":
    """Measure Shannon entropy in the selected byte view.

    Set ``length=0`` to profile the whole view. For a nonzero length,
    use ``offset`` as the range start. The default byte view is the
    source's flat projection. Use a window-aware threshold by
    omitting ``threshold``.

    Choose ``full`` for step-one windows and an entropy envelope,
    ``sampled`` for a bounded number of windows, or ``auto`` for
    size-based selection. Read the response's ``step`` for the
    effective spacing and ``view`` for the byte coordinates.
    """
    from memdiver.app import entropy_payload as ep

    _check_entropy_resolution(resolution)
    km = key_material_kwargs(key_file, passphrase, kem_key_file)
    try:
        with open_dump_source(dump_path, km) as source:
            view_name, file_size, read_view_range = _entropy_byte_view(source, view)
            # Reject an out-of-range offset with a clean error instead of letting
            # read_range silently return an empty/tail slice that yields odd stats.
            if offset < 0 or offset > file_size:
                raise OffsetOutOfRangeError(
                    "offset out of range",
                    details={"offset": offset, "file_size": file_size},
                )
            # The bytes profiled are the whole view (length == 0, which has
            # always ignored `offset`) or `[offset, offset + length)` of it.
            base = 0 if length == 0 else offset
            data_len = file_size - base
            if length > 0:
                data_len = min(length, data_len)
            threshold_info = ep.resolve_threshold(window, threshold)
            read = lambda rel, n: read_view_range(base + rel, n)  # noqa: E731
            if ep.wants_full_resolution(resolution, data_len):
                payload = ep.compute_full_payload(
                    read, data_len, window, threshold_info["threshold"], buckets)
            else:
                payload = _sampled_entropy_payload(
                    read, data_len, window, step, max_positions,
                    threshold_info["threshold"], buckets)
                payload["full_resolution_available"] = True
            payload.update(threshold_info)
            # What the profile was ACTUALLY computed at (`step`), so a caller is
            # never plotting at a resolution it cannot name; the byte view every
            # offset above is in (`view`).
            payload.setdefault("full_resolution_available", False)
            payload["window"] = window
            payload["view"] = view_name
            return _finalize_inspect(payload, source, view=view)
    except FileNotFoundError:
        raise FileNotFoundServiceError(f"File not found: {dump_path}")


def _check_entropy_resolution(resolution: str) -> None:
    """Refuse an unknown ``resolution`` as INVALID_INPUT."""
    from memdiver.app.entropy_payload import RESOLUTIONS
    from memdiver.core.service_errors import ErrorCategory

    if resolution not in RESOLUTIONS:
        raise CapabilityError(
            f"Invalid resolution {resolution!r}; expected one of {', '.join(RESOLUTIONS)}",
            category=ErrorCategory.INVALID_INPUT,
        )


def _sampled_entropy_payload(read, data_len: int, window: int, step: int,
                             max_positions: Optional[int], threshold: float,
                             buckets: Optional[int]) -> dict:
    """Calculate the sampled profile and entropy of the full requested range.

    Widen the step to cap the window count. Stream large ranges in
    slabs and read small ranges in one call.
    """
    from memdiver.app.entropy_payload import sampled_payload
    from memdiver.core.entropy import STREAM_SLAB_BYTES, stream_entropy_profile

    effective_step = _bounded_entropy_step(data_len, window, step, max_positions)
    if data_len <= STREAM_SLAB_BYTES:
        data = read(0, data_len)
        overall = shannon_entropy(data)
        profile = compute_entropy_profile(data, window=window, step=effective_step)
    else:
        overall, profile = stream_entropy_profile(
            read, data_len, window=window, step=effective_step)
    payload = sampled_payload(overall, profile, data_len, window, effective_step,
                              threshold, buckets)
    payload["step"] = effective_step
    return payload


def strings_result(
    session: ToolSession,
    dump_path: str,
    offset: int = 0,
    length: int = 0,
    min_length: int = 4,
    encoding: str = "ascii",
    max_results: int = 500,
    cursor: int = 0,
    chunk_size: int = 8 * 1024 * 1024,
    key_file: Optional[str] = None,
    passphrase: Optional[str] = None,
    kem_key_file: Optional[str] = None,
) -> "ServiceResult":
    """Scan a byte range for strings and return a page of matches with an optional resume cursor."""
    max_results = min(max_results, MAX_STRING_RESULTS)
    chunk_size = max(chunk_size, TAIL_OVERLAP + 1)

    km = key_material_kwargs(key_file, passphrase, kem_key_file)
    try:
        with open_dump_source(dump_path, km) as source:
            window_end = (offset + length) if length else source.size
            window_start = max(offset, cursor)
            results, next_cursor, truncated = _scan_window_for_strings(
                source, window_start, window_end,
                min_length, encoding, max_results, chunk_size,
            )
            payload = {
                "strings": results,
                "total_count": len(results) if not truncated else f">{max_results}",
                "truncated": truncated,
                "next_cursor": next_cursor,
                "window_end": window_end,
            }
            return _finalize_inspect(payload, source, view=None)
    except FileNotFoundError:
        raise FileNotFoundServiceError(f"File not found: {dump_path}")


def detect_format_result(
    session: ToolSession,
    dump_path: str,
    offset: int = 0,
    key_file: Optional[str] = None,
    passphrase: Optional[str] = None,
    kem_key_file: Optional[str] = None,
) -> "ServiceResult":
    """Check up to 64 KiB of raw container bytes at the requested offset for format signatures."""
    from memdiver.core.format_detect import detect_format_at_offset, suggest_formats

    km = key_material_kwargs(key_file, passphrase, kem_key_file)
    try:
        with open_dump_source(dump_path, km) as source:
            raw_size = (
                source.size_for("raw") if hasattr(source, "size_for")
                else source.size
            )
            if offset < 0 or offset > raw_size:
                raise OffsetOutOfRangeError(
                    "offset out of range",
                    details={"offset": offset, "file_size": raw_size},
                )
            length = min(65536, max(0, raw_size - offset))
            data = source.read_range(offset, length, view="raw")

            detected = detect_format_at_offset(data, 0)
            suggested = suggest_formats(data)
            payload = {
                "format": detected,
                "detected_format": detected,
                "suggested_formats": suggested,
                "offset": offset,
                "file_size": raw_size,
            }
            return _finalize_inspect(payload, source, view="raw")
    except FileNotFoundError:
        raise FileNotFoundServiceError(f"File not found: {dump_path}")


def analyze_region_result(
    session: ToolSession,
    dump_path: str,
    offset: int,
    window: int = 64,
    view: ViewMode = "raw",
    key_file: Optional[str] = None,
    passphrase: Optional[str] = None,
    kem_key_file: Optional[str] = None,
) -> "ServiceResult":
    """Report the byte, entropy, and strings near an offset.

    Read only the local window from the selected view. The region report
    uses offsets relative to that window for strings. The result leaves
    cross-run variance and matching secrets empty.
    """
    from memdiver.core.region_analysis import analyze_region

    km = key_material_kwargs(key_file, passphrase, kem_key_file)
    try:
        with open_dump_source(dump_path, km) as source:
            # BEFORE size_for(): that call raises a bare ValueError for a view
            # the source cannot serve, which is the 500 this guard replaces.
            _require_supported_view(source, view)
            file_size = source.size_for(view)
            if offset < 0 or offset >= file_size:
                raise OffsetOutOfRangeError(
                    "offset out of range",
                    details={"offset": offset, "file_size": file_size, "view": view},
                )
            # Read ONLY the neighbourhood window, not the whole dump: this is
            # the interactive per-offset investigate producer and dumps are
            # routinely multi-GB, so materialising all of VAS to inspect ~64
            # bytes was an O(dump size) peak allocation / OOM risk. analyze_region
            # (with variance/hits=None) only touches the window slice, the byte
            # at the offset, and len(data), so a bounded read with the offset
            # rebased into the slice yields a byte-identical RegionReport.
            half = window // 2
            win_start = max(0, offset - half)
            win_end = min(file_size, offset + half)
            data = source.read_range(win_start, win_end - win_start, view=view)
            report = analyze_region(data, offset - win_start, window=window)
            payload = {
                "offset": offset,
                "byte_value": report.byte_value,
                "entropy": round(report.entropy, 4),
                "entropy_level": report.entropy_level,
                "variance_at_offset": report.variance_at_offset,
                "variance_class": report.variance_class,
                "matching_secrets": [
                    {"secret_type": h.secret_type, "offset": h.offset, "length": h.length}
                    for h in report.matching_secrets
                ],
                "strings": [
                    {"offset": st.offset, "value": st.value,
                     "encoding": st.encoding, "length": st.length}
                    for st in report.strings
                ],
                "neighborhood_hex": report.neighborhood.hex(),
                "window": window,
                "view": view,
            }
            return _finalize_inspect(payload, source, view=view)
    except FileNotFoundError:
        raise FileNotFoundServiceError(f"File not found: {dump_path}")

# Re-export the relocated deprecated shims so every existing import path
# (memdiver.app.tools_inspect.<shim>, the mcp_server sys.modules alias,
# tests, and scripts/) keeps resolving unchanged. Placed at the very bottom
# so the shared constants/helpers the legacy module imports back are already
# defined, breaking the import cycle (legacy -> tools_inspect one-way edge).
from .tools_inspect_legacy import (  # noqa: E402,F401
    _extract_strings,
    _read_hex_raw,
    _resolve_va,
    detect_format,
    get_entropy,
    get_handles,
    get_modules,
    get_page_states,
    get_processes,
    get_session_info,
    read_hex,
    search_bytes,
)

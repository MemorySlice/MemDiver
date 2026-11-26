"""Extract printable strings from captured bytes and report their locations.

Search one captured run at a time. Report missing data, short reads,
and row truncation in the result. A long string can be clipped at a
read boundary. The value preview has its own truncation flag.
Indicators are derived from the stored preview.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from memdiver.app import scan_plan
from memdiver.core.service_errors import CapabilityError
from memdiver.core.service_result import ServiceResult

ENCODINGS: Tuple[str, ...] = ("ascii", "utf-8", "utf16le")
DEFAULT_ENCODINGS: Tuple[str, ...] = ("ascii", "utf16le")
DEFAULT_MIN_LEN = 4
#: Rows a scan returns before it stops and reports ``truncated``.
DEFAULT_LIMIT = 50_000
#: Characters of ``value`` kept per row.
MAX_VALUE_CHARS = 4096

ProgressFn = Callable[[float, str], None]


def _invalid(message: str, code: str) -> CapabilityError:
    return scan_plan.invalid(message, code)


# -- validation ------------------------------------------------------------------


def _check_view(source: Any, view: Optional[str]) -> str:
    return scan_plan.check_view(source, view, producer="strings", code_prefix="strings",
                                usable="available")


def _validated(encodings: Sequence[str], min_len: int, limit: int,
               region: Optional[Tuple[int, int]]) -> Tuple[str, ...]:
    names = tuple(dict.fromkeys(encodings))
    bad = [e for e in names if e not in ENCODINGS]
    if not names or bad:
        raise _invalid(f"unknown encoding(s): {bad or 'none given'}; "
                       f"choose from: {', '.join(ENCODINGS)}", "strings.bad_encoding")
    if min_len < 1:
        raise _invalid("min_len must be >= 1", "strings.bad_min_len")
    if limit < 1:
        raise _invalid("limit must be >= 1", "invalid_limit")
    if region is not None and (region[0] < 0 or region[1] < 1):
        raise _invalid("region must be (offset >= 0, length >= 1)", "strings.bad_range")
    return names


# -- extraction ------------------------------------------------------------------


@dataclass
class _Scan:
    rows: List[Dict[str, Any]] = field(default_factory=list)
    bytes_scanned: int = 0
    runs_scanned: int = 0
    short_reads: int = 0
    clipped: int = 0
    truncated: bool = False


def _matches(data: bytes, encodings: Sequence[str], min_len: int) -> list:
    from memdiver.core.strings import extract_strings, extract_utf16le_strings

    found: list = []
    for enc in encodings:
        found += (extract_utf16le_strings(data, min_len) if enc == "utf16le"
                  else extract_strings(data, min_len, enc))
    return sorted(found, key=lambda m: (m.offset, m.encoding))


def _ioc_fields(stored: str) -> Dict[str, Any]:
    """Match indicators in the stored value and report ambiguous OID-like addresses."""
    from memdiver.analysis.queries.strings import OID_LIKE, ioc_matches, oid_prefix_of

    matches = ioc_matches(stored)
    ipv4 = matches.get("ipv4", [])
    like = [(hit, prefix) for hit, prefix in ((h, oid_prefix_of(h)) for h in ipv4) if prefix]
    ambiguous = bool(ipv4) and len(like) == len(ipv4)
    return {"iocs": list(matches), "ambiguity": OID_LIKE if ambiguous else None,
            "oid_prefix": like[0][1] if ambiguous else None,
            "oid_like_values": [{"value": v, "oid_prefix": p} for v, p in like]}


def _row_of(plan: Any, seg: Any, window: int, match: Any, regions: Any) -> Dict[str, Any]:
    rel = window + match.offset
    addr = seg.addr + rel
    va = None if seg.va is None else seg.va + rel
    location = plan.location(addr)
    chars = len(match.value)
    wide = match.encoding == "utf16le"
    stored = match.value[:MAX_VALUE_CHARS]
    return {"addr": addr, "space": location.space.value, "location": location.to_dict(),
            "encoding": match.encoding, "length": chars,
            "byte_length": 2 * chars if wide else match.length,
            "value": stored, "value_truncated": len(match.value) > MAX_VALUE_CHARS,
            **_ioc_fields(stored),
            "va": va, "vas_offset": seg.vas + rel,
            "region": regions.at(va)}


def _window_rows(plan: Any, seg: Any, window: int, data: bytes, last: bool,
                 encodings: Sequence[str], min_len: int, regions: Any,
                 scan: _Scan) -> List[Dict[str, Any]]:
    rows = []
    for match in _matches(data, encodings, min_len):
        if not scan_plan.owns(match.offset, window, last):
            continue    # reported once, by the window that owns its start
        end = match.offset + match.length * (2 if match.encoding == "utf16le" else 1)
        scan.clipped += int(not last and end >= len(data))
        rows.append(_row_of(plan, seg, window, match, regions))
    return rows


def _scan_segment(plan: Any, seg: Any, encodings: Sequence[str], min_len: int,
                  regions: Any, limit: int, scan: _Scan,
                  progress: Optional[ProgressFn], total: int) -> bool:
    """Scan one run and return false if the row limit stops collection."""
    scan.runs_scanned += 1
    for win in scan_plan.read_windows(plan, seg):
        scan.short_reads += int(win.short)   # never pad: scan what came back
        scan.rows.extend(_window_rows(plan, seg, win.offset, win.data, win.last, encodings,
                                      min_len, regions, scan))
        scan.bytes_scanned += scan_plan.owned_bytes(len(win.data), win.last)
        if progress is not None:
            progress(min(scan.bytes_scanned / max(total, 1), 0.99), "extracting strings")
        if len(scan.rows) >= limit:
            more = not (win.last and seg is plan.segments[-1])
            scan.truncated = len(scan.rows) > limit or more
            return False
    return True


def _scan_plan(plan: Any, encodings: Sequence[str], min_len: int, limit: int,
               progress: Optional[ProgressFn]) -> _Scan:
    scan, regions = _Scan(), scan_plan.regions_of(plan)
    total = sum(s.length for s in plan.segments)
    for seg in plan.segments:
        if not _scan_segment(plan, seg, encodings, min_len, regions, limit, scan,
                             progress, total):
            break
    return scan


def _coverage(plan: Any, scan: _Scan, region: Optional[Tuple[int, int]]) -> Dict[str, Any]:
    # The plan is built with align 1, so no segment has ``lead`` bytes and the shared
    # ``captured_bytes`` (``length - lead``) is this run's plain captured length.
    offset, length = region if region else (None, None)
    return {**scan_plan.coverage(plan, scan, offset, length), "clipped_strings": scan.clipped}


# -- case integration ------------------------------------------------------------


def _table_row(row: Dict[str, Any]) -> Dict[str, Any]:
    region = row["region"] or {}
    return {"addr": row["addr"], "byte_length": row["byte_length"], "chars": row["length"],
            "encoding": row["encoding"], "value": row["value"], "va": row["va"],
            "vas_offset": row["vas_offset"], "region_start": region.get("start"),
            "region_end": region.get("end"), "region_perms": region.get("perms"),
            "region_path": region.get("path")}


def _file_case(plan: Any, rows: List[Dict[str, Any]], case_dir: str,
               truncated: bool) -> Dict[str, Any]:
    from memdiver.analysis.exporters import export_strings
    from memdiver.app.tools_case import _open

    case = _open(case_dir)
    ref = export_strings(case, [_table_row(r) for r in rows], capture_id=plan.capture_id,
                         space=plan.location(0).space.value, pid=plan.pid,
                         image_sha256=plan.image_sha256, truncated=truncated)
    return {"case_dir": str(case.dir), "table": ref.name, "run_id": ref.run_id,
            "rows": ref.row_count, "path": ref.path,
            "saved_query": "strings_iocs"}


# -- the producer ----------------------------------------------------------------


def _build_plan(view: Optional[str], region: Optional[Tuple[int, int]],
                source: Any, path: Path) -> Any:
    offset, length = region if region else (None, None)
    return scan_plan.build_plan(source, path, view, offset, length, check=_check_view)


#: A region given only an offset reads to the end of the dump.
OPEN_END = 1 << 62


def _region_of(offset: Optional[int], length: Optional[int]) -> Optional[Tuple[int, int]]:
    """Convert optional offset and length to an open-ended or bounded region."""
    if offset is None and length is None:
        return None
    return (offset or 0, OPEN_END if length is None else length)


def _scan_size(dump_path: str, view: Optional[str] = None,
               region: Optional[Tuple[int, int]] = None) -> int:
    """Estimate captured bytes from the run table without reading their content."""
    offset, length = region if region else (None, None)
    return scan_plan.scan_size(dump_path, view, offset, length, check=_check_view)


def strings_table_result(
    dump_path: str, view: Optional[str] = None,
    region: Optional[Tuple[int, int]] = None, min_len: int = DEFAULT_MIN_LEN,
    encodings: Sequence[str] = DEFAULT_ENCODINGS, limit: int = DEFAULT_LIMIT,
    case_dir: Optional[str] = None, progress: Optional[ProgressFn] = None,
) -> "ServiceResult":
    """Return printable strings in the selected view and region.

    Each row includes its location, encoding, character and byte
    lengths, value, and indicator metadata. Strings cannot cross
    capture gaps. Read coverage and truncation with the rows.
    With *case_dir*, save the rows as the case's strings table.
    """
    from memdiver.core.dump_source import open_dump

    names = _validated(encodings, min_len, limit, region)
    path = scan_plan.dump_file(dump_path)
    with open_dump(path) as source:
        plan = _build_plan(view, region, source, path)
        scan = _scan_plan(plan, names, min_len, limit, progress)
    rows = scan.rows[:limit]
    truncated = scan.truncated or len(scan.rows) > limit
    payload: Dict[str, Any] = {
        "dump_path": str(path), "format": source.format_name, "view": plan.view,
        "space": plan.location(0).space.value, "capture_id": plan.capture_id,
        "min_len": min_len, "encodings": list(names),
        "rows": rows, "row_count": len(rows), "limit": limit,
        "oid_like_count": sum(r["ambiguity"] == "oid_like" for r in rows),
        "truncated": truncated,
        "complete": not (truncated or scan.short_reads),
        "incomplete_reason": scan_plan.incomplete_reason(truncated, scan.short_reads),
        "coverage": _coverage(plan, scan, region),
    }
    if case_dir:
        payload["case"] = _file_case(plan, rows, case_dir, truncated)
    return ServiceResult.ok(payload)


__all__ = ["DEFAULT_ENCODINGS", "DEFAULT_LIMIT", "ENCODINGS",
           "strings_table_result"]

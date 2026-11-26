"""Read corresponding bytes and list classified regions across captures.

A consensus aligns bytes in slab coordinates. An aligned window maps
those bytes into the coordinate of the requested anchor. A ``vas``
window follows the packed runs of captured bytes. A ``va`` window
follows the virtual address span, including gaps.

Each dump returns bytes in window coordinates. A ``bytes_valid`` run
marks captured bytes. A zero outside these runs is padding. Positions
without a corresponding segment have class ``-1``. The ``variants``
array counts distinct captured values at each position. At least two
distinct values establish a disagreement. Per-segment offsets and
virtual addresses show where the returned bytes came from.

A sparse VA source with page-state data can also report uncaptured
runs. Peer page states cover the segments that correspond. For a VA
anchor, they cover the complete window, including gaps.

The producer reopens each selected dump for the window read. It uses
the same flat projection as the build for a flat consensus. For an
aligned build, it maps each segment independently. One translation
per dump would miss relocation changes between adjacent segments.
"""

from __future__ import annotations

import base64
import bisect
import logging
from contextlib import ExitStack
from pathlib import Path
from typing import (
    TYPE_CHECKING,
    Any,
    Callable,
    Dict,
    Iterator,
    List,
    Optional,
    Sequence,
    Tuple,
)

import numpy as np

from memdiver.core.dump_source import read_range_with_validity
from memdiver.core.variance import ByteClass
from memdiver.core.vas_runs import vas_run_table, vas_runs
from memdiver.core.service_errors import (
    CapabilityError,
    EncryptedDumpLockedError,
    ErrorCategory,
    FileNotFoundServiceError,
    OffsetOutOfRangeError,
)
from memdiver.engine.consensus import (
    MAX_CONSENSUS_WINDOW,
    AlignedSegment,
    ConsensusVector,
    WindowProjection,
    flat_alignment_report,
)

from .session import ToolSession

if TYPE_CHECKING:  # annotations only; the producer imports it in-body
    from memdiver.core.service_result import ServiceResult

logger = logging.getLogger("memdiver.app.tools_consensus")

#: Ceiling on ``length * n_dumps``. A window is N byte strings wide, so the
#: per-window cap alone does not bound the response: 32 dumps at 16 KiB is half
#: a megabyte of base64 per request. When this bites, ``length`` is CLAMPED and
#: ``truncated`` is set — a dump is NEVER dropped, because a silently missing
#: dump reads as "this dump has nothing there", a different and wrong answer.
MAX_WINDOW_TOTAL_BYTES = 262144

#: Ceiling on how many dumps one window may cover.
MAX_WINDOW_DUMPS = 32

#: Ceiling on how many class regions ONE page may carry, and the default page
#: size. A ``min_length=1`` STRUCTURAL query over an 11 MB slab has hundreds of
#: thousands of regions; the page is what keeps the response (and the DOM that
#: renders it) bounded, and ``next_after`` is how the rest is reached.
MAX_REGIONS_PER_PAGE = 500
DEFAULT_REGIONS_PER_PAGE = 200

#: The three-class union that ``classes=None`` means, and the name a caller
#: spells it with. Real key material is class-MIXED (a measured 48-byte TLS 1.2
#: secret is 22 KEY_CANDIDATE + 18 POINTER + 8 STRUCTURAL bytes), so a
#: single-class query SHATTERS a real secret into shards no ``min_length``
#: keeps. See :func:`class_regions_from_vector`.
NON_INVARIANT_CLASSES: Tuple[ByteClass, ...] = (
    ByteClass.STRUCTURAL, ByteClass.POINTER, ByteClass.KEY_CANDIDATE,
)
CLASS_UNION_ALIAS = "non_invariant"

#: Views in which an offset names a byte rather than a container structure.
NAVIGABLE_VIEWS = ("va", "vas", "raw")

#: Which coordinate the window's offsets live in.
#:
#: * ``"aligned"`` — the consensus slab; peers are addressed by virtual address.
#: * ``"flat"`` — a flat-offset (``file_offset``) build; the coordinate is the
#:   very byte stream ``ConsensusVector._build_raw`` compared.
#: * ``"raw_file"`` — no consensus at all; the coordinate is the raw file, which
#:   is what :func:`_unclassified_report` measured with ``stat``.
COORDINATE_ALIGNED = "aligned"
COORDINATE_FLAT = "flat"
COORDINATE_RAW_FILE = "raw_file"


# ---------------------------------------------------------------------------
# VA <-> navigable-offset: ONE helper, both directions
# ---------------------------------------------------------------------------


def _unknown_view_error(view: str) -> CapabilityError:
    """Build the invalid-input error for an unknown view name."""
    return CapabilityError(
        f"Unknown view: {view!r} (expected one of {NAVIGABLE_VIEWS})"
    )


def _require_navigable_view(view: str) -> str:
    """Reject a view outside the supported set."""
    if view not in NAVIGABLE_VIEWS:
        raise _unknown_view_error(view)
    return view


def _navigable_view(source: Any) -> str:
    """Choose the source view for address-based reads.

    Use VA for MSL and image views that support VA. Use VAS for other
    sources with VA alignment. Use raw for flat sources.
    """
    if getattr(source, "format_name", "") == "msl":
        return "va"
    if _image_view_serves_va(source):
        return "va"
    if getattr(source, "supports_va_alignment", False):
        return "vas"
    return "raw"


def _is_image_view_source(source: Any) -> bool:
    from .page_state_runs import is_image_view_source as _is_image_view

    return _is_image_view(source)


def _image_view_serves_va(source: Any) -> bool:
    """An ``.mdview`` image view that offers ``"va"`` (not a >2^53 kernel view)."""
    from .page_state_runs import image_view_serves_va

    return image_view_serves_va(source)


def _peer_view(source: Any, coordinate: str) -> str:
    """The view a dump must be read in for the coordinate the window is in."""
    if coordinate == COORDINATE_RAW_FILE:
        return "raw"
    if coordinate == COORDINATE_FLAT:
        # `_build_raw` compared `source.read_all()`, i.e. each source's own
        # default stream: "vas" for `.msl`, "raw" for a flat dump.
        # An image view's `read_all()` default is "vas", so that is the stream
        # the flat consensus compared. It must NOT read "raw" (the image FILE):
        # the overlay would paint bytes that were never compared.
        if _is_image_view_source(source):
            return "vas"
        return "raw" if _navigable_view(source) == "raw" else "vas"
    return _navigable_view(source)


# The run-table normalization lives in ``core.vas_runs`` so ``engine/`` can
# share it without importing ``app/``; these names are kept for callers.
_vas_runs = vas_runs
_vas_run_table = vas_run_table


def _translate_va(
    source: Any,
    view: str,
    *,
    runs: Optional[Sequence[Tuple[int, int, int]]],
    va: Optional[int] = None,
    offset: Optional[int] = None,
) -> Optional[int]:
    """Convert an absolute address to a view offset or invert that conversion.

    Pass exactly one of ``va`` and ``offset``. For VA, use the linear
    span. For VAS, pass the source's run table. Return ``None`` if the
    translation is unavailable. Check capture presence separately.
    """
    if (va is None) == (offset is None):
        raise ValueError("_translate_va takes exactly one of va= / offset=")

    if view == "va":
        # Linear: the "va" view is the whole VA span, based at its start.
        span_start = _va_span_start(source)
        if span_start is None:
            return None
        if va is not None:
            out = int(va) - span_start
            return out if out >= 0 else None
        return span_start + int(offset or 0)

    if view == "vas":
        table = runs or ()
        if va is not None:
            target_va = int(va)
            for run_va, run, vas_offset in table:
                if run_va <= target_va < run_va + run:
                    return vas_offset + (target_va - run_va)
            return None
        target_off = int(offset or 0)
        for run_va, run, vas_offset in table:
            if vas_offset <= target_off < vas_offset + run:
                return run_va + (target_off - vas_offset)
        return None

    if view == "raw":
        # A flat dump has no virtual addresses, and an `.msl`'s raw view is the
        # container — `va_to_file_offset` would answer with a block header, not
        # the byte. Refusing keeps that read unreachable by accident.
        return None

    raise _unknown_view_error(view)


def _va_span_start(source: Any) -> Optional[int]:
    """Read the base VA from the source accessor or its metadata."""
    narrow = getattr(source, "va_span_start", None)
    if callable(narrow):
        start = narrow()
        return None if start is None else int(start)
    metadata = getattr(source, "metadata", None)
    if metadata is None:
        return None
    start = metadata().get("va_span_start")
    return None if start is None else int(start)


# ---------------------------------------------------------------------------
# Dump selection + caps
# ---------------------------------------------------------------------------


def _select_dumps(
    consensus: Optional[ConsensusVector],
    dumps: Optional[Sequence[Any]],
) -> List[Tuple[int, str]]:
    """Resolve the ``dumps`` selector to ``[(dump_index, dump_path)]``.

    Accepts indices into the build order or dump paths — the two spellings a
    client naturally has. With no selector, every dump of the build. Without a
    consensus the selector IS the dump list, so its entries must be paths.
    """
    if consensus is None:
        paths = [str(d) for d in (dumps or [])]
        if not paths:
            raise CapabilityError("no dumps were named for an unclassified window")
        _check_subset_cap(len(paths))
        return list(enumerate(paths))

    all_paths = list(consensus.dump_paths)
    if not all_paths:
        raise CapabilityError(
            "this consensus recorded no dump paths, so its bytes cannot be "
            "re-read (an incremental/upload build folds bytes, not files)",
            category=ErrorCategory.PRECONDITION,
            status=409,
        )
    if dumps is None:
        _check_subset_cap(len(all_paths))
        return list(enumerate(all_paths))

    selected: List[Tuple[int, str]] = []
    for entry in dumps:
        index = dump_index_for(consensus, entry)
        if index < 0:
            raise FileNotFoundServiceError(f"dump not part of this consensus: {entry}")
        selected.append((index, all_paths[index]))
    _check_subset_cap(len(selected))
    return selected


def _check_subset_cap(count: int) -> None:
    if count > MAX_WINDOW_DUMPS:
        raise CapabilityError(
            f"a window may cover at most {MAX_WINDOW_DUMPS} dumps, got {count}",
            details={"n_dumps": count, "max_dumps": MAX_WINDOW_DUMPS},
        )


def dump_index_for(consensus: ConsensusVector, entry: Any) -> int:
    """Resolve a build index or dump path, returning -1 for an unknown entry."""
    if isinstance(entry, bool):  # bool is an int; never a dump selector
        return -1
    if isinstance(entry, int):
        return entry if 0 <= entry < len(consensus.dump_paths) else -1
    return consensus.dump_index_for_path(str(entry))


def _clamp_length(requested: int, n_dumps: int) -> Tuple[int, bool]:
    """Apply both window caps by CLAMPING length; never by dropping a dump."""
    length = max(0, int(requested))
    capped = min(length, MAX_CONSENSUS_WINDOW)
    if n_dumps > 0:
        capped = min(capped, MAX_WINDOW_TOTAL_BYTES // n_dumps)
    return capped, capped < length


# ---------------------------------------------------------------------------
# Projection
# ---------------------------------------------------------------------------


def _flat_projection(
    length: int, start: int, size: int, n_dumps: int,
    classes: Optional[Sequence[int]],
) -> WindowProjection:
    """Project one common flat segment and mark the remainder as a gap.

    Use the same offset in each dump. Set classes to ``-1`` where
    the build provides no classification.
    """
    covered = max(0, min(length, max(0, size - start)))
    segments: Tuple[AlignedSegment, ...] = ()
    gaps: Tuple[Tuple[int, int], ...] = ()
    if covered > 0:
        segments = (AlignedSegment(
            window_offset=0, length=covered, slab_offset=start,
            layout_row=-1, vas=tuple([-1] * n_dumps),
        ),)
    if covered < length:
        gaps = ((covered, length - covered),)
    window_classes = [-1] * length
    if classes is not None:
        take = min(covered, len(classes))
        if take > 0:
            # One slice assignment, not `take` indexed assignments: a 16 KiB
            # window must not cost 16384 Python round trips to copy a list of
            # ints into a list of ints. ``tolist()`` when the caller handed us
            # a numpy array, so the entries stay plain ``int`` either way.
            head = classes[:take]
            to_list = getattr(head, "tolist", None)
            window_classes[:take] = to_list() if callable(to_list) else head
    return WindowProjection(
        anchor_index=-1, start=start, length=length,
        segments=segments, gaps=gaps, classes=tuple(window_classes),
    )


def _project_window(
    consensus: Optional[ConsensusVector],
    *,
    coordinate: str,
    anchor_index: int,
    anchor_va: int,
    start: int,
    length: int,
    n_dumps: int,
    flat_size: int,
    anchor_view: str = "va",
    anchor_runs: Sequence[Tuple[int, int, int]],
) -> WindowProjection:
    """Resolve the requested window into segments + gaps + per-byte classes.

    A ``"vas"`` anchor is walked in the dump's DENSE VAS stream, so ``start``
    is the VAS offset the client asked for and a window crossing a
    captured-run boundary stays contiguous. A ``"va"`` anchor stays VA-linear
    — that is the single-dump overlay's own coordinate — and is unchanged.
    """
    if coordinate == COORDINATE_RAW_FILE:
        return _flat_projection(length, start, flat_size, n_dumps, None)
    assert consensus is not None  # nosec B101 - both other coordinates imply one
    if coordinate == COORDINATE_FLAT:
        classes = consensus.classifications[start:start + length].tolist()
        return _flat_projection(length, start, consensus.size, n_dumps, classes)
    if anchor_index < 0:
        return consensus.project_slab_window(start, length)
    if coordinate == COORDINATE_ALIGNED and anchor_view == "vas":
        # An EMPTY run table must NOT fall through to the VA-linear walk. That
        # walk is the wrong answer for a VAS anchor by construction — it
        # marches off the end of the first captured run into unmapped VA and
        # reports bytes every dump captured as a gap — and "the anchor has no
        # captured runs" is not evidence for it; it is evidence there is
        # nothing to walk. ``_walk_vas_window`` yields nothing for an empty
        # table, so this is an EMPTY projection (all gaps, every class -1),
        # which is the honest answer. ``_va_is_addressable`` rejects an empty
        # table in ``_resolve_anchor`` first, so this cannot fire today; the
        # point is that the wrong walk is now unreachable by construction
        # rather than one guard away.
        return consensus.project_vas_window(
            anchor_index, anchor_runs, start, length,
        )
    return consensus.project_va_window(anchor_index, anchor_va, length)


# ---------------------------------------------------------------------------
# Peer reads — one open per selected dump, all live at once
# ---------------------------------------------------------------------------


def _open_one(
    stack: ExitStack,
    path: str,
    key_material_by_path: Optional[Dict[str, Any]],
    region_filter: Optional[str] = None,
) -> Any:
    """Open one dump under its own decryption key scope.

    Keep the source open until the caller closes the stack.
    Use the build's region filter when reading its projection.
    """
    from memdiver.app.reader_cache import key_material_scope

    from .key_material import open_dump_source

    if not Path(path).exists():
        raise FileNotFoundServiceError(f"File not found: {path}")
    km = _key_material_for(key_material_by_path, path)
    with key_material_scope(km):
        # The filter kwarg only when one is active: an unfiltered re-read keeps
        # the historical two-argument call exactly.
        extra = {} if region_filter is None else {"region_filter": region_filter}
        return stack.enter_context(open_dump_source(path, km or {}, **extra))


def _open_selected(
    stack: ExitStack,
    selected: Sequence[Tuple[int, str]],
    key_material_by_path: Optional[Dict[str, Any]],
    region_filter: Optional[str] = None,
) -> List[Any]:
    """Open selected dumps in selector order using the key material for each path."""
    return [
        _open_one(stack, path, key_material_by_path, region_filter)
        for _index, path in selected
    ]


def _effective_region_filter(
    consensus: Optional[ConsensusVector], requested: Any = None,
) -> Optional[str]:
    """Select the filter for re-reading a window.

    Use the filter recorded in the build when there is a consensus.
    Otherwise, use the normalized request filter.
    """
    from memdiver.core.region_view_filter import region_filter_note

    try:
        wanted = region_filter_note(requested)
    except ValueError as exc:
        raise CapabilityError(f"Invalid region filter: {exc}") from exc
    if consensus is None:
        return wanted
    built = getattr(consensus, "region_filter", None)
    if built is not None and requested is not None and wanted != built:
        logger.warning(
            "region filter %r ignored: the consensus was built with %r and its "
            "offsets are only valid under that filter", wanted, built,
        )
    return built


def _key_material_for(
    key_material_by_path: Optional[Dict[str, Any]], path: str,
) -> Optional[Dict[str, Any]]:
    """The key material registered for ``path``, matched the way paths vary."""
    by_path = key_material_by_path or {}
    if not by_path:
        return None
    hit = by_path.get(path)
    if hit is None:
        hit = by_path.get(str(Path(path)))
    return hit or None


def _read_dump_window(
    source: Any,
    path: str,
    projection: WindowProjection,
    dump_index: int,
    length: int,
    coordinate: str,
    include_bytes: bool,
    runs: Optional[Sequence[Tuple[int, int, int]]],
) -> Tuple[Dict[str, Any], Optional[bytes], List[Tuple[int, int]]]:
    """Read one dump's window and return its response block, bytes, and valid runs.

    Use one source offset per segment. Use the captured runs from the
    reader to record which bytes are present. Locked peers keep their
    key status and contribute no bytes. Skip byte reads when
    ``include_bytes`` is false. Pass the run table for a VAS source.
    """
    from memdiver.core.service_result import KeyStatus

    key = KeyStatus.from_source(source)
    view = _peer_view(source, coordinate)
    block: Dict[str, Any] = {
        "dump_index": dump_index,
        "dump_path": path,
        "format": getattr(source, "format_name", None),
        "view": view,
        "bytes": None,
        "bytes_valid": [],
        # Non-CAPTURED page-state runs ``[[offset, length, state]]`` in window
        # space; empty unless this is an ``.msl`` read in its "va" view (see
        # :mod:`memdiver.app.page_state_runs`).
        "page_states": [],
        "key_status": key.to_dict(),
        "offsets": {},
    }
    if not key.decrypted:
        # Locked BEFORE any bounds/read work, matching read_hex_raw_result's
        # ordering: an encrypted container without a key reads back EMPTY, and
        # "offset out of range" would be a misleading way to report that.
        return block, None, []

    buffer = bytearray(length)
    valid: List[Tuple[int, int]] = []
    offsets: Dict[int, int] = {}
    for segment in projection.segments:
        read_at = _segment_offset_in(source, view, segment, dump_index, runs)
        if read_at is None:
            continue
        offsets[segment.window_offset] = read_at
        if not include_bytes:
            # No read happened, so there is nothing to claim as present. This
            # matches the locked-peer convention (``bytes: None`` + an empty
            # ``bytes_valid``); which bytes the window COVERS is already
            # carried by ``segments[]``.
            continue
        data, captured = read_range_with_validity(
            source, read_at, segment.length, view=view,
        )
        if not data:
            continue
        buffer[segment.window_offset:segment.window_offset + len(data)] = data
        for start_in_data, run_length in captured:
            # ``read_range_with_validity`` documents its runs as RESULT-RELATIVE
            # and both in-tree producers keep them inside the read, so this is a
            # belt-and-braces clamp for a third-party ``register_dump_source``.
            # Spelled exactly as :func:`_dense_valid` spells it, so the file has
            # ONE clamp idiom rather than two that could disagree.
            begin = max(0, int(start_in_data))
            stop = min(segment.length, begin + int(run_length))
            if stop > begin:
                valid.append((segment.window_offset + begin, stop - begin))
    block["bytes_valid"] = [list(v) for v in valid]
    block["page_states"] = _window_page_states(
        source, view, projection, offsets, valid)
    block["offsets"] = offsets
    if not include_bytes:
        return block, None, []
    block["bytes"] = base64.b64encode(bytes(buffer)).decode("ascii")
    return block, bytes(buffer), valid


def _window_page_states(
    source: Any,
    view: str,
    projection: WindowProjection,
    offsets: Dict[int, int],
    valid: Sequence[Tuple[int, int]],
) -> List[List[Any]]:
    """Return non-captured page-state runs for corresponding segments in window coordinates."""
    from .page_state_runs import has_page_states, window_page_state_runs

    if not has_page_states(source, view):
        return []
    segment_reads = {
        segment.window_offset: (offsets[segment.window_offset], segment.length)
        for segment in projection.segments
        if segment.window_offset in offsets
    }
    return window_page_state_runs(
        source, _va_span_start(source), segment_reads, valid)


def _extend_anchor_page_states(
    anchor: Dict[str, Any],
    coordinate: str,
    selected: Sequence[Tuple[int, str]],
    sources: Sequence[Any],
    reads: Sequence[Tuple[Dict[str, Any], Any, Any]],
    length: int,
) -> None:
    """Report page states across the whole aligned VA anchor window, including gaps."""
    from .page_state_runs import has_page_states, window_page_state_runs

    if anchor["kind"] != "dump" or coordinate != COORDINATE_ALIGNED:
        return
    if anchor["view"] != "va":
        return
    for position, (index, _path) in enumerate(selected):
        if index != anchor["dump_index"]:
            continue
        source, block = sources[position], reads[position][0]
        if not has_page_states(source, "va"):
            return
        block["page_states"] = window_page_state_runs(
            source, _va_span_start(source), {0: (int(anchor["offset"]), length)},
            block["bytes_valid"])
        return


def _segment_offset_in(
    source: Any,
    view: str,
    segment: AlignedSegment,
    dump_index: int,
    runs: Optional[Sequence[Tuple[int, int, int]]],
) -> Optional[int]:
    """Translate the segment start into this source view, using the supplied VAS table when needed."""
    if segment.layout_row < 0:
        # A flat coordinate: the segment's slab offset IS every dump's offset.
        return segment.slab_offset
    if dump_index >= len(segment.vas):
        return None
    va = int(segment.vas[dump_index])
    if va < 0:
        return None
    offset = _translate_va(source, view, runs=runs, va=va)
    return offset if offset is not None and offset >= 0 else None


# ---------------------------------------------------------------------------
# Cross-dump disagreement: the one place all N windows exist at once
# ---------------------------------------------------------------------------


def _dense_valid(runs: Sequence[Sequence[int]], length: int) -> Any:
    """One dump's ``bytes_valid`` runs as a dense presence mask."""
    mask = np.zeros(length, dtype=bool)
    for run in runs:
        begin = max(0, int(run[0]))
        stop = min(length, begin + int(run[1]))
        if stop > begin:
            mask[begin:stop] = True
    return mask


def _cross_dump_runs(
    buffers: Sequence[bytes],
    valids: Sequence[Sequence[Sequence[int]]],
    length: int,
) -> List[int]:
    """Count distinct captured values at each position in the window.

    Use the validity runs to exclude padding. Zero means no captured
    value and one means all available values agree. A count of two
    or more identifies a disagreement.
    """
    if length <= 0:
        return []
    if not buffers:
        return [0] * length
    if len(buffers) < 2:
        # One dump cannot disagree with itself. The stack/sort/diff below would
        # run in full to produce a column of ``1``s and ``0``s; the variant
        # count is just "is this byte present", which is the mask itself.
        return _dense_valid(valids[0], length).astype(np.int64).tolist()

    values = np.stack([
        np.frombuffer(bytes(buffer), dtype=np.uint8)[:length] for buffer in buffers
    ])
    masks = np.stack([_dense_valid(runs, length) for runs in valids])
    present = masks.sum(axis=0)

    ordered = np.where(masks, values.astype(np.int16), 256)
    ordered.sort(axis=0)
    distinct = (present > 0).astype(np.int64)
    if ordered.shape[0] > 1:
        changed = ordered[1:] != ordered[:-1]
        # Only rows the column actually filled: row r counts iff r < present.
        inside = np.arange(1, ordered.shape[0])[:, None] < present[None, :]
        distinct = distinct + (changed & inside).sum(axis=0)

    # ``present >= 2`` is NOT a separate condition to apply here: a column with
    # ``present == 0`` scores ``0`` and one with ``present == 1`` scores
    # ``(present > 0) == 1`` plus no in-range adjacent change, so ``distinct``
    # can only reach 2 where two dumps are present. The disagreement rule is
    # already inside this number.
    #
    # ``distinct`` is an int64 ndarray; ``tolist()`` converts the whole array
    # in C and already yields plain ``int``. The per-element ``int(...)``
    # comprehension it replaces was ~80% of this function's cost at N=2.
    return distinct.tolist()


# ---------------------------------------------------------------------------
# Response shaping
# ---------------------------------------------------------------------------


def _segment_dicts(
    projection: WindowProjection,
    selected: Sequence[Tuple[int, str]],
    blocks: Sequence[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Per-segment PROVENANCE: where each dump's bytes for that run came from."""
    out = []
    for segment in projection.segments:
        dumps = []
        for (dump_index, _path), block in zip(selected, blocks):
            aligned = segment.layout_row >= 0 and dump_index < len(segment.vas)
            dumps.append({
                "dump_index": dump_index,
                "va": int(segment.vas[dump_index]) if aligned else -1,
                "offset": int(block["offsets"].get(segment.window_offset, -1)),
            })
        out.append({
            "window_offset": segment.window_offset,
            "length": segment.length,
            "slab_offset": segment.slab_offset,
            "dumps": dumps,
        })
    return out


def _unclassified_report(paths: Sequence[str]) -> Tuple[Dict[str, Any], int]:
    """Build the raw-file alignment report from file lengths and return the common length."""
    sizes = []
    for path in paths:
        try:
            sizes.append(Path(path).stat().st_size)
        except OSError:
            raise FileNotFoundServiceError(f"File not found: {path}")
    compared = min(sizes) if sizes else 0
    return flat_alignment_report(sizes, compared).to_dict(), compared


def _coordinate_of(consensus: Optional[ConsensusVector]) -> str:
    if consensus is None:
        return COORDINATE_RAW_FILE
    return COORDINATE_FLAT if consensus.msl_layout is None else COORDINATE_ALIGNED


def _require_classified(consensus: ConsensusVector) -> None:
    """Require a classification array before serving an overlay or region query."""
    if len(consensus.classifications) == 0:
        raise CapabilityError(
            "this consensus has no classifications yet; finalize the build "
            "before asking for an aligned window",
            category=ErrorCategory.PRECONDITION,
            status=409,
        )


def _resolve_anchor(
    consensus: Optional[ConsensusVector],
    coordinate: str,
    selected: Sequence[Tuple[int, str]],
    sources: Sequence[Any],
    anchor_path: Optional[str],
    anchor_view: str,
    offset: int,
    slab_offset: Optional[int],
) -> Tuple[Dict[str, Any], Tuple[Tuple[int, int, int], ...]]:
    """Resolve the slab or dump anchor and return its VAS run table.

    Use the already-open dump for a dump anchor. In an aligned build,
    translate its offset to an absolute VA and check addressability.
    A slab anchor requires no run table.
    """
    if anchor_path is None:
        start = 0 if slab_offset is None else int(slab_offset)
        return _anchor_dict("slab", None, -1, "slab", start, -1, -1, start), ()

    _require_navigable_view(anchor_view)
    index, source = _anchor_source(consensus, selected, sources, anchor_path)
    if getattr(source, "format_name", "") == "msl" and anchor_view == "raw":
        raise CapabilityError(
            "view='raw' names a block header inside an .msl container, not the "
            "byte at that address; anchor on 'va' instead.",
        )
    _require_anchor_unlocked(source)
    span_start = _va_span_start(source) or 0

    if coordinate != COORDINATE_ALIGNED:
        if anchor_view == "va":
            raise CapabilityError(
                "an aligned-VA window is only available for an aligned "
                "consensus (module-offset or virtual-address). This build used "
                "raw file offsets, which carry no virtual addresses to anchor "
                "on.",
            )
        return _anchor_dict(
            "dump", anchor_path, index, anchor_view, int(offset), -1,
            span_start, int(offset),
        ), ()

    anchor_runs = _vas_run_table(source)
    va = _translate_va(source, anchor_view, runs=anchor_runs, offset=int(offset))
    if va is None or not _anchor_offset_in_index_space(
        source, anchor_view, int(offset), va, anchor_runs,
    ):
        raise OffsetOutOfRangeError(
            "anchor offset does not name an addressable byte",
            details={"offset": offset, "view": anchor_view,
                     "format": getattr(source, "format_name", None)},
        )
    return _anchor_dict(
        "dump", anchor_path, index, anchor_view, int(offset), int(va),
        span_start, -1,
    ), anchor_runs


def _anchor_offset_in_index_space(
    source: Any,
    view: str,
    offset: int,
    va: int,
    runs: Sequence[Tuple[int, int, int]],
) -> bool:
    """Check that the anchor offset is valid in its view.

    A linear VA span can start on an uncaptured page. For packed
    coordinates, require a captured run at the address.
    """
    span = _va_view_span_size(source) if view == "va" else None
    if span is not None:
        return 0 <= offset < span
    return _va_is_addressable(source, va, runs)


def _va_view_span_size(source: Any) -> Optional[int]:
    """Return the span size for MSL or an image view that supports sparse VA."""
    if getattr(source, "format_name", "") != "msl" and not _image_view_serves_va(source):
        return None
    return int(source.size_for("va"))


def _va_is_addressable(
    source: Any, va: int, runs: Sequence[Tuple[int, int, int]],
) -> bool:
    """Check whether the virtual address is inside a captured run."""
    return any(run_va <= va < run_va + run for run_va, run, _o in runs)


def _require_anchor_unlocked(source: Any) -> None:
    """Raise a locked-dump error when the anchor is unavailable for reading."""
    from memdiver.core.service_result import KeyStatus

    key = KeyStatus.from_source(source)
    if not key.decrypted:
        raise EncryptedDumpLockedError(key.hint or "anchor dump is locked")


def _anchor_source(
    consensus: Optional[ConsensusVector],
    selected: Sequence[Tuple[int, str]],
    sources: Sequence[Any],
    anchor_path: str,
) -> Tuple[int, Any]:
    """The anchor's ``(dump_index, open source)``, or a 404-shaped raise."""
    target = Path(anchor_path)
    for position, (index, path) in enumerate(selected):
        if path == anchor_path or Path(path) == target:
            return index, sources[position]
    if consensus is not None:
        index = consensus.dump_index_for_path(anchor_path)
        if index >= 0:
            raise FileNotFoundServiceError(
                f"anchor dump is part of the consensus but not of the selected "
                f"subset: {anchor_path}"
            )
        raise FileNotFoundServiceError(
            f"anchor dump is not part of this consensus: {anchor_path}"
        )
    raise FileNotFoundServiceError(
        f"anchor dump is not one of the named dumps: {anchor_path}"
    )


def _anchor_dict(
    kind: str, anchor_path: Optional[str], anchor_index: int, view: str,
    offset: int, va: int, span_start: int, slab_offset: int,
) -> Dict[str, Any]:
    return {
        "kind": kind,
        "dump_path": anchor_path,
        "dump_index": anchor_index,
        "view": view,
        "offset": offset,
        "va": va,
        "va_span_start": span_start,
        "slab_offset": slab_offset,
    }


# ---------------------------------------------------------------------------
# The ONE compute function
# ---------------------------------------------------------------------------


def _heap_role_names() -> Dict[str, str]:
    """``{code: role_name}`` legend for ``heap_roles`` (JSON keys are strings)."""
    from memdiver.heap.model import HeapRole

    return {str(int(role)): role.name.lower() for role in HeapRole}


def _window_heap_roles(heap: Any, projection: Any, length: int) -> List[int]:
    """Per-byte heap role codes parallel to the window's ``classes``.

    Segments read the slab's role runs; gap bytes are ``UNCOVERED``.
    """
    from memdiver.heap.model import HeapRole

    roles = [int(HeapRole.UNCOVERED)] * length
    for seg in projection.segments:
        window = heap.runs.window(int(seg.slab_offset), int(seg.length))
        lo = int(seg.window_offset)
        roles[lo:lo + int(seg.length)] = window.tolist()
    return roles


def _heap_window_fields(
    consensus: Optional[ConsensusVector], projection: Any, length: int,
) -> Dict[str, Any]:
    """``heap_roles`` / ``heap_role_names`` / ``heap_status`` when annotated."""
    heap = getattr(consensus, "heap", None) if consensus is not None else None
    if heap is None:
        return {}
    return {
        "heap_status": heap.status,
        "heap_roles": _window_heap_roles(heap, projection, length),
        "heap_role_names": _heap_role_names(),
    }


def aligned_window_from_vector(
    consensus: Optional[ConsensusVector],
    *,
    anchor_path: Optional[str] = None,
    anchor_view: str = "va",
    offset: int = 0,
    slab_offset: Optional[int] = None,
    length: int = 1024,
    dumps: Optional[Sequence[Any]] = None,
    include_bytes: bool = True,
    key_material_by_path: Optional[Dict[str, Any]] = None,
    session: Optional[ToolSession] = None,
    region_filter: Optional[str] = None,
) -> Dict[str, Any]:
    """Read one window across selected dumps using a built consensus.

    Use a slab offset or a dump anchor with an offset in its selected
    view. Select dumps by path or build index. With no consensus,
    supply dump paths and use raw-file correspondence. The response
    then has ``classified=False`` and class ``-1`` for every byte.

    The per-window and total-byte limits clamp the requested length.
    Use ``include_bytes=False`` for the coordinate and class data without
    base64 byte payloads. Supply decryption arguments by dump path.
    The build's region filter sets the re-read coordinates when present.

    The result gives the actual length, gaps, segment coordinates, and
    per-dump validity runs. If the build has a heap annotation, the
    result also gives its status, one role code per window byte, and a
    legend. Code 255 means uncovered.
    """
    del session  # stateless; the parameter exists for producer symmetry
    if anchor_path is not None and slab_offset is not None:
        raise CapabilityError("a window is anchored on a dump OR on the slab, not both")
    if consensus is not None:
        _require_classified(consensus)

    coordinate = _coordinate_of(consensus)
    view_filter = _effective_region_filter(consensus, region_filter)
    selected = _select_dumps(consensus, dumps)
    requested_length = max(0, int(length))
    window_length, truncated = _clamp_length(requested_length, len(selected))

    flat_size = 0
    if consensus is None:
        alignment, flat_size = _unclassified_report([p for _i, p in selected])
    else:
        alignment = consensus.alignment_report.to_dict()

    with ExitStack() as stack:
        sources = _open_selected(
            stack, selected, key_material_by_path, view_filter)
        anchor, anchor_runs = _resolve_anchor(
            consensus, coordinate, selected, sources, anchor_path, anchor_view,
            offset, slab_offset,
        )
        projection = _project_window(
            consensus,
            coordinate=coordinate,
            anchor_index=anchor["dump_index"] if anchor["kind"] == "dump" else -1,
            anchor_va=int(anchor["va"]),
            start=int(anchor["slab_offset"]) if anchor["kind"] == "slab"
            else int(anchor["offset"]),
            length=window_length,
            n_dumps=len(selected),
            flat_size=flat_size,
            anchor_view=str(anchor["view"]),
            anchor_runs=anchor_runs,
        )
        # One region-table pass per source, up front: a peer read in the
        # ``"vas"`` view needs it per segment, and `_vas_runs` decompresses
        # the whole container every time it is walked.
        peer_runs = [
            _vas_run_table(source)
            if _peer_view(source, coordinate) == "vas" else None
            for source in sources
        ]
        reads = [
            _read_dump_window(
                source, path, projection, index, window_length, coordinate,
                include_bytes, runs,
            )
            for (index, path), source, runs in zip(selected, sources, peer_runs)
        ]
        _extend_anchor_page_states(
            anchor, coordinate, selected, sources, reads, window_length)

    blocks = [block for block, _buffer, _valid in reads]
    anchor["slab_offset"] = (
        projection.segments[0].slab_offset if projection.segments else -1
    )
    segments = _segment_dicts(projection, selected, blocks)
    # Only dumps whose bytes were actually READ are comparable: a locked peer
    # returned no buffer, so its zeros can never manufacture a disagreement,
    # and ``include_bytes=False`` leaves nothing to compare at all.
    comparable = [
        (buffer, valid) for _block, buffer, valid in reads if buffer is not None
    ]
    variants = _cross_dump_runs(
        [buffer for buffer, _valid in comparable],
        [valid for _buffer, valid in comparable],
        window_length,
    )
    for block in blocks:
        block.pop("offsets", None)

    return {
        "consensus_id": None,
        "classified": consensus is not None,
        "alignment": alignment,
        "anchor": anchor,
        "requested_length": requested_length,
        "length": window_length,
        "truncated": truncated,
        "classes": list(projection.classes),
        "gaps": [list(g) for g in projection.gaps],
        "variants": variants,
        "segments": segments,
        "dumps": blocks,
        # Every offset above is in this filter's view (None = unfiltered).
        "region_filter": view_filter,
        **_heap_window_fields(consensus, projection, window_length),
    }


def _single_cohort(paths: Sequence[str], mixed_ok: bool) -> Optional[str]:
    """The one cohort ``paths`` belong to; refuse (``cohort.mixed``) a mix."""
    from memdiver.engine.cohorts import require_single_cohort

    return require_single_cohort(paths, mixed_ok=mixed_ok)


def aligned_window_result(
    session: ToolSession,
    *,
    dump_paths: Optional[Sequence[str]] = None,
    anchor_path: Optional[str] = None,
    anchor_view: str = "va",
    offset: int = 0,
    slab_offset: Optional[int] = None,
    length: int = 1024,
    normalize: bool = False,
    classify: bool = True,
    include_bytes: bool = True,
    key_material_by_path: Optional[Dict[str, Any]] = None,
    region_filter: Optional[str] = None,
    force: bool = False,
    allocator: str = "auto",
    mixed_ok: bool = False,
) -> "ServiceResult":
    """Build a consensus from dump paths and read an aligned window.

    Set ``classify=False`` to compare raw file offsets without building a
    consensus. Use ``allocator`` to select heap annotation or turn it off.
    Set ``mixed_ok`` to accept more than one experiment cohort.

    The build can use a shared key mapping when all dumps have the same
    mapping. It builds without explicit key material when the mappings
    differ or cover only some inputs. Window reads use the key material
    for each path.
    """
    from memdiver.core.service_result import Resolution, ServiceResult, StatusBlock

    paths = [str(p) for p in (dump_paths or [])]
    cohort = _single_cohort(paths, mixed_ok)
    consensus: Optional[ConsensusVector] = None
    if classify:
        if len(paths) < 2:
            raise CapabilityError("Need at least 2 dumps to build a consensus")
        from memdiver.engine.consensus_service import build_consensus

        consensus = build_consensus(
            paths,
            normalize=normalize,
            key_material=_shared_key_material(paths, key_material_by_path),
            region_filter=_effective_region_filter(None, region_filter),
            force=force,
            allocator=allocator,
        )

    payload = aligned_window_from_vector(
        consensus,
        anchor_path=anchor_path,
        anchor_view=anchor_view,
        offset=offset,
        slab_offset=slab_offset,
        length=length,
        dumps=None if consensus is not None else paths,
        include_bytes=include_bytes,
        key_material_by_path=key_material_by_path,
        session=session,
        region_filter=region_filter,
    )
    payload["cohort"] = cohort
    locked = [d for d in payload["dumps"] if not d["key_status"]["decrypted"]]
    resolution = Resolution.PARTIAL if locked else Resolution.OK
    return ServiceResult(payload=payload, status=StatusBlock(
        resolution=resolution, diagnostics=_alignment_diagnostics(consensus)))


def _alignment_diagnostics(consensus: Optional[ConsensusVector]) -> Tuple[Any, ...]:
    """The build's structured alignment notes for the result's status block.

    They also ride in ``payload["alignment"]["diagnostics"]``; the status block
    is where a ``ServiceResult`` consumer looks for qualifying notes.
    """
    if consensus is None:
        return ()
    return tuple(consensus.alignment_report.diagnostics)


def _shared_key_material(
    paths: Sequence[str], key_material_by_path: Optional[Dict[str, Any]],
) -> Optional[Dict[str, Any]]:
    """Return a shared key mapping only when the same mapping covers every build path."""
    present = [_key_material_for(key_material_by_path, p) for p in paths]
    supplied = [km for km in present if km]
    if not supplied:
        return None
    first = supplied[0]
    if len(supplied) == len(paths) and all(km == first for km in supplied):
        return dict(first)
    logger.warning(
        "aligned window: the %d dumps carry differing (or partial) key "
        "material, but build_consensus takes ONE mapping for all paths; "
        "building unkeyed",
        len(paths),
    )
    return None


# ---------------------------------------------------------------------------
# Class regions: the JUMPABLE occurrence list
# ---------------------------------------------------------------------------


def _parse_class_spec(classes: Optional[Sequence[Any]]) -> Tuple[ByteClass, ...]:
    """Resolve class names and codes, expanding the non-invariant union when requested or omitted."""
    if classes is None:
        return NON_INVARIANT_CLASSES
    items: List[Any] = (
        [classes] if isinstance(classes, (str, int)) else list(classes)
    )
    if not items:
        raise CapabilityError(
            "at least one byte class is required; omit `classes` entirely for "
            f"the {CLASS_UNION_ALIAS!r} union"
        )
    expanded: List[Any] = []
    for item in items:
        if isinstance(item, str) and item.strip().lower().replace(
            "-", "_",
        ) == CLASS_UNION_ALIAS:
            expanded.extend(NON_INVARIANT_CLASSES)
        else:
            expanded.append(item)

    from memdiver.engine.candidate_pipeline import resolve_byte_classes

    try:
        return resolve_byte_classes(expanded)
    except ValueError as exc:
        raise CapabilityError(f"{exc} (or {CLASS_UNION_ALIAS!r})") from None


def _va_offset_index(
    source: Any,
    view: str,
    runs: Optional[Sequence[Tuple[int, int, int]]],
) -> Callable[[int], int]:
    """Build a virtual-address lookup for a navigable view.

    Subtract the base for a linear VA view. For VAS, sort runs by
    virtual address and search them by binary search. Return -1
    when the address has no offset in the lookup.
    """
    if view == "va":
        span_start = _va_span_start(source)
        # ``_region_locator`` refuses a spanless ``"va"`` anchor before it gets
        # here, so this narrowing is for the type checker, not for a case.
        assert span_start is not None  # nosec B101 - see above
        base = span_start

        def _va_linear(va: int) -> int:
            out = int(va) - base
            return out if out >= 0 else -1

        return _va_linear

    table = sorted(runs or ())
    starts = [int(entry[0]) for entry in table]
    ends = [int(entry[0]) + int(entry[1]) for entry in table]
    bases = [int(entry[2]) for entry in table]

    def _va_bisect(va: int) -> int:
        va = int(va)
        i = bisect.bisect_right(starts, va) - 1
        if i < 0 or va >= ends[i]:
            return -1
        return bases[i] + (va - starts[i])

    return _va_bisect


def _open_anchor(
    stack: ExitStack,
    anchor_path: str,
    key_material_by_path: Optional[Dict[str, Any]],
    region_filter: Optional[str] = None,
) -> Any:
    """Open the region query's anchor with its own key material and the build filter."""
    return _open_one(stack, anchor_path, key_material_by_path, region_filter)


def _region_locator(
    consensus: ConsensusVector,
    source: Any,
    coordinate: str,
    anchor_index: int,
    anchor_view: str,
) -> Optional[Callable[[int], Tuple[int, int]]]:
    """Build a lookup from slab offsets to anchor coordinates.

    For aligned consensus, translate through the anchor's virtual
    addresses. For flat consensus, use the offset in the stream
    the build compared. Return ``None`` if the requested view has
    no translation.
    """
    if coordinate == COORDINATE_ALIGNED:
        if anchor_view == "raw" or not consensus.msl_layout:
            return None
        if anchor_view == "va" and _va_span_start(source) is None:
            return None
        runs: Optional[Tuple[Tuple[int, int, int], ...]] = None
        if anchor_view == "vas":
            runs = _vas_run_table(source)
            if not runs:
                return None
        to_offset = _va_offset_index(source, anchor_view, runs)

        def _aligned(slab_offset: int) -> Tuple[int, int]:
            va = consensus.slab_to_va(anchor_index, slab_offset)
            return (va, to_offset(va) if va >= 0 else -1)

        return _aligned

    if anchor_view != _peer_view(source, coordinate):
        return None

    def _flat(slab_offset: int) -> Tuple[int, int]:
        return (-1, int(slab_offset))

    return _flat


def _region_row(
    region: Any,
    wanted: Tuple[ByteClass, ...],
    classifications: Any,
    locate: Optional[Callable[[int], Tuple[int, int]]],
) -> Dict[str, Any]:
    """Describe a region and its anchor endpoints.

    Translate the first and last bytes independently. The end offset
    is exclusive. The contiguity flag compares the endpoint distance
    with the region length.
    """
    start, end = int(region.start), int(region.end)
    anchor_va, anchor_offset = locate(start) if locate is not None else (-1, -1)
    anchor_offset_end = -1
    if locate is not None and end > start:
        _last_va, last_offset = locate(end - 1)
        if last_offset >= 0:
            anchor_offset_end = last_offset + 1
    length = end - start
    return {
        "slab_start": start,
        "slab_end": end,
        "length": length,
        "classification": region.classification,
        "mean_variance": float(region.mean_variance),
        "class_counts": _region_class_counts(classifications, start, end, wanted),
        "anchor_va": int(anchor_va),
        "anchor_offset": int(anchor_offset),
        "anchor_offset_end": int(anchor_offset_end),
        "anchor_contiguous": (
            anchor_offset >= 0
            and anchor_offset_end >= 0
            and anchor_offset_end - anchor_offset == length
        ),
    }


def _region_class_counts(
    classifications: Any, start: int, end: int, wanted: Tuple[ByteClass, ...],
) -> Dict[str, int]:
    """Per-class byte counts inside ONE region — union queries only.

    A single-class query already answers this with ``length``, so it returns
    ``{}`` rather than a tautology. For a union it is the fact that makes the
    union defensible: it shows the analyst that a 48-byte row really is
    22 KEY_CANDIDATE + 18 POINTER + 8 STRUCTURAL and not a POINTER run that
    drifted in. Classes contributing nothing are omitted.
    """
    if len(wanted) < 2:
        return {}
    codes = np.asarray(classifications[start:end], dtype=np.uint8)
    if codes.size == 0:
        return {}
    counts = np.bincount(codes, minlength=len(ByteClass))
    return {
        klass.name.lower(): int(counts[int(klass)])
        for klass in wanted
        if int(klass) < len(counts) and counts[int(klass)]
    }


#: The orders :func:`class_regions_from_vector` can serve.
#:
#: ``"offset"`` is slab order, the only one whose cursor is a slab offset; the
#: length sorts page by RANK instead. Kept as one tuple so the producer, the
#: request model and the CLI choices cannot drift into three vocabularies.
REGION_SORTS = ("offset", "length_desc", "length_asc")


def class_regions_from_vector(
    consensus: ConsensusVector,
    *,
    classes: Optional[Sequence[Any]] = None,
    min_length: int = 8,
    max_length: int = 0,
    sort: str = "offset",
    after: int = -1,
    limit: int = DEFAULT_REGIONS_PER_PAGE,
    anchor_path: Optional[str] = None,
    anchor_view: str = "va",
    include_anchor_offsets: bool = True,
    key_material_by_path: Optional[Dict[str, Any]] = None,
    session: Optional[ToolSession] = None,
    region_filter: Optional[str] = None,
) -> Dict[str, Any]:
    """Page through regions of the requested consensus classes.

    Use names, integer codes, or the alias ``non_invariant``. The
    default combines structural, pointer, and key-candidate bytes
    so adjacent bytes from those classes can form one region.
    Use length bounds to filter rows. A maximum of zero is unbounded.

    Sort by slab offset or length. Use ``after=-1`` for the first
    page. Pass back ``next_after`` to continue with the same sort.
    The cursor is a slab offset for offset order and a rank for
    length order.

    If requested, translate each region into the anchor's view.
    A locked anchor or unsupported coordinate leaves the page
    available with ``jumpable=False``. Set
    ``include_anchor_offsets=False`` to skip opening the anchor.
    Use the offsets with the region filter recorded by the build.
    """
    del session  # stateless; the parameter exists for producer symmetry
    _require_classified(consensus)
    wanted = _parse_class_spec(classes)
    coordinate = _coordinate_of(consensus)
    view_filter = _effective_region_filter(consensus, region_filter)
    limit = max(1, min(int(limit), MAX_REGIONS_PER_PAGE))
    min_length = max(1, int(min_length))
    max_length = max(0, int(max_length))
    if sort not in REGION_SORTS:
        raise CapabilityError(
            f"Unknown sort: {sort!r} (expected one of {', '.join(REGION_SORTS)})")

    anchor: Dict[str, Any] = {
        "dump_path": anchor_path,
        "dump_index": -1,
        "view": anchor_view,
        "jumpable": False,
    }
    locate: Optional[Callable[[int], Tuple[int, int]]] = None
    if anchor_path is not None:
        _require_navigable_view(anchor_view)
        index = consensus.dump_index_for_path(anchor_path)
        if index < 0:
            raise FileNotFoundServiceError(
                f"anchor dump is not part of this consensus: {anchor_path}"
            )
        anchor["dump_index"] = index
        if include_anchor_offsets:
            with ExitStack() as stack:
                source = _open_anchor(
                    stack, anchor_path, key_material_by_path, view_filter)
                # A LOCKED anchor is REPORTED, not fatal — unlike the aligned
                # window, nothing here is read through it, so the regions
                # themselves are unaffected and only the jump offsets are lost.
                from memdiver.core.service_result import KeyStatus

                if KeyStatus.from_source(source).decrypted:
                    locate = _region_locator(
                        consensus, source, coordinate, index, anchor_view,
                    )
                anchor["jumpable"] = locate is not None

    total = consensus.count_regions(
        wanted, min_length=min_length, max_length=max_length,
    )
    classifications = consensus.classifications
    rows: List[Dict[str, Any]] = []
    truncated = False
    after = int(after)
    if sort == "offset":
        for region in consensus.iter_regions(
            wanted, min_length=min_length, max_length=max_length, after=after,
        ):
            if len(rows) == limit:
                # One region past the page: the ONLY honest way to know whether
                # a next page exists without counting past the cursor again.
                truncated = True
                break
            rows.append(_region_row(region, wanted, classifications, locate))
        next_after = int(rows[-1]["slab_start"]) if truncated and rows else -1
    else:
        # RANK-ordered page. `after` is the rank of the last row the caller
        # already has, so the next one starts at `after + 1` — the same
        # exclusive-cursor contract the slab path uses, in the only unit that
        # can page a list whose order is unrelated to slab offsets.
        rank_offset = after + 1 if after >= 0 else 0
        ranked = consensus.rank_regions_by_length(
            wanted, min_length=min_length, max_length=max_length,
            descending=(sort == "length_desc"),
            offset=rank_offset, limit=limit,
        )
        # `rank_regions_by_length` returns one row past the page for exactly
        # this test, mirroring the slab path's lookahead.
        truncated = len(ranked) > limit
        rows = [
            _region_row(region, wanted, classifications, locate)
            for region in ranked[:limit]
        ]
        next_after = rank_offset + len(rows) - 1 if truncated and rows else -1

    return {
        "consensus_id": None,
        "coordinate": coordinate,
        "alignment": consensus.alignment_report.to_dict(),
        "anchor": anchor,
        "classes": [klass.name.lower() for klass in wanted],
        "union": len(wanted) > 1,
        "min_length": min_length,
        "max_length": max_length,
        "sort": sort,
        "after": after,
        "next_after": next_after,
        "total": total,
        "returned": len(rows),
        "truncated": truncated,
        # The WHOLE-BUILD class histogram, so the chip counts beside the list
        # ("key_candidate 1.2M") arrive with the first page instead of costing
        # a second round trip to POST /consensus.
        "counts": consensus.classification_counts(),
        "regions": rows,
        # Jump offsets are in this filter's view (None = unfiltered).
        "region_filter": view_filter,
    }


def class_regions_result(
    session: ToolSession,
    *,
    dump_paths: Optional[Sequence[str]] = None,
    classes: Optional[Sequence[Any]] = None,
    min_length: int = 8,
    max_length: int = 0,
    sort: str = "offset",
    after: int = -1,
    limit: int = DEFAULT_REGIONS_PER_PAGE,
    anchor_path: Optional[str] = None,
    anchor_view: str = "va",
    include_anchor_offsets: bool = True,
    normalize: bool = False,
    key_material_by_path: Optional[Dict[str, Any]] = None,
    region_filter: Optional[str] = None,
    force: bool = False,
    allocator: str = "auto",
    mixed_ok: bool = False,
) -> "ServiceResult":
    """Build a consensus and serve one page of classified regions.

    Use ``mixed_ok`` to permit multiple experiment cohorts. The allocator
    setting is passed to the build. The page reports byte classes.

    The build uses a shared key mapping when all paths supply the
    same mapping. The region lookup uses the anchor's key material.
    Return partial status when requested anchor offsets are unavailable.
    """
    from memdiver.core.service_result import Resolution, ServiceResult, StatusBlock

    paths = [str(p) for p in (dump_paths or [])]
    if len(paths) < 2:
        raise CapabilityError("Need at least 2 dumps to build a consensus")
    cohort = _single_cohort(paths, mixed_ok)

    from memdiver.engine.consensus_service import build_consensus

    consensus = build_consensus(
        paths,
        normalize=normalize,
        key_material=_shared_key_material(paths, key_material_by_path),
        region_filter=_effective_region_filter(None, region_filter),
        force=force,
        allocator=allocator,
    )
    payload = class_regions_from_vector(
        consensus,
        classes=classes,
        min_length=min_length,
        max_length=max_length,
        sort=sort,
        after=after,
        limit=limit,
        anchor_path=anchor_path,
        anchor_view=anchor_view,
        include_anchor_offsets=include_anchor_offsets,
        key_material_by_path=key_material_by_path,
        session=session,
        region_filter=region_filter,
    )
    payload["cohort"] = cohort
    # PARTIAL when an anchor was asked for and could not be answered: the rows
    # are complete but carry no navigable offsets, which is exactly the
    # "answered, but not fully" state the status block exists to name.
    asked_for_offsets = anchor_path is not None and include_anchor_offsets
    resolution = (
        Resolution.PARTIAL
        if asked_for_offsets and not payload["anchor"]["jumpable"]
        else Resolution.OK
    )
    return ServiceResult(payload=payload, status=StatusBlock(
        resolution=resolution, diagnostics=_alignment_diagnostics(consensus)))


# ---------------------------------------------------------------------------
# Anchor-relative consensus (consensus.anchor)
# ---------------------------------------------------------------------------


def _anchor_view_for(source: Any) -> str:
    """``"va"`` when the source has a VA span, else ``"raw"`` (flat files)."""
    has_va = hasattr(source, "va_span_start") and source.va_span_start() is not None
    return "va" if has_va else "raw"


def _explicit_anchor(source: Any, spec: Dict[str, Any]) -> Any:
    """One caller-asserted anchor: ``{dump_path, va}`` or ``{dump_path, offset}``."""
    from memdiver.engine.anchor_consensus import Anchor

    path = str(spec.get("dump_path", ""))
    if (spec.get("va") is None) == (spec.get("offset") is None):
        raise CapabilityError(
            f"anchor for {path!r} needs exactly one of 'va' or 'offset'")
    view = _anchor_view_for(source)
    if spec.get("va") is not None:
        base = source.va_span_start() if view == "va" else None
        if base is None:
            raise CapabilityError(
                f"{path!r} has no VA map; give 'offset' (raw file offset) instead")
        va = int(spec["va"])
        return Anchor(path, va - base, "va", va, "caller-asserted VA")
    return Anchor(path, int(spec["offset"]), view, None,
                  f"caller-asserted {view} offset")


def _needle_anchors(sources: Dict[str, Any], hex_by_path: Dict[str, str],
                    occurrence: int) -> Tuple[List[Any], List[Dict[str, Any]],
                                              Dict[str, int], Dict[str, bool]]:
    """Pick occurrence ``k`` per dump; name dumps lacking it (never dropped).

    The last element flags dumps whose search hit the cap: there the count is
    a lower bound and an occurrence beyond it is "not searched", not absent.
    """
    from memdiver.engine.anchor_consensus import search_needles

    try:
        needles = {p: bytes.fromhex(h) for p, h in hex_by_path.items()}
    except ValueError as exc:
        raise CapabilityError(f"needle is not valid hex: {exc}") from exc
    if any(not n for n in needles.values()):
        raise CapabilityError("needle must not be empty")
    found = {}
    for path, needle in needles.items():
        found.update(search_needles(
            {path: sources[path]}, {path: needle},
            view=_anchor_view_for(sources[path])))
    chosen = [r.anchors[occurrence] for r in found.values()
              if occurrence < len(r.anchors)]
    unanchored = [_missing_occurrence_row(p, r, occurrence)
                  for p, r in found.items() if occurrence >= len(r.anchors)]
    return (chosen, unanchored, {p: len(r.anchors) for p, r in found.items()},
            {p: r.truncated for p, r in found.items()})


def _missing_occurrence_row(path: str, search: Any, occurrence: int) -> Dict[str, Any]:
    reason = (f"occurrence {occurrence} not searched beyond {search.cap} hits"
              if search.truncated else f"occurrence {occurrence} not present")
    return {"dump_path": path, "occurrences": len(search.anchors),
            "reason": reason}


def _anchor_instance_rows(consensus: Any) -> List[Dict[str, Any]]:
    return [{"dump_path": w.anchor.dump_path, "va": w.anchor.va,
             "offset": w.anchor.offset, "view": w.anchor.view,
             "basis": w.anchor.basis, "captured_bytes": w.captured_bytes}
            for w in consensus.instances]


def _anchor_bytes_payload(consensus: Any) -> Dict[str, Any]:
    """Return per-delta class, presence, and value counts.

    Use the first anchor's window as the reference. Encode uncaptured
    reference bytes as ``??`` in ``reference_hex``.
    """
    from memdiver.engine.anchor_consensus import CLASS_NAMES

    ref = consensus.instances[0]
    hex_pairs = [f"{b:02x}" if ok else "??"
                 for b, ok in zip(ref.data, ref.captured.tolist())]
    return {
        "classes": [int(c) for c in consensus.classes],
        "class_names": {str(k): v for k, v in CLASS_NAMES.items()},
        "captured_count": [int(c) for c in consensus.captured_count],
        "distinct_values": [int(c) for c in consensus.distinct_values],
        "reference_hex": "".join(hex_pairs),
    }


def _anchored_sources(
    stack: ExitStack,
    anchors: Optional[Sequence[Dict[str, Any]]],
    needles: Optional[Dict[str, str]],
    occurrence: int,
    mixed_ok: bool,
    keylog: Any = None,
) -> Tuple[Optional[str], Dict[str, Any], List[Any], List[Dict[str, Any]],
           Dict[str, int]]:
    """Open every dump on ``stack`` and resolve one anchor per instance.

    Shared by anchor consensus and the semantic producers (layout proposal,
    model build). Returns ``(cohort, sources, chosen, unanchored,
    alternatives)``; the sources stay live until ``stack`` unwinds. Use
    :func:`_anchored_sources_ex` for the per-dump search-truncation flags.
    """
    return _anchored_sources_ex(stack, anchors, needles, occurrence,
                                mixed_ok, keylog)[:5]


def _anchored_sources_ex(
    stack: ExitStack,
    anchors: Optional[Sequence[Dict[str, Any]]],
    needles: Optional[Dict[str, str]],
    occurrence: int,
    mixed_ok: bool,
    keylog: Any = None,
) -> Tuple[Optional[str], Dict[str, Any], List[Any], List[Dict[str, Any]],
           Dict[str, int], Dict[str, bool]]:
    """:func:`_anchored_sources` plus ``truncated`` (dump -> search capped).

    ``keylog`` is a :class:`memdiver.app.keylog_input.KeylogAnchoring`: the
    third anchor mode. Its needles are resolved from the key log against the
    opened dumps and the object is filled in with the per-dump resolution.
    """
    if sum(x is not None for x in (anchors, needles, keylog)) != 1:
        raise CapabilityError("pass exactly one of 'anchors', 'needles' or 'keylog'")
    if occurrence < 0:
        raise CapabilityError("occurrence must be >= 0")
    if keylog is not None:
        paths = [str(p) for p in keylog.dump_paths]
    elif anchors is not None:
        paths = list(dict.fromkeys(str(a.get("dump_path", "")) for a in anchors))
    else:
        paths = [str(p) for p in (needles or {})]
    cohort = _single_cohort(paths, mixed_ok)
    sources = {p: _open_one(stack, p, None) for p in paths}
    unanchored: List[Dict[str, Any]] = []
    alternatives: Dict[str, int] = {}
    truncated: Dict[str, bool] = {}
    if keylog is not None:
        keylog.resolve(sources, _anchor_view_for)
        unanchored = keylog.unanchored
        chosen, more, alternatives, truncated = (
            _needle_anchors(sources, keylog.needles, int(occurrence))
            if keylog.needles else ([], [], {}, {}))
        unanchored = unanchored + more
    elif anchors is not None:
        chosen = [_explicit_anchor(sources[str(a.get("dump_path", ""))], a)
                  for a in anchors]
    else:
        chosen, unanchored, alternatives, truncated = _needle_anchors(
            sources, needles or {}, int(occurrence))
    if len(chosen) < 2:
        raise CapabilityError(
            f"need at least 2 anchored instances, got {len(chosen)}; "
            f"unanchored: {[u['dump_path'] for u in unanchored]}"
            + (f" ({unanchored[0]['reason']})" if unanchored else ""))
    return cohort, sources, chosen, unanchored, alternatives, truncated


def _restrict_to_dumps(items: Any, dump_paths: Optional[Sequence[str]]
                       ) -> Tuple[Any, List[str]]:
    """Keep entries naming a dump in ``dump_paths``; also return the dropped
    paths so the caller can REPORT them (never a silent drop)."""
    if dump_paths is None or items is None:
        return items, []
    wanted = {str(p) for p in dump_paths}
    if isinstance(items, dict):
        kept = {p: v for p, v in items.items() if str(p) in wanted}
        return kept, [str(p) for p in items if str(p) not in wanted]
    kept_items = [a for a in items if str(a.get("dump_path", "")) in wanted]
    dropped = [str(a.get("dump_path", "")) for a in items
               if str(a.get("dump_path", "")) not in wanted]
    return kept_items, list(dict.fromkeys(dropped))


def _keylog_anchoring(keylog: Any, dump_paths: Optional[Sequence[str]],
                      anchor_label: Optional[str],
                      related_labels: Optional[Sequence[str]]) -> Any:
    """The key-log anchoring request, or None when ``keylog`` is not given."""
    if keylog is None:
        if anchor_label or related_labels:
            raise CapabilityError("anchor_label / related_labels need 'keylog'")
        return None
    from memdiver.app.keylog_input import KeylogAnchoring

    if not dump_paths:
        raise CapabilityError("'keylog' anchoring needs dump_paths")
    return KeylogAnchoring(keylog, [str(p) for p in dump_paths], anchor_label,
                           related_labels)


def anchor_consensus_result(
    session: ToolSession,
    *,
    dump_paths: Optional[Sequence[str]] = None,
    anchors: Optional[Sequence[Dict[str, Any]]] = None,
    needles: Optional[Dict[str, str]] = None,
    occurrence: int = 0,
    delta_start: int = -256,
    length: int = 768,
    min_instances: Optional[int] = None,
    include_bytes: bool = False,
    mixed_ok: bool = False,
    keylog: Optional[Dict[str, Any]] = None,
    anchor_label: Optional[str] = None,
    related_labels: Optional[Sequence[str]] = None,
) -> "ServiceResult":
    """Compare windows at equal offsets from each capture's anchor.

    Supply exactly one anchor mode. Use explicit virtual addresses or
    offsets, a hex needle per dump, or an NSS key log. For needles,
    ``occurrence`` selects a zero-based match in each dump. The key-log
    mode needs ``dump_paths`` and reports the session resolution and
    suggested meanings. It reports missing and ambiguous matches.

    At least two anchored instances are required. Use ``delta_start``
    and ``length`` to choose the window. Only captured bytes contribute.
    The result lists unanchored dumps, occurrence counts, and capped
    searches. Set ``include_bytes`` for per-byte classes and reference
    hex. Set ``mixed_ok`` to accept multiple experiment cohorts.
    """
    from memdiver.core.service_result import Resolution, ServiceResult, StatusBlock
    from memdiver.engine.anchor_consensus import (
        MAX_WINDOW, CLASS_NAMES, anchor_consensus, read_instance)

    if not 0 < int(length) <= MAX_WINDOW:
        raise CapabilityError(f"length must be in [1, {MAX_WINDOW}], got {length}")
    needles, dropped_n = _restrict_to_dumps(needles, dump_paths)
    anchors, dropped_a = _restrict_to_dumps(anchors, dump_paths)
    dropped = list(dict.fromkeys(dropped_n + dropped_a))
    anchoring = _keylog_anchoring(keylog, dump_paths, anchor_label, related_labels)
    with ExitStack() as stack:
        (cohort, sources, chosen, unanchored, alternatives,
         truncated) = _anchored_sources_ex(
            stack, anchors, needles, occurrence, mixed_ok, anchoring)
        windows = [read_instance(sources[a.dump_path], a, int(delta_start),
                                 int(length)) for a in chosen]
    try:
        cons = anchor_consensus(windows, delta_start=int(delta_start),
                                min_instances=min_instances)
    except ValueError as exc:
        raise CapabilityError(str(exc)) from exc
    counts = {name: int((cons.classes == code).sum())
              for code, name in CLASS_NAMES.items()}
    payload: Dict[str, Any] = {
        "cohort": cohort,
        "delta_start": cons.delta_start, "length": cons.length,
        "min_instances": cons.min_instances, "occurrence": int(occurrence),
        "instances": _anchor_instance_rows(cons), "unanchored": unanchored,
        "alternatives": alternatives, "alternatives_truncated": truncated,
        "outside_dump_paths": dropped, "regions": cons.regions(),
        "class_counts": counts, "warnings": list(cons.warnings),
    }
    if include_bytes:
        payload.update(_anchor_bytes_payload(cons))
    if anchoring is not None:
        payload.update(anchoring.payload())
    resolution = Resolution.PARTIAL if unanchored else Resolution.OK
    return ServiceResult(payload=payload, status=StatusBlock(
        resolution=resolution))

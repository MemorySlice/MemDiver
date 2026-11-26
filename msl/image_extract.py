"""Extract one process from a full memory image into an MSL file.

The input is an OPEN process-view :class:`~memdiver.core.image.sources.Vol3LayerSource`.
Create regions from the process mappings and record each page state from
the view. Read bytes for captured pages. Skip mappings above the page map
limit. The writer can split a large region across blocks.

When the caller hands over the process's classified frames (:class:`MemberFrameClasses`, from
``core.image.page_sharing``), each region's per-page share class is appended as the
``memdiver.shareclass/1`` block in an extension segment (:mod:`memdiver.msl.share_classes`);
the capture segment is the same either way.

When the caller hands over the process's threads (:class:`ImportedThread` values, from
``core.image.thread_regs``), one Thread Context block per thread (spec §5.7) precedes the
first memory region; without them no Thread Context block is written.
"""

from __future__ import annotations

import bisect

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from memdiver.msl.enums import (
    ArchType, OSType, PageState, Protection, RegionType, SourceFormat, VasNameSource,
)
from memdiver.msl.import_threads import ImportedThread, add_thread_contexts
from memdiver.msl.importer import _looks_like_image
from memdiver.msl.share_classes import (  # noqa: F401 - MemberFrameClasses re-exported
    MemberFrameClasses, RegionShareClasses, ShareClassMap, runs_from_pages)
from memdiver.msl.source_format import IMAGE_EXTRACT_NOTE_MARKER
from memdiver.msl.types import MslVasEntry, PhysicalRange
from memdiver.msl.writer import ModuleEntrySpec, MslWriter

PAGE_SIZE_LOG2 = 12
PAGE_SIZE = 1 << PAGE_SIZE_LOG2
#: Same bound as the importers' dense page-map cap (~64 GiB at 4 KiB).
MAX_VMA_PAGES = 1 << 24

_STATE_FOR_RUN = {"captured": PageState.CAPTURED, "failed": PageState.FAILED,
                  "not_resident": PageState.NOT_RESIDENT}


@dataclass(frozen=True)
class ExtractResult:
    """Describe the MSL output and count bytes and records by capture state."""

    output_path: Path
    pid: int
    regions_written: int
    captured_bytes: int
    state_bytes: Dict[str, int]
    physical_ranges: int
    modules_written: int = 0
    skipped_vmas: int = 0
    #: Regions described by the share-class block (0 = no block written).
    share_class_regions: int = 0
    #: Thread Context blocks written (0 = none).
    thread_contexts: int = 0


def extract_process_to_msl(
    source: Any,
    output_path: Path,
    *,
    note_fields: Dict[str, str],
    physical_ranges: Optional[Sequence[PhysicalRange]] = None,
    frame_classes: Optional[MemberFrameClasses] = None,
    threads: Optional[Sequence[ImportedThread]] = None,
    checkpoint: Optional[Callable[[], None]] = None,
) -> ExtractResult:
    """Write an open process view to *output_path* and return its coverage.

    Preserve the virtual addresses and distinguish captured, unreadable,
    and nonresident pages. The result counts mappings that exceed the
    page map limit separately as skipped.

    Supply *frame_classes* to add a share-class extension. Supply *threads*
    to write one Thread Context block per thread before the memory regions.
    The optional *checkpoint* callback can stop a long extraction.
    """
    output_path = Path(output_path)
    layer = source.metadata().get("layer", {})
    pid = int(layer.get("pid", source.descriptor.pid or 0))
    vmas = sorted(source.vmas(), key=lambda v: v.start)
    runs = source.layer_runs()

    writer = MslWriter(output_path, pid=pid, os_type=OSType.LINUX,
                       arch_type=ArchType.X86_64, imported=True)
    modules = _module_specs(vmas)
    if modules:
        writer.add_module_list_index(modules)
    # Thread contexts precede the first Memory Region (spec §5.7).
    thread_count = add_thread_contexts(writer, threads) if threads else 0

    totals = {name: 0 for name in _STATE_FOR_RUN}
    vas_entries: List[MslVasEntry] = []
    written = skipped = 0
    region_uuids: List[Tuple[Any, Any, int]] = []  # (uuid, vma, pages)
    for vma in vmas:
        if checkpoint:
            checkpoint()
        region_type = _region_type(vma)
        protection = _protection(vma.protection)
        vas_entries.append(MslVasEntry(
            vma.start, _page_aligned_size(vma), protection, region_type, vma.name,
            int(VasNameSource.SOURCE_METADATA)))
        pages = _page_count(vma)
        if pages > MAX_VMA_PAGES:
            skipped += 1
            continue
        states = _page_states(vma, runs, pages)
        _tally(totals, states)
        region_uuid = writer.add_memory_region_source(
            vma.start, pages * PAGE_SIZE, _captured_reader(source, vma, states, checkpoint),
            protection=protection, region_type=region_type,
            page_size_log2=PAGE_SIZE_LOG2, page_states=states)
        region_uuids.append((region_uuid, vma, pages))
        written += 1

    writer.add_vas_map(vas_entries)
    if physical_ranges:
        writer.add_physical_memory_map(physical_ranges)
    writer.add_import_provenance(
        source_format=SourceFormat.OTHER, tool_name="memdiver",
        orig_file_size=source.size_for("raw"),
        note=_note(note_fields, layer, pid))
    writer.add_end_of_capture()
    share_regions = 0
    if frame_classes is not None:
        share_map = share_class_map(pid, frame_classes, region_uuids)
        writer.add_share_class_map(share_map)
        share_regions = len(share_map.regions)
    writer.write_streaming()  # read_chunk runs here: the source must stay open
    return ExtractResult(
        output_path=output_path, pid=pid, regions_written=written,
        captured_bytes=totals["captured"], state_bytes=totals,
        physical_ranges=len(physical_ranges or ()), modules_written=len(modules),
        skipped_vmas=skipped, share_class_regions=share_regions,
        thread_contexts=thread_count)


# -- share classes ----------------------------------------------------------------

def share_class_map(pid: int, frame_classes: MemberFrameClasses,
                    regions: Sequence[Tuple[Any, Any, int]]) -> ShareClassMap:
    """The share-class map of the written regions (``(uuid, vma, pages)`` each)."""
    pages = sorted(frame_classes.pages, key=lambda p: int(p.va))
    starts = [int(p.va) for p in pages]
    described = tuple(
        RegionShareClasses(region_uuid, vma.start, runs_from_pages(
            vma.start, count, _pages_in(pages, starts, vma.start, count), PAGE_SIZE))
        for region_uuid, vma, count in regions)
    return ShareClassMap(pid, tuple(int(m) for m in frame_classes.member_pids), described,
                         PAGE_SIZE_LOG2)


def _pages_in(pages: Sequence[Any], starts: Sequence[int], base: int,
              count: int) -> Sequence[Any]:
    """Pages starting in ``[base, base + count pages)`` plus one that starts before it."""
    lo = max(bisect.bisect_right(starts, base) - 1, 0)
    hi = bisect.bisect_left(starts, base + count * PAGE_SIZE)
    return pages[lo:hi]


# -- classification ---------------------------------------------------------------

def _region_type(vma: Any) -> int:
    if vma.is_heap:
        return int(RegionType.HEAP)
    if vma.name.startswith("[stack"):
        return int(RegionType.STACK)
    if vma.file_backed:
        return int(RegionType.IMAGE if _looks_like_image(vma.name)
                   else RegionType.MAPPED_FILE)
    return int(RegionType.ANONYMOUS)


def _protection(rwx: str) -> int:
    bits = 0
    for flag, bit in (("r", Protection.READ), ("w", Protection.WRITE),
                      ("x", Protection.EXECUTE)):
        if flag in rwx:
            bits |= int(bit)
    return bits


def _module_specs(vmas: Sequence[Any]) -> List[ModuleEntrySpec]:
    """One module per distinct file-backed path: the span of all its VMAs."""
    spans: Dict[str, Tuple[int, int]] = {}
    for vma in vmas:
        if vma.file_backed and vma.name.startswith("/"):
            lo, hi = spans.get(vma.name, (vma.start, vma.end))
            spans[vma.name] = (min(lo, vma.start), max(hi, vma.end))
    return [ModuleEntrySpec(base_addr=lo, module_size=hi - lo, path=path)
            for path, (lo, hi) in spans.items()]


# -- page states ------------------------------------------------------------------

def _page_count(vma: Any) -> int:
    return (vma.end - vma.start + PAGE_SIZE - 1) // PAGE_SIZE


def _page_aligned_size(vma: Any) -> int:
    return _page_count(vma) * PAGE_SIZE


def _page_states(vma: Any, runs: Sequence[Any], pages: int) -> bytearray:
    """Per-page states; a page is only CAPTURED/NOT_RESIDENT if one run covers it fully.

    Pages no run covers have unknown content: FAILED (never claimed to be zero).
    """
    states = bytearray([int(PageState.FAILED)]) * pages
    lo, hi = vma.start, vma.start + pages * PAGE_SIZE
    for run in runs:
        if run.end <= lo or run.start >= hi:
            continue
        first = max(run.start, lo)
        first_page = (first - lo + PAGE_SIZE - 1) // PAGE_SIZE
        last_page = (min(run.end, hi) - lo) // PAGE_SIZE
        if last_page > first_page:
            code = int(_STATE_FOR_RUN[run.state.value])
            states[first_page:last_page] = bytes([code]) * (last_page - first_page)
    return states


def _tally(totals: Dict[str, int], states: bytearray) -> None:
    for name, state in _STATE_FOR_RUN.items():
        totals[name] += states.count(int(state)) * PAGE_SIZE


def _captured_reader(source: Any, vma: Any, states: bytearray, checkpoint=None):
    """``read_chunk(offset, length)`` over the region's captured-page byte stream."""
    spans: List[Tuple[int, int, int]] = []  # (stream_offset, va, length)
    stream = 0
    page, count = 0, len(states)
    captured = int(PageState.CAPTURED)
    while page < count:
        if states[page] != captured:
            page += 1
            continue
        end = page
        while end < count and states[end] == captured:
            end += 1
        length = (end - page) * PAGE_SIZE
        spans.append((stream, vma.start + page * PAGE_SIZE, length))
        stream += length
        page = end

    def read_chunk(offset: int, length: int) -> bytes:
        if checkpoint:
            checkpoint()
        out = bytearray()
        for span_off, va, span_len in spans:
            lo, hi = max(offset, span_off), min(offset + length, span_off + span_len)
            if lo < hi:
                out += source.read_location(va + (lo - span_off), hi - lo).data
        return bytes(out)

    return read_chunk


# -- provenance -------------------------------------------------------------------

def _note(note_fields: Dict[str, str], layer: Dict[str, Any], pid: int) -> str:
    fields = dict(note_fields)
    fields.setdefault("pid", str(pid))
    if "comm" in layer:
        fields.setdefault("comm", str(layer["comm"]))
    if "process_dtb" in layer:
        fields.setdefault("dtb", f"{int(layer['process_dtb']):#x}")
    return f"{IMAGE_EXTRACT_NOTE_MARKER}; " + "; ".join(
        f"{k}={v}" for k, v in fields.items())

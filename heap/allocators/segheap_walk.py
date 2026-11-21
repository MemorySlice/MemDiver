"""Process-level walk of every Windows segment heap: discovery, keys, ranges, blocks.

:func:`discover_segment_heaps` finds the heaps -- a page-granular scan for the
``0xDDEEDDEE`` signature (the primary path: a minidump-derived ``.msl`` keeps no
PEB) plus ``PEB.ProcessHeaps`` when a stored TEB leads to it -- and accepts a
header only when a layout profile's self-pointers hold. :func:`walk_process`
then walks every accepted heap's page segments, derives the process-global
HeapKey and LfhKey symbol-free, and walks the VS and LFH subsegments.

The result (:class:`SegmentHeapProcess`) is allocator-neutral data;
:mod:`.segheap` maps it onto :class:`~memdiver.heap.model.HeapLayout`.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from memdiver.heap.allocators import segheap_layouts as L
from memdiver.heap.allocators.segheap_backend import (RANGE_KIND_LFH, RANGE_KIND_VS,
                                                      LargeAllocation, PageRange,
                                                      PageSegment, page_ranges,
                                                      page_segments,
                                                      walk_large_allocations)
from memdiver.heap.allocators.segheap_keys import HeapKeyResult, derive_heap_key
from memdiver.heap.allocators.segheap_lfh import (LfhSubsegment, read_bitmap,
                                                  read_lfh_subsegment,
                                                  select_bitmap_layout, solve_lfh_key)
from memdiver.heap.allocators.segheap_vs import VsSubsegment, walk_vs_subsegment
from memdiver.heap.allocators.winheap_common import (PAGE_SIZE, PebHeaps, WinReader,
                                                     context_cache, heap_signature_hits,
                                                     peb_process_heaps, reader_in_context)
from memdiver.heap.registry import DetectContext

#: Heap roles (:attr:`SegmentHeap.role`).
ROLE_PROCESS = "process"
ROLE_METADATA = "metadata"
ROLE_UNLISTED = "unlisted"
ROLE_UNKNOWN = "unknown"

LFH_KEY_REFUSED = "LfhKey: no unique symbol-free candidate"
BITMAP_REFUSED = "LFH block bitmap fits no known layout"


@dataclass
class SegmentHeap:
    """One accepted segment heap and its walk."""

    va: int
    profile: L.SegHeapProfile
    role: str
    in_peb: Optional[bool]
    global_flags: int
    segments: List[PageSegment] = field(default_factory=list)
    ranges: List[PageRange] = field(default_factory=list)
    missing_descriptors: int = 0
    notes: List[str] = field(default_factory=list)
    vs: List[VsSubsegment] = field(default_factory=list)
    lfh: Dict[int, LfhSubsegment] = field(default_factory=dict)
    bitmaps: Dict[int, List[int]] = field(default_factory=dict)
    large: List[LargeAllocation] = field(default_factory=list)
    large_refusal: Optional[str] = None


@dataclass(frozen=True)
class Discovery:
    """Accepted heap headers and refused candidates of one process."""

    heaps: Tuple[Tuple[int, L.SegHeapProfile], ...]
    refused: Tuple[Tuple[int, str], ...]
    peb: Optional[PebHeaps]
    scan_hits: int


@dataclass
class SegmentHeapProcess:
    """Every segment heap of a process plus the process-global key outcomes."""

    discovery: Discovery
    heaps: List[SegmentHeap]
    heap_key: HeapKeyResult
    lfh_key: Optional[int] = None
    lfh_key_survivors: int = 0
    lfh_subsegments: int = 0
    bitmap_layouts: Dict[str, Optional[str]] = field(default_factory=dict)
    diagnostics: List[str] = field(default_factory=list)


# -- discovery -----------------------------------------------------------------------


def discover_segment_heaps(ctx: DetectContext) -> Discovery:
    """Signature-scanned and PEB-listed heap headers, validated by profile (cached)."""
    return context_cache(ctx, "segheap_discovery", lambda: _discover(ctx))


def _discover(ctx: DetectContext) -> Discovery:
    reader = reader_in_context(ctx)
    hits = heap_signature_hits(ctx, L.SEGMENT_HEAP_SIGNATURE, PAGE_SIZE)
    hit_set = set(hits)
    peb = peb_process_heaps(ctx)
    candidates = sorted(hit_set | set(peb.heaps if peb else ()))
    accepted: List[Tuple[int, L.SegHeapProfile]] = []
    refused: List[Tuple[int, str]] = []
    for va in candidates:
        profile, reason = L.identify_profile(reader, va)
        if profile is not None:
            accepted.append((va, profile))
        elif va in hit_set or reader.u32(va + L.SIGNATURE_OFFSET) == L.SEGMENT_HEAP_SIGNATURE:
            refused.append((va, reason or L.UNKNOWN_PROFILE_REASON))
    return Discovery(tuple(accepted), tuple(refused), peb, len(hits))


def _role(global_flags: int, in_peb: Optional[bool]) -> str:
    if global_flags == L.METADATA_HEAP_GLOBAL_FLAGS:
        return ROLE_METADATA
    if in_peb is None:
        return ROLE_UNKNOWN
    return ROLE_PROCESS if in_peb else ROLE_UNLISTED


# -- the walk ------------------------------------------------------------------------


def walk_process(ctx: DetectContext) -> SegmentHeapProcess:
    """Walk every accepted segment heap of *ctx* (cached per context)."""
    return context_cache(ctx, "segheap_process", lambda: _walk(ctx))


def _walk(ctx: DetectContext) -> SegmentHeapProcess:
    reader = reader_in_context(ctx)
    discovery = discover_segment_heaps(ctx)
    bases = {r.va for r in ctx.regions} if ctx.regions else None
    heaps = [_backend(reader, va, profile, discovery.peb, bases)
             for va, profile in discovery.heaps]
    segments = [s for h in heaps for s in h.segments]
    vs_subs = [r.va for h in heaps for r in h.ranges if r.kind == RANGE_KIND_VS]
    process = SegmentHeapProcess(discovery, heaps,
                                 derive_heap_key(reader, segments, vs_subs))
    if process.heap_key.key is not None:
        for heap in heaps:
            _walk_vs(reader, heap, process.heap_key.key)
    elif heaps:
        process.diagnostics.append(f"HeapKey refused: {process.heap_key.refusal}; "
                                   "VS and backend ranges are reported opaque")
    _walk_lfh(reader, process)
    return process


def _backend(reader: WinReader, va: int, profile: L.SegHeapProfile,
             peb: Optional[PebHeaps], bases: Optional[set]) -> SegmentHeap:
    flags = reader.u32(va + L.GLOBAL_FLAGS_OFFSET) or 0
    in_peb = (va in peb.heaps) if peb is not None else None
    heap = SegmentHeap(va, profile, _role(flags, in_peb), in_peb, flags)
    heap.segments, heap.notes = page_segments(reader, va, profile)
    for segment in heap.segments:
        ranges, missing = page_ranges(reader, segment)
        heap.ranges += ranges
        heap.missing_descriptors += missing
    heap.large, heap.large_refusal = walk_large_allocations(reader, va, bases)
    return heap


def _walk_vs(reader: WinReader, heap: SegmentHeap, key: int) -> None:
    for page_range in heap.ranges:
        if page_range.kind != RANGE_KIND_VS:
            continue
        walked = walk_vs_subsegment(reader, page_range.va, key)
        if walked is None:
            heap.notes.append("VS subsegment with a bad signature")
        else:
            heap.vs.append(walked)


def _walk_lfh(reader: WinReader, process: SegmentHeapProcess) -> None:
    subs: List[Tuple[SegmentHeap, LfhSubsegment]] = []
    for heap in process.heaps:
        for page_range in heap.ranges:
            if page_range.kind == RANGE_KIND_LFH:
                sub = read_lfh_subsegment(reader, page_range.va, page_range.used_len,
                                          heap.profile.lfh_bitmap)
                if sub is not None:
                    subs.append((heap, sub))
    process.lfh_subsegments = len(subs)
    if not subs:
        return
    process.lfh_key, process.lfh_key_survivors = solve_lfh_key([s for _h, s in subs])
    if process.lfh_key is None:
        process.diagnostics.append(f"{LFH_KEY_REFUSED} ({process.lfh_key_survivors} "
                                   f"survivors over {len(subs)} subsegments); LFH "
                                   "subsegments are reported opaque")
        return
    for heap, sub in subs:
        if sub.decodes_under(process.lfh_key):
            heap.lfh[sub.va] = sub
            words = read_bitmap(reader, sub)
            if words is not None:
                heap.bitmaps[sub.va] = words
    _select_layouts(process)


def _select_layouts(process: SegmentHeapProcess) -> None:
    by_profile: Dict[str, Tuple[L.SegHeapProfile, Dict[int, Tuple[LfhSubsegment, List[int]]]]] = {}
    for heap in process.heaps:
        entry = by_profile.setdefault(heap.profile.name, (heap.profile, {}))
        for va, words in heap.bitmaps.items():
            entry[1][va] = (heap.lfh[va], words)
    for name, (profile, bitmaps) in by_profile.items():
        layout = select_bitmap_layout(bitmaps, profile.bitmap_layout) if bitmaps else None
        process.bitmap_layouts[name] = layout
        if bitmaps and layout is None:
            process.diagnostics.append(f"{BITMAP_REFUSED} ({name}); LFH block states "
                                       "are unknown")


__all__ = [
    "BITMAP_REFUSED", "Discovery", "LFH_KEY_REFUSED", "ROLE_METADATA", "ROLE_PROCESS",
    "ROLE_UNKNOWN", "ROLE_UNLISTED", "SegmentHeap", "SegmentHeapProcess",
    "discover_segment_heaps", "walk_process",
]

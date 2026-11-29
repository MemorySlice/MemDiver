"""Windows segment heap (``_SEGMENT_HEAP``): detection, chunks, census.

Map the segment heaps found by :mod:`.segheap_walk` to a
:class:`~memdiver.heap.model.HeapLayout`. In the verified Windows 11
build 26200 captures, every examined process used a segment heap as
its main process heap.

* **LFH blocks** -- headerless; ``bin = "seg_lfh_<size>"``, busy blocks are
  ``in_use`` with ``user_len = BlockSize - UnusedBytes``; free blocks are ``free``
  with ``extra["residue"] = True`` (their bytes are the previous allocation's);
  the subsegment header + bitmap is one ``ALLOCATOR_META`` chunk;
* **VS chunks** -- 16-byte encoded header (``CHUNK_HEADER``), user data after it;
  a free chunk's ``[8, 0x20)`` is its red-black node (``FREE_LINK``);
* **backend blocks** (``0x03`` ranges) and **free page ranges** (``0x02``);
* **large allocations** -- implemented per the spec, **unverified on data**
  (``extra["unverified"] = True``);
* the ``_SEGMENT_HEAP`` header and every page-segment descriptor header are
  ``ALLOCATOR_META``; every chunk of the heap manager's **metadata heap**
  (``GlobalFlags == 0x2400000``) is ``ALLOCATOR_META`` too, never user data.

Each chunk carries ``extra`` = ``component`` (``lfh``/``vs``/``backend``/``large``/
``meta``), ``heap_va``, ``heap_role``, ``block_size`` and, for LFH blocks,
``subsegment_va`` / ``index``. Chunks of heaps not listed in the PEB (or of a
process whose PEB is unreachable) have confidence 0.8.

Validation limits: pointer size != 8 / big endian, no ``ntdll.dll`` and
platform != windows, a header no layout profile's self-pointers accept, an
inconsistent / undecodable HeapKey (VS ranges then become opaque ``unknown``
chunks at confidence 0.3; backend ranges stay ``seg_backend`` blocks, judged at
confidence 0.3), no unique LfhKey (LFH ranges opaque), a
bitmap no layout fits (LFH block states ``unknown``).

``coverage["segment_heap"]`` is the census (heaps, roles, profiles, key
derivation outcomes -- never key values -- VS/LFH/backend counts and the share of
captured private memory the heaps explain).

The layout also carries the process's NT heap chunks (tagged
``extra["allocator"] = "nt_heap"``; see :mod:`.winheap_composite`).
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from memdiver.heap.allocators import segheap_census, winheap_composite
from memdiver.heap.allocators import segheap_layouts as L
from memdiver.heap.allocators.segheap_backend import (RANGE_KIND_BACKEND, RANGE_KIND_FREE,
                                                      RANGE_KIND_LFH, RANGE_KIND_VS,
                                                      LargeAllocation, PageRange)
from memdiver.heap.allocators.segheap_lfh import LfhSubsegment, bitmap_bits
from memdiver.heap.allocators.segheap_vs import VsChunk, VsSubsegment
from memdiver.heap.allocators.segheap_walk import (ROLE_METADATA, ROLE_PROCESS,
                                                   SegmentHeap, SegmentHeapProcess,
                                                   discover_segment_heaps, walk_process)
from memdiver.heap.allocators.winheap_common import (FieldReader, gate_refusal,
                                                     reader_in_context, refusal_evidence,
                                                     refused_layout)
from memdiver.heap.memory import VaMemory
from memdiver.heap.model import (AllocatorKind, ChunkState, Evidence, HeapArena,
                                 HeapChunk, HeapLayout, HeapRegion, HeapRole)
from memdiver.heap.registry import DetectContext, DetectFn, DetectScore, ParseFn, ParseOptions

SEGMENT_HEAP_KIND = AllocatorKind.SEGMENT_HEAP
COMPONENT_LFH, COMPONENT_VS = "lfh", "vs"
COMPONENT_BACKEND, COMPONENT_LARGE, COMPONENT_META = "backend", "large", "meta"
REGION_PAGE_SEGMENT, REGION_LARGE = "seg_page_segment", "seg_large"
#: Confidence of chunks of a heap the PEB does not list.
UNLISTED_CONFIDENCE = 0.8
#: Confidence of an opaque, descriptor-only range (a key was refused).
OPAQUE_CONFIDENCE = 0.3
NO_HEAP_DIAGNOSTIC = "no segment heap: no 0xDDEEDDEE header passed the self-pointer checks"
#: Score when the PEB names a different (NT) heap as the process heap.
SECONDARY_SCORE = 0.5


# -- chunk builders --------------------------------------------------------------------


class _HeapChunks:
    """The chunks of one walked :class:`SegmentHeap`."""

    def __init__(self, heap: SegmentHeap, process: SegmentHeapProcess, reader: Any):
        self.heap, self.process, self.reader = heap, process, reader
        self.meta = heap.role == ROLE_METADATA
        self.confidence = 1.0 if heap.role in (ROLE_PROCESS, ROLE_METADATA) else UNLISTED_CONFIDENCE
        self.chunks: List[HeapChunk] = []

    def _extra(self, component: str, **fields: Any) -> Dict[str, Any]:
        extra: Dict[str, Any] = {"allocator": SEGMENT_HEAP_KIND.value, "component": component,
                                 "heap_va": self.heap.va, "heap_role": self.heap.role}
        extra.update(fields)
        if self.meta:
            extra["meta"] = True
        return extra

    def _add(self, va: int, size: int, state: ChunkState, *, header_len: int = 0,
             user_len: Optional[int] = None, bin_name: str, extra: Dict[str, Any],
             roles: Optional[Tuple[Tuple[int, int, HeapRole], ...]] = None,
             confidence: Optional[float] = None) -> None:
        self.chunks.append(HeapChunk(
            va=va, size=size, state=state, header_len=header_len, user_va=va + header_len,
            user_len=size - header_len if user_len is None else user_len, bin=bin_name,
            extra=extra, roles=None if self.meta else roles, arena_id=self.heap.va,
            confidence=self.confidence if confidence is None else confidence))

    def _meta(self, va: int, size: int, bin_name: str, **fields: Any) -> None:
        extra = self._extra(COMPONENT_META, **fields)
        extra["meta"] = True
        self._add(va, size, ChunkState.IN_USE, header_len=size, user_len=0,
                  bin_name=bin_name, extra=extra)

    def build(self) -> List[HeapChunk]:
        heap = self.heap
        self._meta(heap.va, heap.profile.heap_size, "seg_heap_header",
                   profile=heap.profile.name)
        for segment in heap.segments:
            self._meta(segment.va, segment.header_len, "seg_page_segment_header",
                       context=segment.context.index)
        vs = {sub.va: sub for sub in heap.vs}
        for page_range in heap.ranges:
            self._range(page_range, vs)
        for alloc in heap.large:
            self._large(alloc)
        return self.chunks

    def _range(self, page_range: PageRange, vs: Dict[int, VsSubsegment]) -> None:
        kind = page_range.kind
        lfh_key = self.process.lfh_key
        if kind == RANGE_KIND_VS and page_range.va in vs:
            self._vs(vs[page_range.va])
        elif kind == RANGE_KIND_LFH and lfh_key is not None and page_range.va in self.heap.lfh:
            self._lfh(self.heap.lfh[page_range.va], lfh_key)
        elif kind == RANGE_KIND_BACKEND:
            confidence = None if self.process.heap_key.key is not None else OPAQUE_CONFIDENCE
            self._add(page_range.va, page_range.size, ChunkState.IN_USE,
                      user_len=page_range.used_len, bin_name="seg_backend",
                      extra=self._extra(COMPONENT_BACKEND, block_size=page_range.size,
                                        range_flags=page_range.range_flags),
                      confidence=confidence)
        elif kind == RANGE_KIND_FREE:
            self._add(page_range.va, page_range.size, ChunkState.FREE,
                      bin_name="seg_free_range",
                      extra=self._extra(COMPONENT_BACKEND, block_size=page_range.size,
                                        range_flags=page_range.range_flags, residue=True))
        else:
            self._opaque(page_range)

    def _opaque(self, page_range: PageRange) -> None:
        component = {RANGE_KIND_VS: COMPONENT_VS, RANGE_KIND_LFH: COMPONENT_LFH}.get(
            page_range.kind, COMPONENT_BACKEND)
        self._add(page_range.va, page_range.size, ChunkState.UNKNOWN,
                  bin_name=f"seg_{page_range.kind}_range", confidence=OPAQUE_CONFIDENCE,
                  extra=self._extra(component, block_size=page_range.size, opaque=True,
                                    range_flags=page_range.range_flags))

    # -- VS -------------------------------------------------------------------------------

    def _vs(self, sub: VsSubsegment) -> None:
        self._meta(sub.va, L.VS_SUBSEGMENT_HEADER, "seg_vs_subsegment_header",
                   complete=sub.complete)
        for chunk in sub.chunks:
            self._vs_chunk(chunk, sub.va)
        walked = sub.chunks[-1].va + sub.chunks[-1].size if sub.chunks else sub.va + L.VS_SUBSEGMENT_HEADER
        if not sub.complete and walked < sub.area_end:
            self._add(walked, sub.area_end - walked, ChunkState.UNKNOWN,
                      bin_name="seg_vs_unwalked", confidence=OPAQUE_CONFIDENCE,
                      extra=self._extra(COMPONENT_VS, opaque=True, stop_reason=sub.stop_reason))

    def _vs_chunk(self, chunk: VsChunk, sub: int) -> None:
        header = L.VS_CHUNK_HEADER
        if chunk.allocated:
            self._add(chunk.va, chunk.size, ChunkState.IN_USE, header_len=header,
                      user_len=max(chunk.size - header - chunk.unused_bytes, 0),
                      bin_name="seg_vs", extra=self._extra(
                          COMPONENT_VS, block_size=chunk.size, subsegment_va=sub,
                          unused_bytes=chunk.unused_bytes,
                          page_offset_ok=chunk.page_offset_ok))
            return
        roles = ((8, min(0x18, chunk.size - 8), HeapRole.FREE_LINK),)
        self._add(chunk.va, chunk.size, ChunkState.FREE, header_len=header,
                  bin_name="seg_vs", roles=roles,
                  extra=self._extra(COMPONENT_VS, block_size=chunk.size,
                                    subsegment_va=sub, residue=True))

    # -- LFH ------------------------------------------------------------------------------

    def _lfh(self, sub: LfhSubsegment, key: int) -> None:
        size, first = sub.decode(key)
        layout = self.process.bitmap_layouts.get(self.heap.profile.name)
        words = self.heap.bitmaps.get(sub.va) if layout is not None else None
        self._meta(sub.va, first, "seg_lfh_subsegment_header", block_size=size,
                   block_count=sub.block_count, free_count=sub.free_count,
                   bitmap_layout=layout)
        blocks = self.reader.window(sub.va + first, sub.block_count * size)
        for index in range(sub.block_count):
            bits = bitmap_bits(words, index, layout) if words and layout else None
            self._lfh_block(sub, index, size, first, bits, blocks)

    def _lfh_block(self, sub: LfhSubsegment, index: int, size: int, first: int,
                   bits: Optional[Tuple[bool, bool]], blocks: FieldReader) -> None:
        va = sub.va + first + index * size
        extra = self._extra(COMPONENT_LFH, block_size=size, subsegment_va=sub.va,
                            index=index)
        if bits is None:
            self._add(va, size, ChunkState.UNKNOWN, bin_name=f"seg_lfh_{size}", extra=extra)
        elif bits[0]:
            unused = _lfh_unused(blocks, va, size) if bits[1] else 0
            extra["unused_bytes"] = unused
            self._add(va, size, ChunkState.IN_USE, user_len=size - unused,
                      bin_name=f"seg_lfh_{size}", extra=extra)
        else:
            extra["residue"] = True
            self._add(va, size, ChunkState.FREE, bin_name=f"seg_lfh_{size}", extra=extra)

    # -- large ----------------------------------------------------------------------------

    def _large(self, alloc: LargeAllocation) -> None:
        self._add(alloc.va, alloc.size, ChunkState.IN_USE,
                  user_len=max(alloc.size - alloc.unused_bytes, 0), bin_name="seg_large",
                  extra=self._extra(COMPONENT_LARGE, block_size=alloc.size,
                                    node_va=alloc.node, unverified=True))


def _lfh_unused(blocks: FieldReader, va: int, size: int) -> int:
    """``UnusedBytes`` from the u16 tail of a busy LFH block (*blocks*: its subsegment window)."""
    tail = blocks.u16(va + size - 2)
    if tail is None:
        return 0
    return min(1 if tail & 0x8000 else tail & 0x3FF, size)


# -- layout ----------------------------------------------------------------------------


def _regions(process: SegmentHeapProcess) -> Tuple[HeapRegion, ...]:
    regions = [HeapRegion(s.va, s.size, "", REGION_PAGE_SEGMENT, heap.va)
               for heap in process.heaps for s in heap.segments]
    regions += [HeapRegion(a.va, a.size, "", REGION_LARGE, heap.va)
                for heap in process.heaps for a in heap.large]
    return tuple(regions)


def _arenas(process: SegmentHeapProcess) -> Tuple[HeapArena, ...]:
    return tuple(
        HeapArena(heap.va, f"segment_heap_{heap.role}", va=heap.va,
                  region_vas=tuple(s.va for s in heap.segments),
                  extra={"profile": heap.profile.name, "role": heap.role,
                         "in_peb": heap.in_peb, "global_flags": heap.global_flags})
        for heap in process.heaps)


def build_layout(process: SegmentHeapProcess, ctx: DetectContext,
                 options: ParseOptions) -> HeapLayout:
    """Build a layout and cap the returned chunks. The census covers the full walk."""
    reader = reader_in_context(ctx)
    chunks: List[HeapChunk] = []
    for heap in process.heaps:
        chunks += _HeapChunks(heap, process, reader).build()
    notes = list(process.diagnostics)
    if not process.heaps:
        notes.insert(0, NO_HEAP_DIAGNOSTIC)
    for heap in process.heaps:
        notes += [f"heap {heap.va:#x}: {note}" for note in heap.notes]
    if len(chunks) > options.max_chunks:
        notes.append(f"stopped after {options.max_chunks} chunks")
    census = segheap_census.census(process, chunks, ctx)
    return HeapLayout(
        allocator=SEGMENT_HEAP_KIND, version_hint=_version_hint(process),
        platform=ctx.platform, regions=_regions(process),
        chunks=tuple(chunks[:options.max_chunks]), evidence=tuple(_evidence(process)),
        confidence=segheap_census.confidence(process, census), diagnostics=tuple(notes),
        coverage={"segment_heap": census}, arenas=_arenas(process))


def _version_hint(process: SegmentHeapProcess) -> Optional[str]:
    names = sorted({heap.profile.name for heap in process.heaps})
    return "segment heap (" + ", ".join(names) + ")" if names else None


def _evidence(process: SegmentHeapProcess) -> List[Evidence]:
    found: List[Evidence] = []
    if process.heaps:
        names = ", ".join(sorted({h.profile.name for h in process.heaps}))
        found.append(Evidence("content", f"{len(process.heaps)} segment heaps passed the "
                              f"self-pointer checks ({names})", 1.0))
    found += [refusal_evidence(f"segment heap candidate {va:#x} refused: {reason}")
              for va, reason in process.discovery.refused]
    return found


# -- registry entry points -------------------------------------------------------------


def parse_segment_heap(memory: VaMemory, ctx: DetectContext,
                       options: ParseOptions) -> HeapLayout:
    """Build a segment-heap layout and combine compatible NT heap chunks."""
    refused = gate_refusal(ctx)
    if refused is not None:
        return refused_layout(SEGMENT_HEAP_KIND, ctx, refused)
    layout = build_layout(walk_process(ctx), ctx, options)
    return winheap_composite.with_nt_heap_chunks(layout, ctx, options)


def probe_segment_heap(ctx: DetectContext) -> DetectScore:
    """Content probe: validated segment heap headers in a Windows process.

    Scores 0 (without reading memory) unless ``ntdll.dll`` is mapped or the
    platform is windows, and 0 without a header that passes a profile's
    self-pointer checks. A validated heap scores 1.0, or
    :data:`SECONDARY_SCORE` when the PEB names a different process heap.
    """
    refused = gate_refusal(ctx)
    if refused is not None:
        return refused
    discovery = discover_segment_heaps(ctx)
    evidence = [refusal_evidence(f"segment heap candidate {va:#x} refused: {reason}")
                for va, reason in discovery.refused]
    if not discovery.heaps:
        return DetectScore(0.0, evidence + [refusal_evidence(NO_HEAP_DIAGNOSTIC)])
    heap_vas = {va for va, _p in discovery.heaps}
    names = ", ".join(sorted({p.name for _va, p in discovery.heaps}))
    peb = discovery.peb
    primary = peb is None or peb.process_heap in heap_vas
    score = 1.0 if primary else SECONDARY_SCORE
    evidence.insert(0, Evidence("content", f"{len(heap_vas)} segment heaps passed the "
                                f"self-pointer checks ({names})", score))
    if peb is not None:
        evidence.append(Evidence("peb", "PEB.ProcessHeap is a segment heap" if primary
                                 else "PEB.ProcessHeap is not a segment heap", 0.0))
    return DetectScore(score, evidence)


__all__ = [
    "COMPONENT_BACKEND", "COMPONENT_LARGE", "COMPONENT_LFH", "COMPONENT_META",
    "CENSUS_BLOCKS", "COMPONENT_VS", "DESCRIPTOR_OVERRIDES", "NO_HEAP_DIAGNOSTIC",
    "SEGMENT_HEAP_KIND",
    "build_layout", "parse_segment_heap", "probe_segment_heap",
]


DESCRIPTOR_OVERRIDES: Dict[AllocatorKind, Tuple[DetectFn, ParseFn]] = {
    SEGMENT_HEAP_KIND: (probe_segment_heap, parse_segment_heap),
}
#: Report block of ``coverage["segment_heap"]``. No ``OBJECT_PROVIDERS`` entry:
#: the generic chunk view (``HeapLayoutObjects``) bounds its blocks.
CENSUS_BLOCKS = {SEGMENT_HEAP_KIND: (segheap_census.census_block,)}

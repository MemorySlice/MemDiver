"""Windows NT heap (``_HEAP``): backend entries, LFH blocks and large blocks.

Scan 64 KiB-aligned captured addresses for the NT heap signatures.
When a Thread Environment Block is available, also get candidates from
``PEB.ProcessHeaps``. Validate each candidate's self-pointers before
parsing it. The ``coverage["ntheap"]["refused"]`` list records candidates
that failed validation. For an ARM64 minidump without a TEB, discovery
depends on the scan.

The parser requires a 64-bit little-endian Windows target. A Windows
platform tag or a mapping named ``ntdll.dll`` identifies the target.
See :func:`.winheap_common.gate_refusal`.

CHUNKS (``extra["component"]`` = ``backend`` / ``lfh`` / ``large``):

* backend entry at ``e``: the chunk spans ``[e + 8, e + 8 + Size*16)`` -- the
  first 8 bytes of a ``_HEAP_ENTRY`` (``PreviousBlockPrivateData``) belong to
  the PREVIOUS block's user data, so they stay in the previous chunk;
  ``header_len`` 8, user data from ``e + 0x10``. ``user_len`` is an upper bound
  (the ``UnusedBytes`` rule is not pinned on 26200; the raw byte is in
  ``extra["unused_bytes_raw"]``). ``EXTRA_PRESENT`` blocks end in a 0x10
  ``ALLOCATOR_META`` trailer; free entries carry their ``FreeList`` links as
  ``FREE_LINK`` and ``extra["residue"] = True``;
* LFH block whose ``_HEAP_ENTRY`` is at ``e = UserBlocks + FirstAllocationOffset
  + i*stride``: like a backend entry, the chunk spans ``[e + 8, e + 8 + stride)``
  (``header_len`` 8, user data from ``e + 0x10``, ``user_len = stride - 8`` an
  upper bound); state from ``BusyBitmap``, cross-checked with the header's
  ``UnusedBytes``; a busy block's requested size (``stride - UnusedBytes&0x7f``)
  is ``extra["requested_size"]`` and ``extra["header_ok"]`` records the encoded
  header check. The UserBlocks header + bitmap are ``ALLOCATOR_META``;
* large block (``VirtualAllocdBlocks``): 0x40 header, user data after it.

LFH blocks are verified on the Win10 22H2 (19045) x64 ssh.exe minidumps (see
:mod:`.ntheap_lfh`); large blocks on synthetic fixtures only (no NT heap in the
available Windows dumps had a VirtualAlloc'd block).

The layout also carries the process's segment heap chunks (tagged
``extra["allocator"] = "segment_heap"``; see :mod:`.winheap_composite`).
"""

from __future__ import annotations

import math
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from memdiver.heap.allocators import ntheap_layouts as L
from memdiver.heap.allocators import winheap_common as W
from memdiver.heap.allocators import winheap_composite
from memdiver.heap.allocators.ntheap_backend import (HeapEntry, NtHeap, SegmentWalk,
                                                    parse_nt_heap)
from memdiver.heap.allocators.ntheap_lfh import LfhSubsegment, LfhWalk, walk_lfh
from memdiver.heap.memory import VaMemory
from memdiver.heap.model import (AllocatorKind, CensusBlock, CensusTable, ChunkState,
                                 Evidence, FreeList, HeapArena, HeapChunk, HeapLayout,
                                 HeapRegion, HeapRole, census_hex)
from memdiver.heap.registry import (DetectContext, DetectFn, DetectScore, ParseFn,
                                    ParseOptions)

NTHEAP_ALLOCATOR_KIND = AllocatorKind.NTHEAP
ARENA_KIND = "nt_heap"
REGION_SEGMENT = "nt_segment"
REGION_LARGE = "nt_large"
NO_HEAP_DIAGNOSTIC = "no NT heap: no self-consistent _HEAP header in the captured memory"
#: The PEB's ProcessHeap scores 1.0. When the PEB is unreachable, a validated
#: heap this big (committed) -- or one with an active LFH -- is process-heap-like
#: and scores 1.0 too; small private NT heaps, and every NT heap when the PEB
#: names another (segment) heap, score 0.5 so the segment heap stays the verdict.
PROCESS_HEAP_BYTES = 256 << 10
SMALL_HEAPS_WEIGHT = 0.5


class NtHeapScan:
    """Every NT heap candidate of one process, parsed (or refused) once."""

    def __init__(self, heaps: List[NtHeap], lfh: Dict[int, LfhWalk],
                 process_heap: Optional[int]):
        self.heaps, self.lfh, self.process_heap = heaps, lfh, process_heap

    @property
    def valid(self) -> List[NtHeap]:
        return [h for h in self.heaps if not h.refused]

    @property
    def refused(self) -> List[NtHeap]:
        return [h for h in self.heaps if h.refused]


# -- discovery ----------------------------------------------------------------------------


def _candidates(ctx: DetectContext, reader: W.WinReader) -> Tuple[List[int], Optional[int]]:
    hits = W.heap_signature_hits(ctx, L.SEGMENT_SIGNATURE, L.HEAP_ALIGNMENT)
    peb = W.peb_process_heaps(ctx)
    hits += list(peb.heaps) if peb is not None else []
    found = [va for va in sorted(set(hits))
             if reader.u32(va + L.H_SEGMENT_SIGNATURE) == L.SEGMENT_SIGNATURE
             and reader.u32(va + L.H_SIGNATURE) == L.HEAP_SIGNATURE]
    return found, (peb.process_heap if peb is not None else None)


def _ntdll_data_spans(ctx: DetectContext) -> List[Tuple[int, int]]:
    """Captured writable ``ntdll.dll`` mappings (where ``RtlpLFHKey`` lives)."""
    return [(r.va, r.end) for r in W.ntdll_regions(ctx.regions)
            if r.captured and "w" in r.perms]


def scan_nt_heaps(ctx: DetectContext) -> NtHeapScan:
    """Find and walk validated NT heaps in the supplied capture. Do not cache the result."""
    reader = W.reader_in_context(ctx)
    candidates, process_heap = _candidates(ctx, reader)
    heaps = [parse_nt_heap(reader, va) for va in candidates]
    key_spans = _ntdll_data_spans(ctx)
    lfh = {h.va: walk_lfh(reader, h.frontend.lfh_va, h.mask, key_spans) for h in heaps
           if h.frontend is not None and h.frontend.lfh_va is not None}
    return NtHeapScan(heaps, lfh, process_heap)


def nt_heaps_in_context(ctx: DetectContext) -> NtHeapScan:
    """:func:`scan_nt_heaps`, computed once per context (shared by probe and parse)."""
    return W.context_cache(ctx, "ntheap_scan", lambda: scan_nt_heaps(ctx))


# -- chunks -------------------------------------------------------------------------------


def _common_extra(heap: NtHeap, component: str) -> Dict[str, Any]:
    return {"allocator": NTHEAP_ALLOCATOR_KIND.value, "component": component,
            "heap_va": heap.va}


def _entry_chunk(heap: NtHeap, walk: SegmentWalk, entry: HeapEntry) -> HeapChunk:
    va = entry.va + 8
    size = min(entry.size, walk.committed_end(entry.va) - va)
    busy = entry.busy
    extra = _common_extra(heap, "backend")
    extra.update(entry_va=entry.va, segment_va=walk.va, block_size=entry.size,
                 unused_bytes_raw=entry.unused_raw, segment_offset=entry.segment_offset)
    roles: Tuple[Tuple[int, int, HeapRole], ...] = ()
    if not busy:
        extra["residue"] = True
        roles = ((8, 16, HeapRole.FREE_LINK),) if size >= 0x18 else ()
    elif entry.flags & L.ENTRY_EXTRA_PRESENT and entry.size >= 0x20:
        roles = ((entry.size - 0x18, 0x10, HeapRole.ALLOCATOR_META),)
    return HeapChunk(va=va, size=size, state=ChunkState.IN_USE if busy else ChunkState.FREE,
                     header_len=8, user_va=entry.va + L.ENTRY_SIZE, user_len=size - 8,
                     flags=entry.flags, bin="nt_backend", extra=extra,
                     roles=roles or None, arena_id=heap.va)


def _meta_chunk(heap: NtHeap, va: int, end: int, bin_name: str,
                component: str = "backend", **extra: Any) -> HeapChunk:
    info = _common_extra(heap, component)
    info.update(meta=True, **extra)
    return HeapChunk(va=va, size=end - va, state=ChunkState.IN_USE, header_len=end - va,
                     user_va=end, user_len=0, bin=bin_name, extra=info, arena_id=heap.va)


def _backend_chunks(heap: NtHeap) -> List[HeapChunk]:
    chunks = []
    for walk in heap.segments:
        if walk.first_entry > walk.va:
            name = "nt_heap_header" if walk.va == heap.va else "nt_segment_header"
            chunks.append(_meta_chunk(heap, walk.va, walk.first_entry + 8, name))
        chunks += [_entry_chunk(heap, walk, e) for e in walk.entries]
    return chunks


def _lfh_state(sub: LfhSubsegment, index: int) -> ChunkState:
    busy = None if sub.busy is None else sub.busy[index]
    if busy is None or index in sub.state_conflicts:
        return ChunkState.UNKNOWN
    return ChunkState.IN_USE if busy else ChunkState.FREE


def _lfh_block(heap: NtHeap, sub: LfhSubsegment, index: int, entry: int) -> HeapChunk:
    """The LFH block whose ``_HEAP_ENTRY`` is at *entry* (chunk from ``entry + 8``)."""
    state = _lfh_state(sub, index)
    extra = _common_extra(heap, "lfh")
    extra.update(subsegment_va=sub.va, user_blocks_va=sub.user_blocks, index=index,
                 block_size=sub.stride, entry_va=entry)
    unused = sub.unused[index] if sub.unused is not None else None
    if unused is not None:
        extra["unused_bytes_raw"] = unused
        if state is ChunkState.IN_USE and unused & L.LFH_UNUSED_MASK >= 8:
            extra["requested_size"] = sub.stride - (unused & L.LFH_UNUSED_MASK)
    if sub.header_ok is not None:
        extra["header_ok"] = sub.header_ok[index]
    if state is ChunkState.FREE:
        extra["residue"] = True
    return HeapChunk(va=entry + 8, size=sub.stride, state=state, header_len=8,
                     user_va=entry + L.ENTRY_SIZE, user_len=sub.stride - 8,
                     bin=f"nt_lfh_{sub.stride}", extra=extra, arena_id=heap.va)


def _subsegment_chunks(heap: NtHeap, sub: LfhSubsegment) -> List[HeapChunk]:
    # Same convention as a backend chunk: the host entry's bytes [8, 8 + size).
    start = sub.host.va + 8 if sub.host is not None else sub.user_blocks
    end = (sub.host.va + sub.host.size + 8 if sub.host is not None
           else sub.user_blocks + (sub.span or 0))
    if sub.first_offset is None:
        return [_meta_chunk(heap, start, max(end, sub.user_blocks + L.UD_HEADER),
                            "nt_lfh_subsegment_opaque", "lfh", subsegment_va=sub.va)]
    blocks = sub.block_vas()
    chunks = [_meta_chunk(heap, start, blocks[0] + 8, "nt_lfh_userdata_header", "lfh",
                          subsegment_va=sub.va)]
    chunks += [_lfh_block(heap, sub, i, va) for i, va in enumerate(blocks)]
    tail = blocks[-1] + 8 + sub.stride
    if end > tail:
        chunks.append(_meta_chunk(heap, tail, end, "nt_lfh_tail", "lfh", subsegment_va=sub.va))
    return chunks


def _large_chunks(heap: NtHeap) -> List[HeapChunk]:
    chunks = []
    for block in heap.large_blocks:
        extra = _common_extra(heap, "large")
        extra.update(reserve_size=block.reserve_size, header_flags=block.entry.flags,
                     header_size_field=block.entry.size_units)
        chunks.append(HeapChunk(
            va=block.va, size=block.commit_size, state=ChunkState.IN_USE,
            header_len=L.VALLOC_HEADER, user_va=block.va + L.VALLOC_HEADER,
            user_len=block.commit_size - L.VALLOC_HEADER, flags=block.entry.flags,
            bin="nt_large", extra=extra, arena_id=heap.va))
    return chunks


def heap_chunks(heap: NtHeap, lfh: Optional[LfhWalk]) -> List[HeapChunk]:
    """Build chunks for one validated NT heap. Use LFH blocks in place of their host entry."""
    per_sub = [_subsegment_chunks(heap, sub) for sub in (lfh.subsegments if lfh else [])]
    spans = sorted((chunks[0].va, chunks[-1].end) for chunks in per_sub if chunks)
    backend = [c for c in _backend_chunks(heap) if not W.overlaps_any(spans, c.va, c.end)]
    return backend + [c for chunks in per_sub for c in chunks] + _large_chunks(heap)


# -- layout -------------------------------------------------------------------------------


def _region_name(regions: Sequence[Any], va: int) -> str:
    return next((r.name for r in regions if r.va <= va < r.end), "")


def _selected(heap: NtHeap, ctx: DetectContext, options: ParseOptions) -> bool:
    if options.regions is None:
        return True
    return any(r.va <= heap.va < r.end and options.selects(r) for r in ctx.regions)


def _heap_stats(heap: NtHeap, lfh: Optional[LfhWalk], process_heap: Optional[int]) -> Dict[str, Any]:
    entries = heap.entries()
    busy = sum(1 for e in entries if e.busy)
    frontend = heap.frontend
    stats: Dict[str, Any] = {
        "heap_va": heap.va, "flags": heap.flags, "encoded": heap.encoded,
        "process_heap": heap.va == process_heap,
        "frontend_profile": frontend.profile.name if frontend and frontend.profile else None,
        "frontend_type": frontend.kind if frontend else None,
        "frontend_refusal": frontend.refusal if frontend else None,
        "segments": len(heap.segments),
        "segments_complete": sum(1 for s in heap.segments if s.complete),
        "segment_stops": [s.stop for s in heap.segments if s.stop],
        "ucr_ranges": sum(len(s.ucrs) for s in heap.segments),
        "entries": len(entries), "checksum_ok": sum(1 for e in entries if e.checksum_ok),
        "busy": busy, "free": len(entries) - busy,
        "previous_size_mismatches": sum(s.previous_size_mismatches for s in heap.segments),
        "large_blocks": len(heap.large_blocks),
        "committed_bytes": committed_bytes(heap),
    }
    if heap.free_list is not None:
        stats.update(free_list_nodes=len(heap.free_list.entry_vas),
                     free_list_unmatched=len(heap.free_list.unmatched))
    if lfh is not None:
        stats["lfh"] = _lfh_stats(lfh)
    return stats


def _lfh_stats(lfh: LfhWalk) -> Dict[str, Any]:
    placed = [s for s in lfh.subsegments if s.first_offset is not None]
    checks = [ok for s in placed for ok in (s.header_ok or ()) if ok is not None]
    return {"subsegments": len(lfh.subsegments), "placed": len(placed),
            "opaque": len(lfh.subsegments) - len(placed), "offsets_mode": lfh.offsets_mode,
            "blocks": sum(s.block_count for s in placed),
            "busy": sum(sum(s.busy) for s in placed if s.busy is not None),
            "refused_subsegments": lfh.back_pointer_failures,
            "headers_checked": len(checks), "headers_ok": sum(checks),
            "state_conflicts": sum(len(s.state_conflicts) for s in placed),
            "key_in_ntdll": lfh.key_in_ntdll}


def committed_bytes(heap: NtHeap) -> int:
    """Estimate committed heap bytes from segments and validated large blocks."""
    segments = sum(max(s.last_valid_entry - s.va - s.uncommitted_bytes, 0) for s in heap.segments)
    return segments + sum(b.commit_size for b in heap.large_blocks)


def _free_list(heap: NtHeap) -> Optional[FreeList]:
    check = heap.free_list
    if check is None:
        return None
    return FreeList(kind="nt_freelists", index=0, head_va=check.head_va,
                    chunk_vas=tuple(va + 8 for va in check.entry_vas), decoded=heap.encoded,
                    cycle=not check.complete, arena_id=heap.va)


def _notes(scan: NtHeapScan, heaps: Sequence[NtHeap]) -> List[str]:
    notes = [] if heaps else [NO_HEAP_DIAGNOSTIC]
    for heap in scan.refused:
        notes.append(f"heap {heap.va:#x} refused: {'; '.join(heap.failures)}")
    for heap in heaps:
        notes += [f"heap {heap.va:#x}: {n}" for n in heap.notes]
        notes += [f"heap {heap.va:#x}: segment {s.va:#x} stopped at {s.stop_va or 0:#x}: {s.stop}"
                  for s in heap.segments if s.stop]
        if heap.frontend is not None and heap.frontend.refusal:
            notes.append(f"heap {heap.va:#x}: LFH refused: {heap.frontend.refusal}")
        if heap.free_list is not None and heap.free_list.unmatched:
            notes.append(f"heap {heap.va:#x}: {len(heap.free_list.unmatched)} FreeLists "
                         "nodes are not walked free entries")
        lfh = scan.lfh.get(heap.va)
        notes += [f"heap {heap.va:#x}: LFH: {n}" for n in (lfh.notes if lfh else [])]
    return notes


def build_layout(scan: NtHeapScan, ctx: DetectContext, options: ParseOptions) -> HeapLayout:
    """Build a layout from selected NT heaps and apply the chunk limit."""
    heaps = [h for h in scan.valid if _selected(h, ctx, options)]
    chunks: List[HeapChunk] = []
    for heap in heaps:
        chunks += heap_chunks(heap, scan.lfh.get(heap.va))
    notes = _notes(scan, heaps)
    if len(chunks) > options.max_chunks:
        notes.append(f"stopped after {options.max_chunks} chunks")
        chunks = sorted(chunks, key=lambda c: c.va)[:options.max_chunks]
    owned = sum(committed_bytes(h) for h in heaps)
    explained = sum(c.size for c in chunks)
    return HeapLayout(
        allocator=NTHEAP_ALLOCATOR_KIND, version_hint=_version_hint(heaps),
        platform=ctx.platform, regions=_regions(heaps, ctx), chunks=tuple(chunks),
        free_lists=tuple(f for f in map(_free_list, heaps) if f is not None),
        evidence=tuple(_evidence(scan)), diagnostics=tuple(notes),
        confidence=round(min(explained / owned, 1.0), 4) if owned else 0.0,
        coverage={"ntheap": _coverage(scan, heaps, owned, explained)},
        arenas=tuple(_arena(h, scan) for h in heaps))


def _version_hint(heaps: Sequence[NtHeap]) -> Optional[str]:
    names = sorted({h.frontend.profile.name for h in heaps
                    if h.frontend is not None and h.frontend.profile is not None})
    return "/".join(names) or None


def _regions(heaps: Sequence[NtHeap], ctx: DetectContext) -> Tuple[HeapRegion, ...]:
    regions = [HeapRegion(s.va, s.last_valid_entry - s.va, _region_name(ctx.regions, s.va),
                          REGION_SEGMENT, h.va) for h in heaps for s in h.segments]
    regions += [HeapRegion(b.va, b.commit_size, _region_name(ctx.regions, b.va),
                           REGION_LARGE, h.va) for h in heaps for b in h.large_blocks]
    return tuple(regions)


def _arena(heap: NtHeap, scan: NtHeapScan) -> HeapArena:
    lfh = scan.lfh.get(heap.va)
    return HeapArena(heap.va, ARENA_KIND, va=heap.va,
                     region_vas=tuple(s.va for s in heap.segments),
                     extra={"flags": heap.flags, "encoded": heap.encoded,
                            "process_heap": heap.va == scan.process_heap,
                            "lfh_offsets_mode": lfh.offsets_mode if lfh else None})


def _coverage(scan: NtHeapScan, heaps: Sequence[NtHeap], owned: int,
              explained: int) -> Dict[str, Any]:
    return {"heaps_found": len(scan.heaps), "heaps_valid": len(scan.valid),
            "heaps_refused": len(scan.refused),
            "refused": [{"heap_va": h.va, "failures": list(h.failures)} for h in scan.refused],
            "heaps": [_heap_stats(h, scan.lfh.get(h.va), scan.process_heap) for h in heaps],
            "owned_committed_bytes": owned, "explained_bytes": explained}


_HEAP_COLUMNS = ("HEAP", "ROLE", "FRONTEND", "SEGMENTS", "ENTRIES", "BUSY", "LFH BLOCKS",
                 "LARGE", "COMMITTED")


def census_block(coverage: Mapping[str, Any]) -> Optional[CensusBlock]:
    """The ``coverage["ntheap"]`` census as a report block (``None`` without one)."""
    census = coverage.get("ntheap")
    if not isinstance(census, dict):
        return None
    facts = (("Heaps", f"{census.get('heaps_valid')} valid "
                       f"(refused candidates: {census.get('heaps_refused')})"),
             ("Explained", f"{census.get('explained_bytes')} of "
                           f"{census.get('owned_committed_bytes')} committed heap bytes"))
    rows = tuple((census_hex(h.get("heap_va")), "process" if h.get("process_heap") else "private",
                  h.get("frontend_type"), h.get("segments"), h.get("entries"), h.get("busy"),
                  (h.get("lfh") or {}).get("blocks", "-"), h.get("large_blocks"),
                  h.get("committed_bytes")) for h in census.get("heaps", []))
    return CensusBlock("Windows NT heap", facts, (CensusTable(_HEAP_COLUMNS, rows),))


# -- detection ------------------------------------------------------------------------------


def _evidence(scan: NtHeapScan) -> List[Evidence]:
    found: List[Evidence] = []
    if scan.valid:
        weight = (1.0 if any(_process_heap_like(h, scan) for h in scan.valid)
                  else SMALL_HEAPS_WEIGHT)
        found.append(Evidence(W.EVIDENCE_SOURCE, f"{len(scan.valid)} validated NT heaps "
                              "(_HEAP signatures + self-pointers)", weight))
    found += [W.refusal_evidence(f"NT heap refused: {'; '.join(h.failures)}")
              for h in scan.refused]
    return found


def _process_heap_like(heap: NtHeap, scan: NtHeapScan) -> bool:
    """The PEB's ProcessHeap; without a PEB, a heap with an LFH or >= 256 KiB committed.

    A reachable PEB alone decides: when it names another heap (a segment
    heap), an LFH or a big commit does not make an NT heap the process heap.
    """
    if scan.process_heap is not None:
        return heap.va == scan.process_heap
    return heap.va in scan.lfh or committed_bytes(heap) >= PROCESS_HEAP_BYTES


def probe_ntheap(ctx: DetectContext) -> DetectScore:
    """Score validated NT heaps on supported Windows targets."""
    refusal = W.gate_refusal(ctx)
    if refusal is not None:
        return refusal
    scan = nt_heaps_in_context(ctx)
    evidence = _evidence(scan)
    if not scan.valid:
        evidence.append(W.refusal_evidence(NO_HEAP_DIAGNOSTIC))
        return DetectScore(0.0, evidence)
    score = 1.0 - math.prod(1.0 - e.weight for e in evidence)
    return DetectScore(round(score, 3), evidence)


def parse_ntheap(memory: VaMemory, ctx: DetectContext, options: ParseOptions) -> HeapLayout:
    """Build an NT heap layout and combine compatible segment heap chunks."""
    refusal = W.gate_refusal(ctx)
    if refusal is not None:
        return W.refused_layout(NTHEAP_ALLOCATOR_KIND, ctx, refusal)
    layout = build_layout(nt_heaps_in_context(ctx), ctx, options)
    return winheap_composite.with_segment_heap_chunks(layout, ctx, options)


DESCRIPTOR_OVERRIDES: Dict[AllocatorKind, Tuple[DetectFn, ParseFn]] = {
    NTHEAP_ALLOCATOR_KIND: (probe_ntheap, parse_ntheap),
}
#: Report blocks: ``coverage["ntheap"]``, then the composition of both Windows heap
#: kinds (``coverage["windows_heaps"]``, whichever kind won), printed after both
#: censuses. No ``OBJECT_PROVIDERS`` entry: the generic chunk view bounds its blocks.
CENSUS_BLOCKS = {NTHEAP_ALLOCATOR_KIND: (census_block, winheap_composite.census_block)}

__all__ = [
    "ARENA_KIND", "CENSUS_BLOCKS", "DESCRIPTOR_OVERRIDES", "NO_HEAP_DIAGNOSTIC",
    "NTHEAP_ALLOCATOR_KIND", "NtHeapScan", "build_layout", "census_block", "committed_bytes",
    "heap_chunks", "nt_heaps_in_context",
    "parse_ntheap", "probe_ntheap", "scan_nt_heaps",
]

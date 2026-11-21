"""``coverage["segment_heap"]``: the census of a walked Windows segment-heap process.

Key-free by construction: the HeapKey / LfhKey appear only as derivation
outcomes (derived or refused, variant, how many segments / subsegments agree),
never as values. ``explained`` relates the bytes the chunks cover to the
captured *private* memory of the process (mappings without a module or file
behind them: heaps, stacks, TEB/PEB, VirtualAlloc regions).
"""

from __future__ import annotations

from collections import Counter
from typing import Any, Dict, List, Sequence, Tuple

from memdiver.heap.allocators.segheap_lfh import busy_count
from memdiver.heap.allocators.segheap_walk import SegmentHeap, SegmentHeapProcess
from memdiver.heap.allocators.winheap_common import (captured_runs, context_cache,
                                                     intersect_spans, overlap_bytes,
                                                     private_spans, union_spans)
from memdiver.heap.model import ChunkState, HeapChunk
from memdiver.heap.registry import DetectContext

_Span = Tuple[int, int]


def _vs_stats(heap: SegmentHeap) -> Dict[str, int]:
    chunks = [c for sub in heap.vs for c in sub.chunks]
    busy = [c for c in chunks if c.allocated]
    return {"subsegments": len(heap.vs),
            "walked_to_end": sum(1 for s in heap.vs if s.complete),
            "chunks": len(chunks), "busy": len(busy), "free": len(chunks) - len(busy),
            "page_offset_ok": sum(1 for c in busy if c.page_offset_ok),
            "page_offset_bad": sum(1 for c in busy if c.page_offset_ok is False)}


def _lfh_stats(heap: SegmentHeap, ranges: int, layout: Any) -> Dict[str, Any]:
    stats: Dict[str, Any] = {"subsegments": ranges, "decoded": len(heap.lfh),
                             "blocks": sum(s.block_count for s in heap.lfh.values()),
                             "busy": 0, "freecount_match": 0,
                             "freecount_mismatch_active": 0, "freecount_mismatch": 0}
    if layout is None:
        stats["busy"] = None
        return stats
    for va, words in heap.bitmaps.items():
        sub = heap.lfh[va]
        busy = busy_count(words, sub.block_count, layout)
        stats["busy"] += busy
        if sub.block_count - busy == sub.free_count:
            stats["freecount_match"] += 1
        elif sub.free_count == 0:
            stats["freecount_mismatch_active"] += 1
        else:
            stats["freecount_mismatch"] += 1
    return stats


def heap_census(heap: SegmentHeap, process: SegmentHeapProcess) -> Dict[str, Any]:
    kinds = Counter(r.kind for r in heap.ranges)
    layout = process.bitmap_layouts.get(heap.profile.name)
    return {"va": heap.va, "role": heap.role, "profile": heap.profile.name,
            "profile_verified": heap.profile.verified, "in_peb": heap.in_peb,
            "global_flags": heap.global_flags, "page_segments": len(heap.segments),
            "contexts": sorted({s.context.index for s in heap.segments}),
            "ranges": dict(sorted(kinds.items())),
            "missing_descriptors": heap.missing_descriptors,
            "vs": _vs_stats(heap), "lfh": _lfh_stats(heap, kinds.get("lfh", 0), layout),
            "backend_blocks": kinds.get("backend", 0), "free_ranges": kinds.get("free", 0),
            "large_allocations": len(heap.large), "large_refusal": heap.large_refusal,
            "notes": list(heap.notes)}


def private_runs(ctx: DetectContext) -> List[_Span]:
    """Captured ``(lo, hi)`` inside the process's private mappings (cached per context)."""

    def clip() -> List[_Span]:
        captured = [(va, va + n) for va, n in captured_runs(ctx.memory)]
        private = union_spans(private_spans(ctx))
        return intersect_spans(captured, private) if private else captured

    return context_cache(ctx, "private_runs", clip)


def explained(chunks: Sequence[HeapChunk], ctx: DetectContext) -> Dict[str, Any]:
    spans = union_spans([(c.va, c.end) for c in chunks])
    runs = private_runs(ctx)
    total = sum(hi - lo for lo, hi in runs)
    covered = overlap_bytes(runs, spans)
    return {"private_captured_bytes": total, "explained_bytes": covered,
            "chunk_bytes": sum(hi - lo for lo, hi in spans),
            "explained_fraction": round(covered / total, 4) if total else None}


def census(process: SegmentHeapProcess, chunks: Sequence[HeapChunk],
           ctx: DetectContext) -> Dict[str, Any]:
    """The whole ``coverage["segment_heap"]`` payload."""
    discovery = process.discovery
    peb = discovery.peb
    states = Counter(c.state.value for c in chunks)
    components = Counter(str(c.extra.get("component")) for c in chunks)
    return {
        "heaps": [heap_census(h, process) for h in process.heaps],
        "heap_count": len(process.heaps),
        "signature_hits": discovery.scan_hits,
        "refused_candidates": [{"va": va, "reason": r} for va, r in discovery.refused],
        "peb": {"available": peb is not None,
                "heaps": len(peb.heaps) if peb else None,
                "process_heap_is_segment_heap": (
                    peb.process_heap in {h.va for h in process.heaps} if peb else None)},
        "heap_key": process.heap_key.summary(),
        "lfh_key": {"derived": process.lfh_key is not None,
                    "subsegments": process.lfh_subsegments,
                    "survivors": process.lfh_key_survivors},
        "bitmap_layouts": dict(process.bitmap_layouts),
        "chunks_by_state": dict(sorted(states.items())),
        "chunks_by_component": dict(sorted(components.items())),
        "residue_chunks": sum(1 for c in chunks if c.extra.get("residue")),
        "explained": explained(chunks, ctx),
    }


def confidence(process: SegmentHeapProcess, payload: Dict[str, Any]) -> float:
    """Walked share of the heaps: 0 without heaps, lowered by every refused key."""
    if not process.heaps:
        return 0.0
    score = 0.95
    if process.heap_key.key is None:
        score = 0.3
    if process.lfh_subsegments and process.lfh_key is None:
        score = min(score, 0.5)
    states = payload.get("chunks_by_state", {})
    total = sum(states.values())
    if total and states.get(ChunkState.UNKNOWN.value, 0) > total // 2:
        score = min(score, 0.5)
    return score


__all__ = ["census", "confidence", "explained", "heap_census", "private_runs"]

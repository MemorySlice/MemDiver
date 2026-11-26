"""Combine segment and NT heap results for one Windows process.

Keep the primary parser's allocator kind. Add secondary chunks that fit
the chunk limit and do not overlap a primary chunk. Tag each added chunk
with its own allocator. Preserve the secondary regions, free lists,
arenas, and diagnostics when there is a secondary heap. Both parsers use
the owning heap address as the arena ID. The heap signatures distinguish
the two kinds at a given address.

Parser entry points call this module after checking the Windows target.
The secondary path builds a layout directly to avoid calling composition
again. The result records additions and omissions in
``coverage["windows_heaps"]``.
"""

from __future__ import annotations

from dataclasses import replace
from typing import Any, Callable, Dict, List, Mapping, Optional

from memdiver.heap.allocators.segheap_census import explained, explained_fact
from memdiver.heap.allocators.winheap_common import overlaps_any, union_spans
from memdiver.heap.model import CensusBlock, HeapChunk, HeapLayout
from memdiver.heap.registry import DetectContext, ParseOptions

#: ``coverage[COVERAGE_KEY]``: what the composition added, dropped and explains.
COVERAGE_KEY = "windows_heaps"

_Builder = Callable[[DetectContext, ParseOptions], HeapLayout]


def with_nt_heap_chunks(layout: HeapLayout, ctx: DetectContext,
                        options: ParseOptions) -> HeapLayout:
    """Add the process's NT heap chunks to a segment-heap layout."""
    from memdiver.heap.allocators import ntheap  # ntheap imports this module

    def build(c: DetectContext, o: ParseOptions) -> HeapLayout:
        return ntheap.build_layout(ntheap.nt_heaps_in_context(c), c, o)

    return _compose_built(layout, build, ctx, options)


def with_segment_heap_chunks(layout: HeapLayout, ctx: DetectContext,
                             options: ParseOptions) -> HeapLayout:
    """Add the process's segment heap chunks to an NT heap layout."""
    from memdiver.heap.allocators import segheap  # segheap imports this module
    from memdiver.heap.allocators.segheap_walk import walk_process

    def build(c: DetectContext, o: ParseOptions) -> HeapLayout:
        return segheap.build_layout(walk_process(c), c, o)

    return _compose_built(layout, build, ctx, options)


def _compose_built(primary: HeapLayout, build: _Builder, ctx: DetectContext,
                   options: ParseOptions) -> HeapLayout:
    try:
        secondary = build(ctx, options)
    except Exception as exc:  # noqa: BLE001 — the winning layout stands on its own
        note = f"composing the other Windows heap kind failed: {exc!r}"
        return replace(primary, diagnostics=primary.diagnostics + (note,))
    return compose(primary, secondary, ctx, options)


def compose(primary: HeapLayout, secondary: HeapLayout, ctx: DetectContext,
            options: ParseOptions) -> HeapLayout:
    """Merge secondary heap data into the primary result.

    Apply the chunk limit to added chunks. Return *primary* unchanged if
    *secondary* contains neither chunks nor arenas.
    """
    if not secondary.chunks and not secondary.arenas:
        return primary
    kind = secondary.allocator.value
    occupied = union_spans([(c.va, c.end) for c in primary.chunks])
    room = max(options.max_chunks - len(primary.chunks), 0)
    added: List[HeapChunk] = []
    kept = 0
    for chunk in secondary.chunks:
        if overlaps_any(occupied, chunk.va, chunk.end):
            continue
        kept += 1
        if len(added) < room:  # tag (copy) only what fits under max_chunks
            added.append(_tagged(chunk, kind))
    dropped, truncated = len(secondary.chunks) - kept, kept > room
    chunks = primary.chunks + tuple(added)
    notes = _notes(kind, secondary, dropped=dropped, truncated=truncated,
                   max_chunks=options.max_chunks)
    summary = {"primary": primary.allocator.value, "secondary": kind,
               "secondary_chunks": len(added), "overlaps_dropped": dropped,
               "truncated": truncated, "explained": explained(chunks, ctx)}
    return replace(
        primary, chunks=chunks, regions=primary.regions + secondary.regions,
        free_lists=primary.free_lists + secondary.free_lists,
        arenas=primary.arenas + secondary.arenas,
        diagnostics=primary.diagnostics + tuple(notes),
        coverage=_coverage(primary, secondary, summary))


def _tagged(chunk: HeapChunk, kind: str) -> HeapChunk:
    extra = dict(chunk.extra)
    extra["allocator"] = kind
    return replace(chunk, extra=extra)


def _notes(kind: str, secondary: HeapLayout, *, dropped: int, truncated: bool,
           max_chunks: int) -> List[str]:
    notes = [f"{kind}: {note}" for note in secondary.diagnostics]
    if dropped:
        notes.append(f"{dropped} {kind} chunks overlap the primary heap's chunks; dropped")
    if truncated:
        notes.append(f"stopped after {max_chunks} chunks ({kind} chunks truncated)")
    return notes


def _coverage(primary: HeapLayout, secondary: HeapLayout,
              summary: Dict[str, Any]) -> Dict[str, Any]:
    coverage = {key: value for key, value in secondary.coverage.items()
                if key not in primary.coverage}
    coverage.update(primary.coverage)
    coverage[COVERAGE_KEY] = summary
    return coverage


def census_block(coverage: Mapping[str, Any]) -> Optional[CensusBlock]:
    """``coverage[COVERAGE_KEY]`` as a report block: the other heap kind composed in."""
    summary = coverage.get(COVERAGE_KEY)
    if not isinstance(summary, dict):
        return None
    added = (f"{summary.get('primary')} + {summary.get('secondary_chunks')} "
             f"{summary.get('secondary')} chunks "
             f"(overlaps dropped: {summary.get('overlaps_dropped')})")
    return CensusBlock("Windows heaps (composed)",
                       (("", added), explained_fact(summary.get("explained"))))


__all__ = ["COVERAGE_KEY", "census_block", "compose", "with_nt_heap_chunks",
           "with_segment_heap_chunks"]

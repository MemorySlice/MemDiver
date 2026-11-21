"""The composed Windows layout (heap/allocators/winheap_composite.py), synthetic only.

Whichever Windows heap kind wins, its layout also carries the other kind's
chunks, tagged ``extra["allocator"]``, never overlapping, within ``max_chunks``.
"""

from __future__ import annotations

from collections import Counter

import pytest

from memdiver.cli.heap import render_summary
from memdiver.heap.allocators import ntheap, segheap, winheap_composite as WC
from memdiver.heap.model import AllocatorKind, ChunkState, HeapChunk, HeapLayout
from memdiver.heap.registry import ParseOptions
from tests import _heap_segheap_fixtures as F
from tests import _heap_winheap_fixtures as WF

NT, SEG = AllocatorKind.NTHEAP, AllocatorKind.SEGMENT_HEAP
PARSERS = {"segment": segheap.parse_segment_heap, "nt": ntheap.parse_ntheap}
OTHER = {"segment": NT, "nt": SEG}


def _parse(process_heap, **options):
    ctx = WF.windows_process(process_heap=process_heap)
    return PARSERS[process_heap](ctx.memory, ctx, ParseOptions(**options)), ctx


def _tags(layout):
    return Counter(c.extra.get("allocator") for c in layout.chunks)


def _no_overlap(layout):
    chunks = layout.chunks
    return all(a.end <= b.va for a, b in zip(chunks, chunks[1:]))


@pytest.mark.parametrize("process_heap", ["segment", "nt"])
def test_layout_carries_both_heap_kinds_tagged(process_heap):
    layout, _ctx = _parse(process_heap)
    tags = _tags(layout)
    assert set(tags) == {"segment_heap", "nt_heap"}
    nt_chunks = [c for c in layout.chunks if c.extra["allocator"] == "nt_heap"]
    assert all(c.arena_id == WF.NT_HEAP_VA for c in nt_chunks)
    assert layout.chunk_at(WF.NT_HEAP_VA + 0x308).extra["allocator"] == "nt_heap"
    assert layout.chunk_at(F.HEAP_VA + 0x10).extra["allocator"] == "segment_heap"
    assert _no_overlap(layout)


@pytest.mark.parametrize("process_heap", ["segment", "nt"])
def test_composition_is_recorded_under_its_own_coverage_key(process_heap):
    layout, _ctx = _parse(process_heap)
    summary = layout.coverage[WC.COVERAGE_KEY]
    assert summary["primary"] == layout.allocator.value
    assert summary["secondary"] == OTHER[process_heap].value
    assert summary["secondary_chunks"] == _tags(layout)[OTHER[process_heap].value]
    assert summary["overlaps_dropped"] == 0 and summary["truncated"] is False
    assert 0 < summary["explained"]["explained_fraction"] <= 1
    assert {"segment_heap", "ntheap"} <= set(layout.coverage)


@pytest.mark.parametrize("process_heap", ["segment", "nt"])
def test_arena_region_and_free_list_ids_do_not_collide(process_heap):
    layout, _ctx = _parse(process_heap)
    arena_ids = [a.arena_id for a in layout.arenas]
    assert len(arena_ids) == len(set(arena_ids))
    assert {F.HEAP_VA, WF.NT_HEAP_VA} <= set(arena_ids)
    owners = {r.arena_id for r in layout.regions} | {f.arena_id for f in layout.free_lists}
    assert owners <= set(arena_ids)
    assert {c.arena_id for c in layout.chunks} <= set(arena_ids)


def test_max_chunks_caps_the_composed_layout():
    full, _ctx = _parse("segment")
    n_segment = _tags(full)["segment_heap"]
    layout, _ctx = _parse("segment", max_chunks=n_segment + 1)
    assert len(layout.chunks) == n_segment + 1
    assert layout.coverage[WC.COVERAGE_KEY]["truncated"] is True
    assert any("nt_heap chunks truncated" in d for d in layout.diagnostics)


def test_overlapping_secondary_chunks_are_dropped():
    ctx = WF.windows_process()
    primary = HeapLayout(allocator=SEG, chunks=(_chunk(0x1000, 0x100, SEG),))
    secondary = HeapLayout(allocator=NT, chunks=(_chunk(0x1080, 0x40, NT),
                                                 _chunk(0x1100, 0x40, NT)))
    layout = WC.compose(primary, secondary, ctx, ParseOptions())
    assert [(c.va, c.extra["allocator"]) for c in layout.chunks] == [
        (0x1000, "segment_heap"), (0x1100, "nt_heap")]
    assert layout.coverage[WC.COVERAGE_KEY]["overlaps_dropped"] == 1
    assert any("overlap" in d for d in layout.diagnostics)


def test_empty_secondary_leaves_the_primary_untouched():
    ctx = WF.windows_process()
    primary = HeapLayout(allocator=SEG, chunks=(_chunk(0x1000, 0x100, SEG),))
    assert WC.compose(primary, HeapLayout(allocator=NT), ctx, ParseOptions()) is primary


def test_single_kind_process_is_not_composed():
    mem = F.SparseMemory()
    F.standard_heap(mem)
    ctx = F.context(mem)
    layout = segheap.parse_segment_heap(mem, ctx, ParseOptions())
    assert WC.COVERAGE_KEY not in layout.coverage and set(_tags(layout)) == {"segment_heap"}


def test_summary_renders_the_nt_census_and_the_composition():
    layout, _ctx = _parse("segment")
    lines = "\n".join(render_summary({"coverage": layout.coverage}))
    assert "Windows NT heap:" in lines and "Windows heaps (composed):" in lines
    assert "segment_heap + 4 nt_heap chunks" in lines


def _chunk(va, size, kind):
    return HeapChunk(va=va, size=size, state=ChunkState.IN_USE, header_len=0x10,
                     user_va=va + 0x10, user_len=size - 0x10,
                     extra={"allocator": kind.value})

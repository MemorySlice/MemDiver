"""Windows segment heap parser (heap/allocators/segheap*.py) on synthetic heaps."""
from __future__ import annotations

import pytest

from memdiver.heap.allocators import segheap, segheap_layouts as L
from memdiver.heap.allocators.segheap_keys import VARIANT_LEGACY, VARIANT_PLAIN
from memdiver.heap.model import AllocatorKind, ChunkState, HeapRole
from memdiver.heap.registry import ParseOptions
from tests import _heap_segheap_fixtures as F


def _parse(mem, **kw):
    ctx = F.context(mem, **kw)
    return segheap.parse_segment_heap(mem, ctx, ParseOptions())


def _census(layout):
    return layout.coverage["segment_heap"]


def _component(layout, component, state=None):
    return [c for c in layout.chunks if c.extra.get("component") == component
            and (state is None or c.state is state)]


# -- the 26100+ profile, plain HeapKey, u64-per-32 bitmap --------------------------


def test_standard_heap_is_detected_and_walked():
    mem = F.SparseMemory()
    heap = F.standard_heap(mem)
    layout = _parse(mem)
    census = _census(layout)
    assert layout.allocator is AllocatorKind.SEGMENT_HEAP
    assert layout.diagnostics == ()
    assert census["heap_key"]["derived"] and census["heap_key"]["variant"] == VARIANT_PLAIN
    assert census["lfh_key"] == {"derived": True, "subsegments": 3, "survivors": 1}
    assert census["bitmap_layouts"] == {"seg_26100plus": L.BITMAP_U64_PER_32}
    (row,) = census["heaps"]
    assert row["profile"] == "seg_26100plus" and row["role"] == "unknown"
    assert row["vs"]["chunks"] == 4 and row["vs"]["walked_to_end"] == 1
    assert row["lfh"]["decoded"] == 3 and row["lfh"]["freecount_mismatch"] == 0
    assert row["backend_blocks"] == 1 and row["free_ranges"] == 1
    assert len(heap.placed.lfh) == 3


def test_census_never_carries_key_values():
    mem = F.SparseMemory()
    F.standard_heap(mem)
    text = repr(_census(_parse(mem)))
    for secret in (F.HEAP_KEY, F.LFH_KEY):
        assert str(secret) not in text and hex(secret) not in text


def test_lfh_blocks_are_headerless_with_bitmap_states():
    mem = F.SparseMemory()
    heap = F.standard_heap(mem)
    layout = _parse(mem)
    sub, size, count, fbo = heap.placed.lfh[0]
    blocks = [c for c in _component(layout, "lfh") if c.extra.get("subsegment_va") == sub]
    assert len(blocks) == count
    assert [c.va for c in blocks] == [sub + fbo + i * size for i in range(count)]
    assert all(c.header_len == 0 and c.user_va == c.va and c.bin == "seg_lfh_64"
               for c in blocks)
    busy = {c.extra["index"] for c in blocks if c.state is ChunkState.IN_USE}
    assert busy == set(range(0, 40, 2))
    assert blocks[0].user_len == size - 8          # unused-bytes bit + tail word
    assert blocks[2].user_len == size
    free = blocks[1]
    assert free.state is ChunkState.FREE and free.extra["residue"] is True
    assert layout.role_counts(free.va, free.end) == {"free_data": size}
    header = layout.chunk_at(sub)
    assert header.size == fbo and header.extra["meta"] is True
    assert layout.role_counts(sub, sub + fbo) == {"allocator_meta": fbo}


def test_vs_chunks_decode_with_roles_and_unused_bytes():
    mem = F.SparseMemory()
    heap = F.standard_heap(mem)
    layout = _parse(mem)
    chunks = _component(layout, "vs")
    assert [(c.va, c.size, c.state is ChunkState.IN_USE) for c in chunks] == [
        (va, size, busy) for va, size, busy, _u in heap.placed.vs_chunks]
    first, free, third = chunks[:3]
    assert first.header_len == 0x10 and first.user_va == first.va + 0x10
    assert first.user_len == 0x30 and first.extra["page_offset_ok"] is True
    assert third.user_len == 0x80 - 0x10 - 0x18 and third.extra["unused_bytes"] == 0x18
    assert layout.role_counts(free.va, free.va + 0x20) == {
        "chunk_header": 8, "free_link": 0x18}
    assert free.extra["residue"] is True
    sub = heap.placed.vs[0]
    assert layout.role_counts(sub, sub + 0x30) == {"allocator_meta": 0x30}


def test_backend_block_free_range_and_meta_headers():
    mem = F.SparseMemory()
    heap = F.standard_heap(mem)
    layout = _parse(mem)
    (va, size, unused), = heap.placed.backend
    block = layout.chunk_at(va)
    assert block.bin == "seg_backend" and block.state is ChunkState.IN_USE
    assert block.header_len == 0 and block.user_len == size - unused
    assert layout.role_counts(va + size - unused, va + size) == {"slack": unused}
    (free_va, free_size), = heap.placed.free
    free = layout.chunk_at(free_va)
    assert free.state is ChunkState.FREE and free.size == free_size
    assert layout.chunk_at(F.HEAP_VA).bin == "seg_heap_header"
    assert layout.chunk_at(F.SEGMENT_VA).bin == "seg_page_segment_header"
    assert layout.chunk_at(F.SEGMENT_VA).size == 2 * F.PAGE
    assert [r.kind for r in layout.regions] == ["seg_page_segment"]
    assert layout.arenas[0].arena_id == F.HEAP_VA


# -- HeapKey variants and the older profile ------------------------------------------


def test_legacy_constant_heap_key_variant_is_picked_by_vs_decoding():
    mem = F.SparseMemory()
    F.standard_heap(mem, legacy_constant=True)
    census = _census(_parse(mem))
    assert census["heap_key"]["variant"] == VARIANT_LEGACY
    assert census["heaps"][0]["vs"]["chunks"] == 4


def test_19h1_profile_with_pairwise_bitmap():
    mem = F.SparseMemory()
    heap = F.standard_heap(mem, profile=L.SEG_19H1_22H2)
    layout = _parse(mem)
    census = _census(layout)
    assert census["heaps"][0]["profile"] == "seg_19h1_22h2"
    assert census["bitmap_layouts"] == {"seg_19h1_22h2": L.BITMAP_PAIRWISE}
    sub, size, _count, fbo = heap.placed.lfh[0]
    assert fbo >= 0x38
    busy = {c.extra["index"] for c in _component(layout, "lfh", ChunkState.IN_USE)
            if c.extra["subsegment_va"] == sub}
    assert busy == set(range(0, 40, 2))
    assert layout.chunk_at(F.HEAP_VA).size == 0x800


def test_bitmap_layout_falls_back_when_the_preferred_one_fails():
    mem = F.SparseMemory()
    heap = F.SegHeapBuilder(mem)
    seg = heap.segment()
    seg.vs(2, 1)
    seg.lfh(4, 0x40, busy=(0, 20, 21), pairwise=True)   # bits 0, 40, 42
    seg.lfh(5, 0x20, busy=range(3), pairwise=True)
    seg.lfh(6, 0x30, units=2, busy=(7,), pairwise=True)
    census = _census(_parse(mem))
    assert census["bitmap_layouts"] == {"seg_26100plus": L.BITMAP_PAIRWISE}


def test_bitmap_fitting_no_layout_leaves_block_states_unknown():
    mem = F.SparseMemory()
    heap = F.SegHeapBuilder(mem)
    seg = heap.segment()
    seg.vs(2, 1)
    seg.lfh(4, 0x40, busy=(0,), free_count=3)
    seg.lfh(5, 0x20, busy=range(3))
    seg.lfh(6, 0x30, units=2, busy=(7,))
    layout = _parse(mem)
    assert _census(layout)["bitmap_layouts"] == {"seg_26100plus": None}
    assert {c.state for c in _component(layout, "lfh")} == {ChunkState.UNKNOWN}
    assert any("bitmap fits no known layout" in d for d in layout.diagnostics)


def test_active_subsegment_with_zero_free_count_is_accepted():
    mem = F.SparseMemory()
    heap = F.SegHeapBuilder(mem)
    seg = heap.segment()
    seg.vs(2, 1)
    seg.lfh(4, 0x40, busy=(0, 1), free_count=0)
    seg.lfh(5, 0x20, busy=range(3))
    seg.lfh(6, 0x30, units=2, busy=(7,))
    layout = _parse(mem)
    lfh = _census(layout)["heaps"][0]["lfh"]
    assert lfh["freecount_mismatch_active"] == 1 and lfh["freecount_mismatch"] == 0
    assert len(_component(layout, "lfh", ChunkState.FREE)) > 0


# -- context 1, large allocations, roles ----------------------------------------------


def test_context1_segment_with_backend_block():
    mem = F.SparseMemory()
    heap = F.standard_heap(mem)
    big = heap.segment(0x0000_0200_0100_0000, ctx_index=1)
    va = big.backend(1, 2, unused=0x40)
    layout = _parse(mem)
    block = layout.chunk_at(va)
    assert block.size == 0x20000 and block.user_len == 0x20000 - 0x40
    assert _census(layout)["heaps"][0]["contexts"] == [0, 1]
    assert _census(layout)["heap_key"]["page_segments"] == 2


@pytest.mark.parametrize("encoded", [False, True])
def test_large_allocation_node_is_walked_and_marked_unverified(encoded):
    mem = F.SparseMemory()
    heap = F.standard_heap(mem)
    heap.large(F.HEAP_VA + 0x900, 0x0000_0300_0000_0000, pages=0x900, unused=0x123,
               encoded=encoded)
    layout = _parse(mem)
    chunk = layout.chunk_at(0x0000_0300_0000_0000)
    assert chunk.bin == "seg_large" and chunk.extra["unverified"] is True
    assert chunk.size == 0x900 * F.PAGE and chunk.user_len == chunk.size - 0x123
    assert "seg_large" in [r.kind for r in layout.regions]


def test_large_allocation_not_at_a_mapping_base_refuses_the_tree():
    mem = F.SparseMemory()
    heap = F.standard_heap(mem)
    heap.large(F.HEAP_VA + 0x900, 0x0000_0300_0000_0000, pages=4)
    mem.map(0x0000_0300_0000_0000 - F.PAGE, F.PAGE)   # the VA is now mid-mapping
    layout = _parse(mem)
    assert _census(layout)["heaps"][0]["large_refusal"] == (
        "large allocation VA is not a mapping base")
    assert _component(layout, "large") == []


def test_metadata_heap_chunks_are_allocator_meta():
    mem = F.SparseMemory()
    F.standard_heap(mem, global_flags=L.METADATA_HEAP_GLOBAL_FLAGS)
    layout = _parse(mem)
    assert _census(layout)["heaps"][0]["role"] == "metadata"
    lo = min(c.va for c in layout.chunks)
    hi = max(c.end for c in layout.chunks)
    counts = layout.role_counts(lo, hi)
    assert set(counts) == {"allocator_meta"}


def test_peb_listed_heap_is_the_process_heap():
    mem = F.SparseMemory()
    F.standard_heap(mem)
    other = F.SegHeapBuilder(mem, 0x0000_0200_0400_0000)
    other.segment(0x0000_0200_0410_0000).vs(2, 1)
    source = F.add_peb(mem, [F.HEAP_VA])
    ctx = F.context(mem, source=source)
    assert segheap.probe_segment_heap(ctx).score == 1.0
    layout = segheap.parse_segment_heap(mem, ctx, ParseOptions())
    roles = {h["va"]: h["role"] for h in _census(layout)["heaps"]}
    assert roles == {F.HEAP_VA: "process", 0x0000_0200_0400_0000: "unlisted"}
    assert layout.chunk_at(F.HEAP_VA + 0x10).confidence == 1.0
    assert layout.chunk_at(0x0000_0200_0400_0010).confidence == 0.8
    assert _census(layout)["peb"]["process_heap_is_segment_heap"] is True


def test_peb_naming_another_process_heap_lowers_the_score():
    mem = F.SparseMemory()
    F.standard_heap(mem)
    nt_heap = 0x0000_0200_0800_0000
    mem.map(nt_heap, F.PAGE)
    source = F.add_peb(mem, [nt_heap, F.HEAP_VA])
    score = segheap.probe_segment_heap(F.context(mem, source=source))
    assert score.score == segheap.SECONDARY_SCORE


def test_max_chunks_truncates_with_a_diagnostic():
    mem = F.SparseMemory()
    F.standard_heap(mem)
    ctx = F.context(mem)
    layout = segheap.parse_segment_heap(mem, ctx, ParseOptions(max_chunks=10))
    assert len(layout.chunks) == 10
    assert any("stopped after 10 chunks" in d for d in layout.diagnostics)


def test_role_name_mapping_is_complete():
    mem = F.SparseMemory()
    F.standard_heap(mem)
    layout = _parse(mem)
    lo = min(c.va for c in layout.chunks)
    hi = max(c.end for c in layout.chunks)
    assert set(layout.role_counts(lo, hi)) <= {r.name.lower() for r in HeapRole}

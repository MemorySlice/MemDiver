"""Windows segment heap refusals: every failed self-check refuses, never misparses."""
from __future__ import annotations

from memdiver.heap.allocators import segheap, segheap_keys, segheap_layouts as L
from memdiver.heap.allocators.segheap_walk import LFH_KEY_REFUSED
from memdiver.heap.model import ChunkState
from memdiver.heap.platform import TargetPlatform
from memdiver.heap.registry import ParseOptions
from tests import _heap_segheap_fixtures as F


def _layout(mem, **kw):
    ctx = F.context(mem, **kw)
    return segheap.parse_segment_heap(mem, ctx, ParseOptions()), ctx


def _census(layout):
    return layout.coverage["segment_heap"]


def test_bad_signature_scores_zero_and_parses_nothing():
    mem = F.SparseMemory()
    F.standard_heap(mem)
    mem.put(F.HEAP_VA + L.SIGNATURE_OFFSET, "<I", 0xDDEEDDEF)
    layout, ctx = _layout(mem)
    assert segheap.probe_segment_heap(ctx).score == 0.0
    assert layout.chunks == () and layout.confidence == 0.0
    assert layout.diagnostics[0] == segheap.NO_HEAP_DIAGNOSTIC


def test_self_pointer_mismatch_refuses_the_heap_with_a_named_reason():
    mem = F.SparseMemory()
    F.standard_heap(mem)
    ctx1 = L.SEG_26100PLUS.seg_context(F.HEAP_VA, 1)
    mem.put(ctx1 + L.CTX_HEAP, "<Q", F.HEAP_VA + 0x1000)
    layout, ctx = _layout(mem)
    score = segheap.probe_segment_heap(ctx)
    assert score.score == 0.0
    assert any(L.UNKNOWN_PROFILE_REASON in e.detail and e.weight == 0.0
               for e in score.evidence)
    assert _census(layout)["refused_candidates"] == [
        {"va": F.HEAP_VA, "reason": L.UNKNOWN_PROFILE_REASON}]
    assert layout.chunks == ()


def test_shifted_offsets_match_no_profile():
    mem = F.SparseMemory()
    shifted = L.SegHeapProfile("shifted", 0xA00, 0x150, 0x2C0, 0x340, 0x1C0, 0x40,
                               L.BITMAP_U64_PER_32, "test")
    F.SegHeapBuilder(mem, profile=shifted).segment().vs(2, 1)
    layout, _ctx = _layout(mem)
    assert _census(layout)["heap_count"] == 0
    assert _census(layout)["refused_candidates"][0]["reason"] == L.UNKNOWN_PROFILE_REASON


def test_inconsistent_heap_key_across_segments_makes_ranges_opaque():
    mem = F.SparseMemory()
    heap = F.standard_heap(mem)
    heap.segment(0x0000_0200_0020_0000, signature_xor=0x1000).vs(2, 1)
    layout, _ctx = _layout(mem)
    census = _census(layout)
    assert census["heap_key"]["refusal"] == segheap_keys.INCONSISTENT_REASON
    assert census["heap_key"]["distinct_candidates"] == 2
    vs = [c for c in layout.chunks if c.extra.get("component") == "vs"]
    assert vs and all(c.state is ChunkState.UNKNOWN and c.confidence == 0.3
                      and c.extra["opaque"] for c in vs)
    backend = layout.chunk_at(heap.placed.backend[0][0])
    assert backend.confidence == 0.3
    assert layout.confidence == 0.3
    assert any("HeapKey refused" in d for d in layout.diagnostics)


def test_vs_headers_undecodable_under_both_variants_refuse_the_key():
    mem = F.SparseMemory()
    heap = F.standard_heap(mem)
    for va, _size, _busy, _unused in heap.placed.vs_chunks[:1]:
        mem.put(va, "<Q", 0x0123_4567_89AB_CDEF)
    census = _census(_layout(mem)[0])
    assert census["heap_key"]["refusal"] == segheap_keys.UNDECODABLE_REASON
    assert census["heap_key"]["derived"] is False


def test_no_vs_subsegment_cannot_pick_a_heap_key_variant():
    mem = F.SparseMemory()
    heap = F.SegHeapBuilder(mem)
    seg = heap.segment()
    seg.lfh(4, 0x40)
    census = _census(_layout(mem)[0])
    assert census["heap_key"]["refusal"] == segheap_keys.NO_VS_REASON


def test_truncated_vs_subsegment_stops_without_resync():
    mem = F.SparseMemory()
    heap = F.SegHeapBuilder(mem)
    seg = heap.segment()
    sub = seg.vs(2, 2, [(0x40, True, 0), (0xFC0, True, 0), (0x40, False, 0)])
    mem.drop(sub + F.PAGE)                       # chunk 3 lives on the dropped page
    layout, _ctx = _layout(mem)
    row = _census(layout)["heaps"][0]["vs"]
    assert row["chunks"] == 2 and row["walked_to_end"] == 0
    tail = [c for c in layout.chunks if c.bin == "seg_vs_unwalked"]
    assert len(tail) == 1 and tail[0].state is ChunkState.UNKNOWN
    assert tail[0].extra["stop_reason"] == "chunk header not captured"


def test_corrupt_chunk_chain_stops_the_walk():
    mem = F.SparseMemory()
    heap = F.SegHeapBuilder(mem)
    sub = heap.segment().vs(2, 1, [(0x40, True, 0), (0x40, True, 0)])
    third = sub + 0x30 + 0x80
    heap.vs_chunk(sub, third, 0x40, 0x7, True, 0)   # UnsafePrevSize != 4
    layout, _ctx = _layout(mem)
    stops = [c.extra.get("stop_reason") for c in layout.chunks if c.bin == "seg_vs_unwalked"]
    assert stops == ["chunk header failed its self-checks"]


def test_single_lfh_subsegment_is_ambiguous_and_reported_opaque():
    mem = F.SparseMemory()
    heap = F.SegHeapBuilder(mem)
    seg = heap.segment()
    seg.vs(2, 1)
    sub = seg.lfh(4, 0x40, busy=(0, 1))
    layout, _ctx = _layout(mem)
    census = _census(layout)
    assert census["lfh_key"]["derived"] is False and census["lfh_key"]["survivors"] > 1
    chunk = layout.chunk_at(sub + 0x100)
    assert chunk.bin == "seg_lfh_range" and chunk.state is ChunkState.UNKNOWN
    assert chunk.confidence == 0.3
    assert any(LFH_KEY_REFUSED in d for d in layout.diagnostics)


def test_header_with_only_the_signature_left_refuses():
    mem = F.SparseMemory()
    F.standard_heap(mem)
    ctx0 = L.SEG_26100PLUS.seg_context(F.HEAP_VA, 0)
    mem.drop(F.HEAP_VA)
    mem.put(F.HEAP_VA + L.SIGNATURE_OFFSET, "<I", L.SEGMENT_HEAP_SIGNATURE)
    assert ctx0 < F.HEAP_VA + F.PAGE
    layout, ctx = _layout(mem)
    assert segheap.probe_segment_heap(ctx).score == 0.0
    assert layout.chunks == ()


def test_uncaptured_page_segment_header_is_noted_not_guessed():
    mem = F.SparseMemory()
    heap = F.standard_heap(mem)
    mem.drop(F.SEGMENT_VA)
    mem.drop(F.SEGMENT_VA + F.PAGE)
    layout, _ctx = _layout(mem)
    census = _census(layout)
    assert census["heap_count"] == 1
    assert census["heaps"][0]["page_segments"] == 0
    assert any("not walked to its head" in d for d in layout.diagnostics)
    assert layout.chunk_at(heap.placed.backend[0][0]) is None


def test_32_bit_target_is_refused():
    mem = F.SparseMemory(TargetPlatform("windows", "x86", 4, "little", "test"))
    F.standard_heap(mem)
    layout, ctx = _layout(mem)
    score = segheap.probe_segment_heap(ctx)
    assert score.score == 0.0
    assert "64-bit little-endian" in score.evidence[0].detail
    assert layout.chunks == () and "64-bit" in layout.diagnostics[0]


def test_lfh_subsegment_without_a_solved_key_is_reported_opaque_not_decoded():
    """The LFH walk decodes only under a solved key; a placed subsegment whose process
    key is absent falls through to the opaque range (explicit guard, no assert)."""
    mem = F.SparseMemory()
    heap = F.standard_heap(mem)
    ctx = F.context(mem)
    process = segheap.walk_process(ctx)
    assert process.lfh_key is not None and any(h.lfh for h in process.heaps)
    process.lfh_key = None
    layout = segheap.build_layout(process, ctx, ParseOptions())
    sub, _size, _count, _fbo = heap.placed.lfh[0]
    chunk = layout.chunk_at(sub + 0x100)
    assert chunk.bin == "seg_lfh_range" and chunk.state is ChunkState.UNKNOWN
    assert not [c for c in layout.chunks if c.extra.get("component") == "lfh"
                and c.bin.startswith("seg_lfh_") and c.bin != "seg_lfh_range"]

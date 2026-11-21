"""NT heap backend (heap/allocators/ntheap*.py) against synthetic ``_HEAP`` images."""

from __future__ import annotations

import pytest

from memdiver.heap.allocators import ntheap
from memdiver.heap.allocators import ntheap_layouts as L
from memdiver.heap.allocators.ntheap_backend import decode_entry
from memdiver.heap.model import ChunkState, HeapRole
from memdiver.heap.registry import ParseOptions
from tests.test_heap_ntheap_synth import (FIRST_ENTRY_OFFSET, HEAP_VA, MASK_26200, MASK_FULL,
                                          NtHeapImage, open_image)

__all__ = ["open_image"]  # the fixture is used by name


def _four_entry_heap(**kw) -> NtHeapImage:
    """3 busy + 1 free entry, a UCR in the middle, a free filler to the end."""
    image = NtHeapImage(**kw)
    image.entry(0x40, unused=0x0C)
    image.entry(0x80, busy=False)
    image.ucr(0x3000)
    image.entry(0x60, unused=0x18)
    image.entry(0x100, unused=0x03)
    return image.finish()


def _parse(ctx):
    return ntheap.parse_ntheap(ctx.memory, ctx, ParseOptions())


def _backend(layout):
    return [c for c in layout.chunks if c.extra.get("component") == "backend"
            and not c.extra.get("meta")]


@pytest.mark.parametrize("mask", [MASK_26200, MASK_FULL], ids=["26200-plain-tail", "full-mask"])
def test_encoded_heap_walks_every_entry_and_skips_the_ucr(open_image, mask):
    image = _four_entry_heap(mask=mask)
    layout = _parse(open_image(image.synth()))
    stats = layout.coverage["ntheap"]["heaps"][0]
    assert layout.coverage["ntheap"]["heaps_valid"] == 1
    assert stats["encoded"] is True
    assert (stats["entries"], stats["checksum_ok"], stats["busy"], stats["free"]) == (5, 5, 3, 2)
    assert (stats["segments"], stats["segments_complete"], stats["ucr_ranges"]) == (1, 1, 1)
    assert stats["previous_size_mismatches"] == 0
    assert stats["free_list_nodes"] == 2 and stats["free_list_unmatched"] == 0
    got = [(c.va, c.size, c.state) for c in _backend(layout)]
    want = [(va + 8, size if va + size < ucr_end_or_end(image, va) else size - 8,
             ChunkState.IN_USE if busy else ChunkState.FREE)
            for va, size, busy in image.entries]
    assert got == want
    assert layout.confidence > 0.99


def ucr_end_or_end(image: NtHeapImage, va: int) -> int:
    """The committed boundary after entry *va* (next UCR start or segment end)."""
    starts = [a for a, _n in image.ucrs if a > va]
    return min(starts + [image.va + image.size])


def test_plain_heap_without_encode_flag(open_image):
    layout = _parse(open_image(_four_entry_heap(encoded=False).synth()))
    stats = layout.coverage["ntheap"]["heaps"][0]
    assert stats["encoded"] is False and stats["checksum_ok"] == stats["entries"] == 5


def test_busy_and_free_chunk_shapes(open_image):
    image = _four_entry_heap()
    layout = _parse(open_image(image.synth()))
    first = layout.chunk_at(image.entries[0][0] + 0x10)
    assert first is not None and first.state is ChunkState.IN_USE
    assert (first.header_len, first.user_va, first.user_len) == (8, image.entries[0][0] + 0x10, 0x38)
    assert first.extra["unused_bytes_raw"] == 0x0C and first.bin == "nt_backend"
    free = layout.chunk_at(image.entries[1][0] + 0x10)
    assert free.state is ChunkState.FREE and free.extra["residue"] is True
    roles = dict(((lo, hi), role) for lo, hi, role in free.role_segments())
    assert roles[(free.va + 8, free.va + 24)] is HeapRole.FREE_LINK
    header = layout.chunk_at(HEAP_VA)
    assert header.extra["meta"] and header.end == HEAP_VA + FIRST_ENTRY_OFFSET + 8


def test_previous_block_private_data_stays_with_the_previous_chunk(open_image):
    image = _four_entry_heap()
    layout = _parse(open_image(image.synth()))
    second_entry = image.entries[1][0]
    owner = layout.chunk_at(second_entry)  # entry[0:8] of the 2nd entry
    assert owner.extra["entry_va"] == image.entries[0][0]


def test_checksum_failure_stops_the_segment_without_resync(open_image):
    image = _four_entry_heap()
    image.corrupt_checksum(2)
    layout = _parse(open_image(image.synth()))
    stats = layout.coverage["ntheap"]["heaps"][0]
    assert stats["entries"] == 2 and stats["segments_complete"] == 0
    assert stats["segment_stops"] == ["SmallTagIndex checksum failed"]
    assert any("SmallTagIndex checksum failed" in d for d in layout.diagnostics)
    assert all(c.va < image.entries[2][0] for c in layout.chunks)
    assert layout.confidence < 0.2


def test_entry_overrunning_the_segment_stops_the_walk(open_image):
    image = NtHeapImage()
    image.entry(0x40)
    image.put_bytes(image.cursor + 8, image.header_bytes(0x20000, L.ENTRY_BUSY, 0, 4))
    image.finish(fill_free=False)
    layout = _parse(open_image(image.synth()))
    assert layout.coverage["ntheap"]["heaps"][0]["segment_stops"] == [
        "entry overruns its committed range"]


def test_foreign_mapped_heap_is_refused_by_name(open_image):
    image = _four_entry_heap()
    image.put(HEAP_VA + L.H_HEAP, "<Q", HEAP_VA + 0x7_0000_0000)
    image.put(HEAP_VA + L.H_BASE_ADDRESS, "<Q", HEAP_VA + 0x7_0000_0000)
    ctx = open_image(image.synth())
    layout = _parse(ctx)
    cov = layout.coverage["ntheap"]
    assert (cov["heaps_found"], cov["heaps_valid"], cov["heaps_refused"]) == (1, 0, 1)
    assert "Segment.Heap != self" in cov["refused"][0]["failures"]
    assert layout.chunks == () and ntheap.NO_HEAP_DIAGNOSTIC in layout.diagnostics
    assert ntheap.probe_ntheap(ctx).score == 0.0


def test_extra_present_trailer_is_allocator_meta(open_image):
    image = NtHeapImage()
    va = image.entry(0x60, flags=L.ENTRY_EXTRA_PRESENT)
    image.finish()
    chunk = _parse(open_image(image.synth())).chunk_at(va + 0x10)
    segments = chunk.role_segments()
    assert (va + 0x50, va + 0x60, HeapRole.ALLOCATOR_META) in segments


def test_virtual_alloc_block_becomes_a_large_chunk(open_image):
    image = NtHeapImage()
    image.entry(0x40)
    large = image.large_block(0x3000)
    image.finish()
    layout = _parse(open_image(image.synth()))
    chunk = layout.chunk_at(large + 0x40)
    assert chunk.extra["component"] == "large" and chunk.bin == "nt_large"
    assert (chunk.va, chunk.size, chunk.header_len, chunk.user_len) == (large, 0x3000, 0x40, 0x2FC0)
    assert any(r.kind == ntheap.REGION_LARGE for r in layout.regions)
    assert layout.coverage["ntheap"]["heaps"][0]["large_blocks"] == 1


def test_inconsistent_large_block_is_refused_by_name(open_image):
    image = NtHeapImage()
    large = image.large_block(0x3000)
    image.put(large + L.VALLOC_RESERVE_SIZE, "<Q", 0x1000)  # reserve < commit
    image.finish()
    layout = _parse(open_image(image.synth()))
    assert not [c for c in layout.chunks if c.extra.get("component") == "large"]
    assert any("large block refused: CommitSize/ReserveSize/alignment" in d
               for d in layout.diagnostics)


def test_decode_entry_round_trip():
    image = NtHeapImage(mask=MASK_FULL)
    entry = decode_entry(0x1000, image.header_bytes(0x40, 0x03, 9, 2), MASK_FULL)
    assert (entry.size, entry.flags, entry.previous_units, entry.unused_raw) == (0x40, 3, 2, 9)
    assert entry.checksum_ok and entry.busy


def test_small_private_heap_scores_below_one(open_image):
    ctx = open_image(_four_entry_heap().synth())
    assert ntheap.probe_ntheap(ctx).score == ntheap.SMALL_HEAPS_WEIGHT


def test_process_heap_sized_heap_scores_one(open_image):
    image = NtHeapImage(size=0x50000)
    image.entry(0x40)
    ctx = open_image(image.finish().synth())
    assert ntheap.probe_ntheap(ctx).score == 1.0

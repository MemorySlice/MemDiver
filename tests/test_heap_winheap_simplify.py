"""Shared Windows-heap helpers: each one equals the per-module code it replaced.

Every test pins a helper against a brute-force reference of the semantics the
close-out parsers had before the helpers were shared (interval union / overlap /
clipping, the one-pass signature scan, the LRU reader and its bulk windows, the
popcount LFH busy count, the bisected UCR lookups, the integer entry decode).
"""
from __future__ import annotations

import argparse
import random
import struct
from typing import List, Optional, Sequence, Tuple

import pytest

from memdiver.core.service_errors import CapabilityError
from memdiver.heap.allocators import ntheap, ntheap_layouts, segheap, segheap_layouts
from memdiver.heap.allocators import winheap_common as W
from memdiver.heap.allocators.ntheap_backend import SegmentWalk, decode_entry
from memdiver.heap.allocators.segheap_census import private_runs
from memdiver.heap.allocators.segheap_lfh import bitmap_bits, busy_count
from memdiver.heap.model import AllocatorKind
from memdiver.heap.platform import TargetPlatform
from tests import _heap_segheap_fixtures as F

_Span = Tuple[int, int]
LINUX = TargetPlatform("linux", "x86_64", 8, "little", "test")


def _random_spans(rng: random.Random, count: int, *, empty: bool = False) -> List[_Span]:
    spans = []
    for _ in range(count):
        lo = rng.randrange(0, 4000)
        spans.append((lo, lo + rng.randrange(0 if empty else 1, 200)))
    return spans


def _disjoint(rng: random.Random, count: int) -> List[_Span]:
    cursor, out = 0, []
    for _ in range(count):
        cursor += rng.randrange(1, 50)
        size = rng.randrange(1, 120)
        out.append((cursor, cursor + size))
        cursor += size
    return out


# -- intervals ---------------------------------------------------------------------------


def _union_reference(spans: Sequence[_Span]) -> List[_Span]:
    """The former segheap_census._union (== cpython._union)."""
    merged: List[List[int]] = []
    for lo, hi in sorted(spans):
        if merged and lo <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], hi)
        elif hi > lo:
            merged.append([lo, hi])
    return [(lo, hi) for lo, hi in merged]


def _byte_set(spans: Sequence[_Span]) -> set:
    return {b for lo, hi in spans for b in range(lo, hi)}


def test_union_spans_matches_the_former_census_union():
    rng = random.Random(1)
    for _ in range(300):
        spans = _random_spans(rng, rng.randrange(0, 30), empty=True)
        assert W.union_spans(spans) == _union_reference(spans)


def test_union_spans_merges_touching_and_drops_empty_spans():
    assert W.union_spans([(10, 20), (20, 30), (5, 5), (40, 40), (41, 50)]) == [
        (10, 30), (41, 50)]


def test_overlaps_any_matches_a_byte_level_check():
    rng = random.Random(2)
    for _ in range(300):
        spans = W.union_spans(_random_spans(rng, rng.randrange(0, 20)))
        covered = _byte_set(spans)
        lo = rng.randrange(0, 4200)
        hi = lo + rng.randrange(1, 300)
        assert W.overlaps_any(spans, lo, hi) == any(b in covered for b in range(lo, hi))


def test_overlap_bytes_counts_the_bytes_inside_the_runs():
    rng = random.Random(3)
    for _ in range(300):
        spans = W.union_spans(_random_spans(rng, rng.randrange(0, 20)))
        runs = _disjoint(rng, rng.randrange(0, 20))
        expected = len(_byte_set(spans) & _byte_set(runs))
        assert W.overlap_bytes(runs, spans) == expected


def _clip_reference(captured: Sequence[_Span], private: Sequence[_Span]) -> List[_Span]:
    """The former segheap_census.private_runs clipping (C x P nested loop)."""
    clipped: List[_Span] = []
    for lo, hi in captured:
        clipped += [(max(lo, p_lo), min(hi, p_hi)) for p_lo, p_hi in private
                    if p_lo < hi and p_hi > lo]
    return clipped


def test_intersect_spans_equals_the_nested_clip():
    rng = random.Random(4)
    for _ in range(300):
        captured = _disjoint(rng, rng.randrange(0, 25))
        private = W.union_spans(_random_spans(rng, rng.randrange(0, 25)))
        assert W.intersect_spans(captured, private) == _clip_reference(captured, private)


def test_private_runs_is_cached_per_context():
    mem = F.SparseMemory()
    mem.map(0x10000, 0x3000)
    ctx = F.context(mem)
    first = private_runs(ctx)
    assert first == [(0x10000, 0x13000)]
    assert private_runs(ctx) is first


# -- signature scan ----------------------------------------------------------------------


def test_signature_constants_match_the_layout_modules():
    assert W.HEAP_SIGNATURE_OFFSET == segheap_layouts.SIGNATURE_OFFSET
    assert W.HEAP_SIGNATURE_OFFSET == ntheap_layouts.H_SEGMENT_SIGNATURE
    assert W.SEGMENT_HEAP_SIGNATURE == segheap_layouts.SEGMENT_HEAP_SIGNATURE
    assert W.NT_HEAP_SEGMENT_SIGNATURE == ntheap_layouts.SEGMENT_SIGNATURE


def test_one_pass_scan_equals_the_two_separate_scans():
    mem = F.SparseMemory()
    mem.map(0x0, 0x40000)
    for base in (0x1000, 0x10000, 0x23000):
        mem.put(base + 0x10, "<I", W.SEGMENT_HEAP_SIGNATURE)
    for base in (0x20000, 0x31000, 0x30000):      # 0x31000 is not 64 KiB aligned
        mem.put(base + 0x10, "<I", W.NT_HEAP_SEGMENT_SIGNATURE)
    mem.put(0x3F000 + 0xFF0, "<I", W.NT_HEAP_SEGMENT_SIGNATURE)  # not at +0x10
    ctx = F.context(mem)
    seg = W.heap_signature_hits(ctx, W.SEGMENT_HEAP_SIGNATURE, W.PAGE_SIZE)
    nt = W.heap_signature_hits(ctx, W.NT_HEAP_SEGMENT_SIGNATURE, W.ALLOCATION_GRANULARITY)
    assert seg == W.scan_signature(mem, offset=0x10, signature=W.SEGMENT_HEAP_SIGNATURE,
                                   granularity=W.PAGE_SIZE) == [0x1000, 0x10000, 0x23000]
    assert nt == W.scan_signature(mem, offset=0x10, signature=W.NT_HEAP_SEGMENT_SIGNATURE,
                                  granularity=W.ALLOCATION_GRANULARITY) == [0x20000, 0x30000]


def test_signature_pass_runs_once_per_context():
    mem = F.SparseMemory()
    mem.map(0x0, 0x2000)
    calls = []
    original = mem.view_window_segments

    def counted(*args, **kwargs):
        calls.append(1)
        return original(*args, **kwargs)

    mem.view_window_segments = counted  # type: ignore[method-assign]
    ctx = F.context(mem)
    W.heap_signature_hits(ctx, W.SEGMENT_HEAP_SIGNATURE, W.PAGE_SIZE)
    W.heap_signature_hits(ctx, W.NT_HEAP_SEGMENT_SIGNATURE, W.ALLOCATION_GRANULARITY)
    assert len(calls) == 1


# -- reader --------------------------------------------------------------------------------


class _CountingMemory(F.SparseMemory):
    def __init__(self):
        super().__init__()
        self.reads = 0

    def read(self, va, n):
        self.reads += 1
        return super().read(va, n)


def test_reader_page_cache_is_bounded():
    mem = _CountingMemory()
    mem.map(0x0, 0x10000)
    reader = W.WinReader(mem, cache_pages=4)
    for page in range(16):
        reader.u32(page * W.PAGE_SIZE)
    assert len(reader._pages) == 4  # noqa: SLF001
    reads = mem.reads
    reader.u32(15 * W.PAGE_SIZE)            # most recent page: still cached
    assert mem.reads == reads
    reader.u32(0)                            # evicted: read again
    assert mem.reads == reads + 1


def test_reader_lru_keeps_a_recently_used_page():
    mem = _CountingMemory()
    mem.map(0x0, 0x10000)
    reader = W.WinReader(mem, cache_pages=2)
    reader.u8(0x0)
    reader.u8(0x1000)
    reader.u8(0x0)                           # touch page 0
    reader.u8(0x2000)                        # evicts page 0x1000, not page 0
    reads = mem.reads
    reader.u8(0x0)
    assert mem.reads == reads


def test_window_reads_equal_reader_reads_everywhere():
    mem = F.SparseMemory()
    rng = random.Random(5)
    mem.write(0x4000, bytes(rng.randrange(256) for _ in range(0x2000)))
    reader = W.WinReader(mem)
    window = reader.window(0x4100, 0x1800)
    assert window is not reader
    for va in range(0x3FF0, 0x6010, 3):
        for name in ("u8", "u16", "u32", "u64"):
            assert getattr(window, name)(va) == getattr(reader, name)(va), (name, hex(va))
        assert window.read(va, 9) == reader.read(va, 9)


def test_window_over_an_uncaptured_span_is_the_reader_itself():
    mem = F.SparseMemory()
    mem.map(0x4000, 0x1000)
    reader = W.WinReader(mem)
    assert reader.window(0x4000, 0x2000) is reader
    assert reader.window(0x4000, 0) is reader


# -- LFH bitmap -----------------------------------------------------------------------------


def _busy_reference(words: Sequence[int], block_count: int, layout: str) -> int:
    return sum(1 for i in range(block_count) if bitmap_bits(words, i, layout)[0])


@pytest.mark.parametrize("layout", [segheap_layouts.BITMAP_U64_PER_32,
                                    segheap_layouts.BITMAP_PAIRWISE, "unknown_layout"])
def test_popcount_busy_count_equals_the_per_bit_decode(layout):
    rng = random.Random(6)
    for _ in range(200):
        count = rng.randrange(0, 200)
        words = [rng.getrandbits(64) for _ in range(-(-count // 32))]
        assert busy_count(words, count, layout) == _busy_reference(words, count, layout)


# -- NT heap backend --------------------------------------------------------------------------


def _decode_reference(raw: bytes, mask: bytes) -> Tuple[int, ...]:
    plain = bytes(a ^ b for a, b in zip(raw, mask))
    return (plain[0] | plain[1] << 8, plain[2], plain[3], plain[4] | plain[5] << 8,
            plain[6], plain[7], int((plain[0] ^ plain[1] ^ plain[2]) == plain[3]))


def test_integer_entry_decode_equals_the_bytewise_decode():
    rng = random.Random(7)
    for _ in range(500):
        raw, mask = rng.randbytes(8), rng.randbytes(8)
        if rng.random() < 0.3:                # force a valid checksum now and then
            raw = bytearray(raw)
            plain = bytes(a ^ b for a, b in zip(raw, mask))
            raw[3] = (plain[0] ^ plain[1] ^ plain[2]) ^ mask[3]
            raw = bytes(raw)
        e = decode_entry(0x1000, raw, mask)
        assert (e.size_units, e.flags, e.small_tag, e.previous_units, e.segment_offset,
                e.unused_raw, int(e.checksum_ok)) == _decode_reference(raw, mask)


def _ucr_at_reference(ucrs, va) -> Optional[Tuple[int, int]]:
    return next(((a, n) for a, n in ucrs if a <= va < a + n), None)


def _limit_reference(ucrs, last, va) -> int:
    return min([a for a, _n in ucrs if a > va] + [last])


def test_bisected_ucr_lookups_equal_the_linear_scans():
    rng = random.Random(8)
    for _ in range(200):
        ucrs = sorted((rng.randrange(0, 5000), rng.randrange(0, 400))
                      for _ in range(rng.randrange(0, 8)))   # may overlap / be empty
        last = rng.randrange(1000, 6000)
        walk = SegmentWalk(0, 0x10, last, tuple(ucrs))
        for va in range(0, 6000, 37):
            assert walk.ucr_at(va) == _ucr_at_reference(ucrs, va)
            assert walk.committed_end(va) == _limit_reference(ucrs, last, va)


# -- registration, refusal, naming -------------------------------------------------------------


def test_nt_heap_descriptor_is_unconditional():
    assert ntheap.NTHEAP_ALLOCATOR_KIND is AllocatorKind.NTHEAP
    assert ntheap.DESCRIPTOR_OVERRIDES == {
        AllocatorKind.NTHEAP: (ntheap.probe_ntheap, ntheap.parse_ntheap)}


@pytest.mark.parametrize("parse,kind", [
    (segheap.parse_segment_heap, AllocatorKind.SEGMENT_HEAP),
    (ntheap.parse_ntheap, AllocatorKind.NTHEAP)])
def test_both_parsers_refuse_a_non_windows_target_alike(parse, kind):
    mem = F.SparseMemory(LINUX)
    ctx = F.context(mem, modules=["/usr/lib/libc.so.6"])
    layout = parse(mem, ctx, None)
    assert layout.allocator is kind and not layout.chunks
    assert layout.diagnostics == (W.NO_NTDLL_REASON,)
    assert [e.detail for e in layout.evidence] == [W.NO_NTDLL_REASON]


def test_win_module_key_splits_both_separators_and_folds_case():
    assert W.win_module_key("C:\\Windows\\System32\\NTDLL.DLL") == "ntdll.dll"
    assert W.win_module_key("/usr/lib/libc.so.6") == "libc.so.6"


def test_private_region_types_and_tls_role_come_from_the_msl_enums():
    from memdiver.msl.enums import REG_ROLE_TLS, RegionType
    assert REG_ROLE_TLS == 0x0010
    assert {int(t) for t in W._PRIVATE_REGION_TYPES} == {0x01, 0x02, 0x05}  # noqa: SLF001
    assert RegionType.HEAP in W._PRIVATE_REGION_TYPES  # noqa: SLF001


def test_search_reduce_hint_lists_every_heap_allocator_choice():
    from memdiver.cli._search_reduce_heap import effective_allocator
    from memdiver.cli._shared import SEARCH_REDUCE_ALLOCATOR_CHOICES
    with pytest.raises(CapabilityError) as raised:
        effective_allocator(argparse.Namespace(allocator="off", heap_policy="user_data"))
    expected = "|".join(c for c in SEARCH_REDUCE_ALLOCATOR_CHOICES if c != "off")
    assert f"use --allocator {expected} or --heap-policy annotate|off" in str(raised.value)


def test_explained_line_is_shared_by_both_windows_renderers():
    from memdiver.cli.heap import render_census_block
    from memdiver.heap.allocators import segheap_census, winheap_composite
    from memdiver.heap.allocators.segheap_census import explained_fact
    from memdiver.heap.model import CensusBlock
    assert explained_fact({"explained_fraction": 0.678, "private_captured_bytes": 10}) == (
        "Explained", "67.8% of 10 captured private bytes")
    assert render_census_block(CensusBlock("T", (explained_fact(None),)))[-1] == (
        "  Explained: - of None captured private bytes")
    assert winheap_composite.explained_fact is segheap_census.explained_fact


def test_bitmap_words_unpack_little_endian():
    from memdiver.heap.allocators.segheap_lfh import LfhSubsegment, read_bitmap
    mem = F.SparseMemory()
    words = [0x0123_4567_89AB_CDEF, 0xFFFF_0000_FFFF_0000]
    mem.write(0x8040, struct.pack("<2Q", *words))
    sub = LfhSubsegment(0x8000, 0, 40, 0, 0x1000, 0x40)
    assert read_bitmap(W.WinReader(mem), sub) == words

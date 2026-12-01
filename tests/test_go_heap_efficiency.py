"""Cost-only changes of the Go heap parse/typing/consensus: same outputs, less work.

Each test pins one cache or batched pass against the straightforward
computation it replaces (the reference implementations below are the
pre-change code), plus the cache's hit / miss behaviour.
"""

from __future__ import annotations

import random
import struct
from typing import Dict, List, Optional, Tuple

import numpy as np
import pytest

from memdiver.core.dump_source import open_dump
from memdiver.engine import goheap_block_consensus as gbc
from memdiver.engine import heap_block_consensus as hbc
from memdiver.heap.allocators import golang as golang_mod
from memdiver.heap.allocators import golang_pages as gp
from memdiver.heap.allocators.golang import go_heap_in_context, go_semantics_in_context
from memdiver.heap.allocators.golang_moduledata import GoTypes
from memdiver.heap.allocators.golang_reach import _merge_bounds, _Walker, walk_from_globals
from memdiver.heap.memory import VaMemory
from memdiver.heap.platform import memory_map_of
from memdiver.heap.registry import DetectContext
from tests.test_heap_golang_metadata import (
    HEADER_SLOT, IFACE_SLOT, KEY_SLOT, LARGE, build)
from tests.test_heap_golang_pages import _two_arena_process


@pytest.fixture
def gometa(tmp_path):
    with open_dump(build(tmp_path)) as src:
        ctx = DetectContext(src)
        yield ctx, go_heap_in_context(ctx), go_semantics_in_context(ctx)


def _counting(monkeypatch, obj, name: str) -> Dict[str, int]:
    calls = {"n": 0}
    real = getattr(obj, name)

    def wrapper(*args, **kwargs):
        calls["n"] += 1
        return real(*args, **kwargs)

    monkeypatch.setattr(obj, name, wrapper)
    return calls


# -- slot typing cache ---------------------------------------------------------------


def test_slot_type_is_typed_once_per_slot(gometa, monkeypatch):
    _ctx, heap, sem = gometa
    typer = sem.typer
    obj = heap.object_at(HEADER_SLOT)
    first = typer.slot_type(obj)
    typer._slots.clear()                                   # miss: typed again, same answer
    reads = _counting(monkeypatch, typer.words, "u64")
    again = typer.slot_type(obj)
    assert again == first and reads["n"] == 1
    assert typer.slot_type(obj) is again and reads["n"] == 1   # hit: no read
    other = heap.object_at(LARGE.start)                    # another slot: its own entry
    assert typer.slot_type(other) != again and reads["n"] == 2


def test_slot_type_uses_a_given_head_instead_of_reading(gometa, monkeypatch):
    ctx, heap, sem = gometa
    typer = sem.typer
    obj = heap.object_at(HEADER_SLOT)
    expected = typer.slot_type(obj)
    typer._slots.clear()
    head = VaMemory(ctx.source).read(obj.start, 8)
    reads = _counting(monkeypatch, typer.words, "u64")
    assert typer.slot_type(obj, head) == expected and reads["n"] == 0
    typer._slots.clear()
    assert typer.slot_type(obj, b"") == expected and reads["n"] == 1   # short head: read


def test_value_pointers_memo_per_type_base_and_size(gometa, monkeypatch):
    _ctx, heap, sem = gometa
    typer = sem.typer
    slot = typer.slot_type(heap.object_at(HEADER_SLOT))
    builds = _counting(monkeypatch, typer, "_value_pointers")
    typer._pointers.clear()
    one = typer.value_pointers(slot.type_va, 8, 576)
    assert typer.value_pointers(slot.type_va, 8, 576) is one and builds["n"] == 1
    assert typer.value_pointers(slot.type_va, 8, 1152) != one and builds["n"] == 2


def test_noscan_and_heap_bits_slots_are_not_typed_from_memory(gometa, monkeypatch):
    _ctx, heap, sem = gometa
    typer = sem.typer
    typer._slots.clear()
    reads = _counting(monkeypatch, typer.words, "u64")
    assert typer.slot_type(heap.object_at(KEY_SLOT)).pointer_offsets == ()
    assert typer.slot_type(heap.object_at(IFACE_SLOT)).pointer_offsets == (8,)
    assert reads["n"] == 0


# -- the summary counted while the chunks are built ----------------------------------


@pytest.mark.parametrize("max_chunks", [0, 1, 5, 23, 200_000])
def test_layout_summary_equals_a_full_recount(gometa, max_chunks):
    _ctx, heap, sem = gometa
    layout = heap.to_heap_layout(max_chunks=max_chunks, semantics=sem)
    full = sem.summary(heap)                              # no tally: types every slot
    got = layout.coverage["go_runtime"]
    assert got == full
    assert list(got["live_slots_by_type_source"].items()) == \
        list(full["live_slots_by_type_source"].items())    # same first-seen order


def test_selected_arenas_fall_back_to_the_full_count(gometa):
    _ctx, heap, sem = gometa
    layout = heap.to_heap_layout(selects=lambda _region: False, semantics=sem)
    assert not layout.chunks
    assert layout.coverage["go_runtime"] == sem.summary(heap)
    assert layout.coverage["go_runtime"]["live_slots"] > 0


# -- itab check ----------------------------------------------------------------------


def test_itab_check_reads_one_word_when_the_first_is_no_type(gometa, monkeypatch):
    _ctx, _heap, sem = gometa
    types: GoTypes = sem.typer.types
    reads = _counting(monkeypatch, types.words, "u64")
    assert types._check_itab(KEY_SLOT) is None             # a heap slot holds no inter
    assert reads["n"] == 1


def test_walker_skips_itab_lookups_for_words_into_the_arena(gometa, monkeypatch):
    _ctx, heap, sem = gometa
    looked: List[int] = []
    real = sem.typer.iface_target

    def spy(word):
        looked.append(word)
        return real(word)

    monkeypatch.setattr(sem.typer, "iface_target", spy)
    reach = walk_from_globals(heap, sem.typer, sem.module)
    assert looked and reach.edges == sem.reach.edges and reach.inferred == sem.reach.inferred
    walker = _Walker(heap, sem.typer, sem.module, 10, 10)
    assert not any(walker._in_arena(w) for w in looked)
    values = np.array([0, heap.arenas[0].va, heap.arenas[0].end - 1, heap.arenas[0].end,
                       2 ** 64 - 1], dtype=np.uint64)
    assert walker._in_arena_mask(values).tolist() == [walker._in_arena(int(v)) for v in values]


def test_merged_arena_bounds_keep_membership():
    bounds = [(0, 10), (5, 20), (20, 30), (40, 50)]
    assert _merge_bounds(bounds) == [(0, 30), (40, 50)]
    rng = random.Random(7)
    merged = _merge_bounds(bounds)
    for v in (rng.randrange(0, 60) for _ in range(200)):
        assert any(lo <= v < hi for lo, hi in bounds) == any(lo <= v < hi for lo, hi in merged)


# -- span tables via mheap_.arenas ---------------------------------------------------


def _reference_tables_via_arena_map(pieces, read_word, known, missing, spans_offset, little):
    """The pre-change implementation (one ``bytes.find`` scan per needle)."""
    missing = sorted(set(missing) - set(known))
    if not missing or not known:
        return {}
    order = "<Q" if little else ">Q"
    wanted = {table - spans_offset: key for key, (table, _votes) in known.items()}
    needles = {struct.pack(order, arena): key for arena, key in wanted.items()}
    out: Dict[int, int] = {}
    for va, data in pieces:
        for needle, key in needles.items():
            pos = data.find(needle)
            while pos >= 0:
                if (va + pos) % 8 == 0:
                    gp._derive(va + pos, key, missing, read_word, spans_offset, out)
                pos = data.find(needle, pos + 1)
    return out


@pytest.mark.parametrize("little", [True, False])
@pytest.mark.parametrize("seed", range(6))
def test_tables_via_arena_map_matches_the_per_needle_scan(seed, little):
    rng = random.Random(seed)
    order = "<Q" if little else ">Q"
    arenas = [0x7000_0000 + 0x1000 * i for i in range(4)]
    known = {k: (arenas[k] + 0x40, 3) for k in (0, 1)}
    words: Dict[int, int] = {}
    pieces = []
    for p in range(3):
        va = 0x1000_0000 * (p + 1) + rng.choice([0, 3, 8])     # aligned and not
        raw = bytearray(rng.randbytes(8 * 64 + rng.choice([0, 5])))
        for _ in range(4):                                   # plant hits, some unaligned
            pos = rng.randrange(0, len(raw) - 8)
            raw[pos:pos + 8] = struct.pack(order, arenas[rng.choice((0, 1))])
        pieces.append((va, bytes(raw)))
        for off in range(-64, len(raw) + 64, 8):
            words[va + off] = rng.choice([0, 0x9000_0000 + off * 8, 0x9000_0001])
    args = (words.get, known, [2, 3, 0], 0x40, little)
    assert gp.tables_via_arena_map(pieces, *args) == \
        _reference_tables_via_arena_map(pieces, *args)


def test_tables_via_arena_map_stops_once_every_key_is_found():
    l2 = 0x7000_0000_0000
    words = {l2 + 16: 0x6000_0000}
    piece = (l2, bytes(8) + struct.pack("<Q", 0x5000_0000))

    def pieces():
        yield piece
        raise AssertionError("read past the last needed piece")

    found = gp.tables_via_arena_map(pieces(), words.get, {0x10: (0x5000_0000, 9)},
                                    [0x11], spans_offset=0, little=True)
    assert found == {0x11: 0x6000_0000}


def _rebuild_from_scratch(self, scanned, profile, ranges):
    """The pre-change ``_Parse._tables``: re-index every table after recovery."""
    arena_bytes = self.regions.arena_bytes
    bases = golang_mod._vote_tables(self.cap, self.regions.scan, scanned, arena_bytes)
    tables = golang_mod._index_tables(self.cap, bases, profile, ranges, arena_bytes)
    extra = golang_mod._recovered_bases(
        self.cap, self.regions, tables,
        golang_mod.spans_field_offset(profile, self.version), arena_bytes)
    if not extra:
        return tables
    tables = golang_mod._index_tables(self.cap, {**bases, **extra}, profile, ranges,
                                      arena_bytes)
    tables.recovered = set(extra)
    return tables


def _parse(path):
    with open_dump(path) as src:
        heap = golang_mod.parse_go_heap(VaMemory(src), memory_map_of(src))
    return (heap.spans, heap.span_tables, heap.spanless_pages, heap.coverage,
            heap.diagnostics, heap.arenas)


def test_recovered_tables_are_indexed_once_with_identical_results(tmp_path, monkeypatch):
    path = _two_arena_process(tmp_path)
    indexed = _counting(monkeypatch, golang_mod, "_in_use_starts")
    incremental = _parse(path)
    assert incremental[3]["span_tables_via_arena_map"] == 1
    assert indexed["n"] == 2                              # each table indexed once
    monkeypatch.setattr(golang_mod._Parse, "_tables", _rebuild_from_scratch)
    indexed["n"] = 0
    assert _parse(path) == incremental
    assert indexed["n"] == 3                              # the voted table twice


# -- batched pointer masking ---------------------------------------------------------


def _ranges(rng: random.Random) -> Tuple[np.ndarray, np.ndarray]:
    starts = sorted(rng.sample(range(0x1_0000, 0x100_0000, 0x1000), 6))
    return (np.array(starts, dtype=np.uint64),
            np.array([s + rng.choice([0x10, 0x800]) for s in starts], dtype=np.uint64))


@pytest.mark.parametrize("seed", range(5))
def test_mask_pointer_words_batch_equals_one_call_per_block(seed):
    rng = random.Random(seed)
    starts, ends = _ranges(rng)
    datas: List[bytes] = []
    for _ in range(40):
        size = rng.choice([0, 3, 8, 13, 16, 64, 100])
        block = bytearray(rng.randbytes(size))
        for off in range(0, size - 7, 8):
            if rng.random() < 0.3:
                lo = int(starts[rng.randrange(6)])
                block[off:off + 8] = struct.pack("<Q", lo + rng.randrange(0, 0x20))
        datas.append(bytes(block))
    batch = hbc.mask_pointer_words_batch(datas, starts, ends)
    assert batch == [hbc.mask_pointer_words(d, starts, ends) for d in datas]
    empty = np.array([], dtype=np.uint64)
    assert hbc.mask_pointer_words_batch(datas, empty, empty) == [(d, ()) for d in datas]
    assert hbc.mask_pointer_words_batch([], starts, ends) == []


def test_byte_bounded_groups_keep_order_and_limit():
    class C:
        def __init__(self, n):
            self.data = bytes(n)

    chunks = [C(n) for n in (4, 4, 4, 10, 1, 1)]
    groups = hbc._byte_bounded(chunks, 8)
    assert [c for g in groups for c in g] == chunks
    assert [[len(c.data) for c in g] for g in groups] == [[4, 4], [4], [10], [1, 1]]


# -- paired-row variance slab ---------------------------------------------------------


def _row_variance(datas):
    mat = np.stack([np.frombuffer(d, dtype=np.uint8) for d in datas]).astype(np.float32)
    return mat.var(axis=0)


@pytest.mark.parametrize("group_bytes", [1, 7, 64, 1 << 22])
def test_slab_variance_equals_each_rows_own_variance(monkeypatch, group_bytes):
    monkeypatch.setattr(gbc, "_VARIANCE_GROUP_BYTES", group_bytes)
    rng = random.Random(group_bytes)
    lengths = [rng.choice([0, 1, 8, 31, 128, 577]) for _ in range(30)]
    per_dump = [[gbc.GoSlotBlock("s", 0x1000 * r, rng.randbytes(n), "live", 5)
                 for r, n in enumerate(lengths)] for _ in range(3)]
    slab = gbc._slab_variance(per_dump, lengths)
    offset = 0
    for r, n in enumerate(lengths):
        own = _row_variance([per_dump[d][r].data for d in range(3)])
        got = slab[offset:offset + n]
        assert got.tobytes() == own.tobytes()
        if n:
            assert float(got.mean()) == float(own.mean())   # the row's mean_variance
        offset += n
    assert gbc._variance([b.data for b in per_dump[0][:1]] * 2).tobytes() == \
        _row_variance([per_dump[0][0].data] * 2).tobytes()


def test_row_variance_reads_the_paired_slab_without_recomputing(monkeypatch):
    consensus = gbc.GoHeapConsensus()
    row = gbc.GoSlotRow("go:span:x", (0x10, 0x20), 4, 1.0, gbc.PAIRING_SPAN)
    consensus.paired_variance = np.arange(8, dtype=np.float32)
    consensus.paired_offsets[(row.sig, row.user_vas)] = 2
    monkeypatch.setattr(gbc, "_variance", lambda _d: pytest.fail("recomputed"))
    assert consensus.row_variance(row).tolist() == [2.0, 3.0, 4.0, 5.0]
    other = gbc.GoSlotRow("go:span:x", (0x30, 0x40), 4, 1.0, gbc.PAIRING_SPAN)
    assert (other.sig, other.user_vas) not in consensus.paired_offsets   # keyed by both


def test_block_rows_no_longer_carry_masked_word_offsets():
    assert "masked_word_offsets" not in gbc.GoSlotRow.__dataclass_fields__


# -- one read per span ---------------------------------------------------------------


class _Memory:
    def __init__(self, base: int, data: bytes, holes: Tuple[Tuple[int, int], ...] = ()):
        self.base, self.data, self.holes, self.reads = base, data, holes, 0

    def read(self, va: int, n: int) -> Optional[bytes]:
        self.reads += 1
        lo = va - self.base
        if lo < 0 or lo + n > len(self.data):
            return None
        if any(lo < h_hi and h_lo < lo + n for h_lo, h_hi in self.holes):
            return None
        return self.data[lo:lo + n]


def test_span_bytes_slices_one_read():
    mem = _Memory(0x1000, bytes(range(256)) * 32)
    pages = gbc._SpanBytes(mem, 0x1000, 0x2000)
    assert pages.read(0x1010, 16) == mem.data[0x10:0x20]
    assert pages.head(0x1010) == mem.data[0x10:0x18]
    assert pages.read(0x1100, 8) == mem.data[0x100:0x108]
    assert mem.reads == 1


def test_span_bytes_falls_back_per_slot_when_the_span_has_a_hole():
    mem = _Memory(0x1000, bytes(range(256)) * 32, holes=((0x800, 0x900),))
    pages = gbc._SpanBytes(mem, 0x1000, 0x2000)
    assert pages.read(0x1010, 16) == mem.data[0x10:0x20]       # captured slot kept
    assert pages.read(0x1800, 16) is None                       # uncaptured slot
    assert pages.head(0x1010) is None
    assert mem.reads == 3

"""Go heap slot consensus (``engine/goheap_block_consensus.py``), synthetic.

The dumps are the in-memory Go processes of ``tests/test_go_span_pairing.py``
(spans at a different arena address per process). Each is wrapped as a
duck-typed dump -- ``heap``, ``member``, ``scan`` and the slots the real
``_Dump._read_slots`` reads -- and handed to ``_assemble`` directly, so the
anchor labels and reachability (normally the Go runtime metadata's) are set by
hand on the parsed slots.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Dict, List, Optional, Sequence

import numpy as np
import pytest

from memdiver.engine import goheap_block_consensus as gbc
from memdiver.engine.goheap_block_consensus import (
    PAIRING_ANCHOR,
    PAIRING_ANCHOR_SPAN,
    PAIRING_BLOCK,
    PAIRING_SPAN,
    TIER_FREED,
    TIER_LIVE,
    TIER_REACHABLE,
    GoHeapConsensus,
    GoHeapScan,
    GoSlotBlock,
    _assemble,
    _Dump,
    reduce_kept_slots,
)
from memdiver.engine.heap_block_verdicts import (
    KEEP_VERDICTS,
    VERDICT_DYNAMIC_CANDIDATE,
    ChunkVerdict,
    classify_blocks,
)
from tests.test_go_span_pairing import (
    CLASS_128_NOSCAN,
    ELEM,
    NELEMS,
    SPAN_PAGE,
    _fill_live,
    _GoProc,
)

N = 3
KEY_SIZE = 32
CLASS_128_SCAN = 10 << 1


def key_of(run: int, salt: int = 0) -> bytes:
    """32 distinct bytes (full entropy over a 32-byte window), different per run."""
    return bytes((7 * j + 29 * run + 101 * salt + 3) % 256 for j in range(KEY_SIZE))


# -- duck-typed dumps --------------------------------------------------------------------


def as_dump(proc: _GoProc) -> _Dump:
    """A dump with *proc*'s heap whose slots the production slot reader read."""
    dump = object.__new__(_Dump)
    dump.member = proc.member()
    dump.heap = dump.member.objects.heap
    dump.scan = GoHeapScan(go_heap=True, go_version="go1.22.2")
    dump.slots = {}
    dump._read_slots(None, dump.member.memory)
    return dump


def ranges_of(proc: _GoProc):
    starts = np.array([proc.mod, proc.arena], dtype="<u8")
    ends = np.array([proc.mod + 0x2000, proc.arena + 0x10_0000], dtype="<u8")
    return starts, ends, "vas"


def assemble(procs: Sequence[_GoProc], dumps: Optional[Sequence[_Dump]] = None,
             shift_window: Optional[int] = 0) -> GoHeapConsensus:
    dumps = list(dumps) if dumps is not None else [as_dump(p) for p in procs]
    return _assemble(dumps, [ranges_of(p) for p in procs],
                     [f"/dumps/run_{i}.msl" for i in range(len(procs))], shift_window)


def label(dump: _Dump, va: int, anchor: str, *, reachable: bool = True) -> None:
    slot = dump.slots[va]
    slot.anchor, slot.reachable = anchor, reachable


def slot_va(span, index: int) -> int:
    return span.start + index * ELEM


def rows_by(consensus: GoHeapConsensus, pairing: str) -> List[gbc.GoSlotRow]:
    return [r for r in consensus.signatures if r.pairing == pairing]


def row_at(consensus: GoHeapConsensus, dump: int, va: int) -> Optional[gbc.GoSlotRow]:
    rows = [r for r in consensus.signatures if r.user_vas[dump] == va]
    assert len(rows) <= 1, rows
    return rows[0] if rows else None


def reduce(consensus: GoHeapConsensus, ref: int = 0):
    verdicts = classify_blocks(consensus, ref, label="goheap",
                               needs_content_message="no content")
    slices, stats = reduce_kept_slots(consensus, verdicts, len(consensus.dump_paths))
    return verdicts, slices, stats


def covering(slices, va: int, length: int = KEY_SIZE):
    return [s for s in slices
            if s.verdict.va <= va and va + length <= s.verdict.va + s.verdict.length]


def unpaired_span(proc: _GoProc, run: int, page: int, spanclass: int = CLASS_128_NOSCAN):
    """A span whose live set differs per run, so span pairing never pairs it."""
    live = [0, 1, 2 + run]
    span = proc.span(page, live=live, spanclass=spanclass)
    _fill_live(proc, span, live, tag=9)
    return span


# -- (a) a key in a freed slot of a span every dump has -----------------------------------


FREED_KEY_SLOT, KEY_OFFSET = 4, 32


def _freed_key_procs():
    procs, spans = [], []
    for run in range(N):
        proc = _GoProc(run)
        span = proc.span(3 + 2 * run, live=[0, 1])
        _fill_live(proc, span, [0, 1])
        proc.put(slot_va(span, FREED_KEY_SLOT) + KEY_OFFSET, key_of(run))
        procs.append(proc)
        spans.append(span)
    return procs, spans


def test_a_key_in_a_freed_slot_is_span_paired_kept_and_survives_the_reduce():
    procs, spans = _freed_key_procs()
    consensus = assemble(procs)
    key_vas = tuple(slot_va(s, FREED_KEY_SLOT) for s in spans)

    row = row_at(consensus, 0, key_vas[0])
    assert row is not None and row.pairing == PAIRING_SPAN
    assert row.user_vas == key_vas and row.length == ELEM
    assert consensus.report["rows"][PAIRING_SPAN] == NELEMS
    assert consensus.report["rows"][PAIRING_BLOCK] == 0
    # The per-byte variance is exact: zero outside the key, positive across it.
    var = consensus.row_variance(row)
    assert var[:KEY_OFFSET].max() == 0 and var[KEY_OFFSET + KEY_SIZE:].max() == 0
    assert var[KEY_OFFSET:KEY_OFFSET + KEY_SIZE].min() > 0

    verdicts, slices, stats = reduce(consensus)
    (key_verdict,) = [v for v in verdicts if v.va == key_vas[0]]
    assert key_verdict.kept and key_verdict.row_key == row.sig
    assert stats["slots"] == sum(v.kept for v in verdicts)
    hit = covering(slices, key_vas[0] + KEY_OFFSET)
    assert len(hit) == 1
    (piece,) = hit
    assert (piece.pairing, piece.slot_state, piece.tier) == (PAIRING_SPAN, "freed", TIER_FREED)
    assert piece.slot_va == key_vas[0]
    assert piece.verdict.chunk.data == bytes(
        consensus._row_bytes(row)[0][piece.verdict.va - key_vas[0]:][:piece.verdict.length])
    # The reduce trims the slot to the varying bytes: nothing of the constant rest.
    assert all(s.verdict.va >= key_vas[0] + KEY_OFFSET - 16 for s in slices
               if s.slot_va == key_vas[0])


def test_every_reference_choice_finds_its_own_key():
    procs, spans = _freed_key_procs()
    consensus = assemble(procs)
    for ref in range(N):
        _verdicts, slices, _stats = reduce(consensus, ref)
        key_va = slot_va(spans[ref], FREED_KEY_SLOT) + KEY_OFFSET
        (piece,) = covering(slices, key_va)
        lo = key_va - piece.verdict.va
        assert piece.verdict.chunk.data[lo:lo + KEY_SIZE] == key_of(ref)


# -- (b) a label never overrides span pairing --------------------------------------------


def test_a_label_that_disagrees_with_span_pairing_loses():
    procs, paired, other = [], [], []
    for run in range(N):
        proc = _GoProc(run)
        span = proc.span(3 + 2 * run, live=[0, 1])
        _fill_live(proc, span, [0, 1])
        procs.append(proc)
        paired.append(span)
        other.append(unpaired_span(proc, run, 20 + run))
    dumps = [as_dump(p) for p in procs]
    # Dump 0 labels a slot of the span-paired span; the others label the same
    # (anchor, size) in an unpaired span -- the label points elsewhere.
    label(dumps[0], slot_va(paired[0], 1), "main.secret")
    for run in (1, 2):
        label(dumps[run], slot_va(other[run], 1), "main.secret")
    consensus = assemble(procs, dumps)

    row = row_at(consensus, 0, slot_va(paired[0], 1))
    assert row.pairing == PAIRING_SPAN
    assert row.user_vas == tuple(slot_va(s, 1) for s in paired)
    assert rows_by(consensus, PAIRING_ANCHOR) == []
    assert rows_by(consensus, PAIRING_ANCHOR_SPAN) == []
    assert consensus.report["anchor_pairing"] == {"label_pairs": 0, "anchor_spans": 0}
    # The other dumps' labelled slots stay with the block fallback.
    for run in (1, 2):
        row = row_at(consensus, run, slot_va(other[run], 1))
        assert row is None or row.pairing == PAIRING_BLOCK


# -- (c) labels pair otherwise-unpaired spans and single slots -----------------------------


def test_agreeing_labels_pair_whole_spans_and_lone_labels_pair_single_slots():
    procs, u_spans, v_spans = [], [], []
    for run in range(N):
        proc = _GoProc(run)
        u_spans.append(unpaired_span(proc, run, 3 + run))
        # Same slot size, other span geometry in run 1: no span vote, one slot row.
        v_spans.append(unpaired_span(proc, run, 30 + 2 * run,
                                     spanclass=CLASS_128_SCAN if run == 1
                                     else CLASS_128_NOSCAN))
        proc.put(slot_va(u_spans[-1], 40) + 8, key_of(run))  # a freed slot's residue
        procs.append(proc)
    dumps = [as_dump(p) for p in procs]
    for run, dump in enumerate(dumps):
        label(dump, slot_va(u_spans[run], 0), "main.a")
        label(dump, slot_va(u_spans[run], 1), "main.b")
        # A weaker vote (one label, another slot shift) for the same spans loses.
        label(dump, slot_va(u_spans[run], 2 + run), "main.c")
        label(dump, slot_va(v_spans[run], 0), "main.d")
    consensus = assemble(procs, dumps)

    assert consensus.report["rows"][PAIRING_SPAN] == 0
    assert consensus.report["anchor_pairing"] == {"label_pairs": 4, "anchor_spans": 1}
    span_rows = rows_by(consensus, PAIRING_ANCHOR_SPAN)
    assert len(span_rows) == NELEMS
    for index in range(NELEMS):
        row = row_at(consensus, 0, slot_va(u_spans[0], index))
        assert row.pairing == PAIRING_ANCHOR_SPAN
        assert row.user_vas == tuple(slot_va(s, index) for s in u_spans)
    # Freed slots are paired too: their residue has its exact per-byte variance.
    freed = row_at(consensus, 0, slot_va(u_spans[0], 40))
    assert consensus.row_variance(freed)[8:8 + KEY_SIZE].min() > 0
    # "main.c" was absorbed by the winning span pairing (slot 2 <-> slot 2), never
    # a row of its own.
    (anchor_row,) = rows_by(consensus, PAIRING_ANCHOR)
    assert anchor_row.user_vas == tuple(slot_va(s, 0) for s in v_spans)
    assert anchor_row.sig.endswith(f":s{ELEM}")
    # The rest of the V spans goes to the block fallback.
    assert row_at(consensus, 0, slot_va(v_spans[0], 5)) is None or \
        row_at(consensus, 0, slot_va(v_spans[0], 5)).pairing == PAIRING_BLOCK
    v_slot = slot_va(v_spans[0], 5)
    assert any(b.user_va == v_slot and b.sig.startswith("go:sc")
               for b in consensus.per_dump_chunks[0])


def test_the_freed_residue_of_an_anchor_span_survives_the_reduce():
    procs, u_spans = [], []
    for run in range(N):
        proc = _GoProc(run)
        u_spans.append(unpaired_span(proc, run, 3 + run))
        proc.put(slot_va(u_spans[-1], 40) + 8, key_of(run))
        procs.append(proc)
    dumps = [as_dump(p) for p in procs]
    for run, dump in enumerate(dumps):
        label(dump, slot_va(u_spans[run], 0), "main.a")
    consensus = assemble(procs, dumps)
    _verdicts, slices, _stats = reduce(consensus)
    (piece,) = covering(slices, slot_va(u_spans[0], 40) + 8)
    assert (piece.pairing, piece.slot_state) == (PAIRING_ANCHOR_SPAN, "freed")


# -- (d) the block fallback ----------------------------------------------------------------


def test_slots_no_step_pairs_go_to_the_block_fallback_and_a_key_there_survives():
    procs, paired, other = [], [], []
    for run in range(N):
        proc = _GoProc(run)
        span = proc.span(3 + 2 * run, live=[0, 1])
        _fill_live(proc, span, [0, 1])
        paired.append(span)
        other.append(unpaired_span(proc, run, 20 + run))
        proc.put(slot_va(other[-1], 10) + 16, key_of(run, salt=1))
        procs.append(proc)
    consensus = assemble(procs)

    assert consensus.report["rows"][PAIRING_SPAN] == NELEMS
    assert consensus.content is not None  # the fallback ran with content pairing
    fallback = [b for b in consensus.per_dump_chunks[0] if b.sig.startswith("go:sc")]
    assert {b.sig for b in fallback} == {f"go:sc{CLASS_128_NOSCAN}:s{ELEM}"}
    assert {b.user_va for b in fallback} == {slot_va(other[0], i) for i in range(NELEMS)}
    assert all(r.pairing == PAIRING_BLOCK for r in consensus.signatures
               if r.pairing not in (PAIRING_SPAN,))

    verdicts, slices, _stats = reduce(consensus)
    key_slot = slot_va(other[0], 10)
    (verdict,) = [v for v in verdicts if v.va == key_slot]
    assert verdict.verdict == VERDICT_DYNAMIC_CANDIDATE and verdict.kept
    (piece,) = covering(slices, key_slot + 16)
    assert piece.pairing == PAIRING_BLOCK and piece.slot_state == "freed"
    lo = key_slot + 16 - piece.verdict.va
    assert piece.verdict.chunk.data[lo:lo + KEY_SIZE] == key_of(0, salt=1)


# -- (e) reachability ranks, never filters --------------------------------------------------


def test_reachability_ranks_the_slices_and_drops_none():
    procs, spans = [], []
    for run in range(N):
        proc = _GoProc(run)
        span = proc.span(3 + 2 * run, live=[0, 1])
        # Keys in a live reachable slot, a live unreachable one and a freed one.
        for index, salt in ((0, 1), (1, 2), (6, 3)):
            proc.put(slot_va(span, index) + 64, key_of(run, salt))
        procs.append(proc)
        spans.append(span)
    dumps = [as_dump(p) for p in procs]
    for run, dump in enumerate(dumps):
        dump.slots[slot_va(spans[run], 0)].reachable = True
        dump.slots[slot_va(spans[run], 1)].reachable = False
    consensus = assemble(procs, dumps)
    _verdicts, slices, _stats = reduce(consensus)

    found = {index: covering(slices, slot_va(spans[0], index) + 64)
             for index in (0, 1, 6)}
    assert all(len(v) == 1 for v in found.values()), found
    tiers = {index: v[0].tier for index, v in found.items()}
    assert tiers == {0: TIER_REACHABLE, 1: TIER_LIVE, 6: TIER_FREED}
    assert found[1][0].reachable is False  # unreachable, still a candidate
    order = [slices.index(found[i][0]) for i in (0, 1, 6)]
    assert order == sorted(order)
    assert [s.tier for s in slices] == sorted(s.tier for s in slices)


# -- (f) a region that starts in the separator is clipped into the slot --------------------


def _verdict(va: int, data: bytes) -> ChunkVerdict:
    block = GoSlotBlock("go:sc21:s128", va, data, "freed", CLASS_128_NOSCAN)
    return ChunkVerdict(block, VERDICT_DYNAMIC_CANDIDATE)


def test_regions_are_clipped_to_the_slots_they_overlap(monkeypatch):
    from memdiver.engine import candidate_pipeline

    kept = [_verdict(0x1000, bytes(range(48))), _verdict(0x2000, bytes(range(100, 132)))]
    # Slab: separator [0, 64) | slot 0 [64, 112) | separator [112, 176)
    # | slot 1 [176, 208) | separator [208, 272).
    regions = [SimpleNamespace(offset=32, length=48, score=2.0),     # separator -> slot 0
               SimpleNamespace(offset=100, length=100, score=1.0)]   # slot 0 .. slot 1
    seen: Dict[str, object] = {}

    def fake_reduce(var, ref, num_dumps, **kwargs):
        seen.update(var=var, ref=ref, n=num_dumps, kwargs=kwargs)
        return SimpleNamespace(regions=regions, thresholds={"min_variance": 0.0},
                               stages=SimpleNamespace(to_dict=lambda: {}))

    monkeypatch.setattr(candidate_pipeline, "reduce_search_space", fake_reduce)
    slices, stats = reduce_kept_slots(GoHeapConsensus(), kept, 3)

    assert seen["ref"][64:112] == kept[0].chunk.data
    assert len(seen["ref"]) == 272 and seen["ref"][176:208] == kept[1].chunk.data
    assert not any(seen["ref"][:64]) and not any(seen["ref"][112:176])
    # An unpaired candidate's bytes carry UNPAIRED_VARIANCE, the separator none.
    assert seen["var"][64] == gbc.UNPAIRED_VARIANCE and seen["var"][0] == 0
    assert stats["slots"] == 2 and stats["slot_bytes"] == 80
    spans = sorted((s.verdict.va, s.verdict.length) for s in slices)
    assert spans == [(0x1000, 16), (0x1000 + 36, 12), (0x2000, 24)]
    for piece in slices:
        assert piece.verdict.va >= piece.slot_va
        base = kept[0] if piece.slot_va == 0x1000 else kept[1]
        lo = piece.verdict.va - piece.slot_va
        assert piece.verdict.chunk.data == base.chunk.data[lo:lo + piece.verdict.length]


def test_no_kept_slot_reduces_to_nothing():
    verdict = ChunkVerdict(GoSlotBlock("s", 0x10, b"x" * 16, "freed", 0), "missing")
    assert reduce_kept_slots(GoHeapConsensus(), [verdict], 3) == ([], {"slots": 0})
    assert "missing" not in KEEP_VERDICTS

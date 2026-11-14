"""Synthetic tests of shift-tolerant Go span pairing (R2 step 4).

The v2c gocryptfs situation in miniature: one member allocated two objects
fewer before the key, so its key span has 1 live slot and the key two slots
earlier (slot 3) than in the others (3 live slots, key in slot 5). No exact
signature pairs them; the shift stage must, with ``shift = +2``. Uses the fake
Go processes of :mod:`tests.test_go_span_pairing`.
"""

from __future__ import annotations

import numpy as np

from memdiver.engine.go_span_pairing import pair_go_spans
from memdiver.engine.go_span_shift import (MIN_SHIFT_MARGIN, MIN_SHIFT_SCORE, SlotProfile,
                                           shift_groups, shift_score)
from memdiver.engine.pointer_alignment import PairedObject
from tests.test_go_span_pairing import ELEM, NELEMS, _fill_live, _GoProc

WORDS = ELEM // 8
SHIFT = 2
KEY_SLOT = 3


def _residue(slot: int) -> bytes:
    """Free-slot residue of allocation step *slot* (same in every member)."""
    return b"".join((0x1000_0000_0000_0001 * (slot + 1) + w).to_bytes(8, "little")
                    for w in range(WORDS))


def _shifted_member(index: int, shift: int, page: int = 3) -> _GoProc:
    """Live slots ``0..shift``; residue step ``k`` sits in slot ``k + shift``."""
    proc = _GoProc(index)
    span = proc.span(page, live=list(range(shift + 1)))
    _fill_live(proc, span, range(shift + 1))
    for step in range(1, 9):
        proc.put(span.start + (step + shift) * ELEM, _residue(step))
    proc.put(span.start + (KEY_SLOT + shift) * ELEM, bytes([0x40 + index]) * 32)
    return proc


def _v2c_like(order=(0, 1, 2)):
    procs = [_shifted_member(0, 0), _shifted_member(1, SHIFT), _shifted_member(2, SHIFT)]
    return [procs[i] for i in order]


def _profile(states, words) -> SlotProfile:
    words = np.array(words, dtype=np.uint64).reshape(len(states), -1)
    return SlotProfile(np.array(states, dtype=np.int8), words, np.zeros_like(words))


# -- the score --------------------------------------------------------------------------


def test_the_score_peaks_at_the_true_shift():
    a = _profile([1, 0, 0, 0, 0], [[9], [11], [12], [13], [0]])
    b = _profile([1, 1, 1, 0, 0], [[9], [5], [6], [11], [12]])
    scores = {s: shift_score(a, b, s) for s in range(-2, 3)}
    assert max(scores, key=scores.get) == SHIFT
    # live<->live +1, two equal residue words +2, no live/free mismatch
    assert scores[SHIFT] == 3
    assert scores[0] == 1 + 1 - 2  # slot 0 live+content, slots 1/2 live vs free


def test_disjoint_slots_score_zero():
    a = _profile([1], [[1]])
    assert shift_score(a, a, 1) == 0 and shift_score(a, a, -1) == 0


# -- pairing --------------------------------------------------------------------------


def test_a_shifted_key_span_is_paired_slot_by_slot():
    procs = _v2c_like()
    result = pair_go_spans([p.member() for p in procs])
    rep = result.report
    assert rep["signature_pairs"] == 0 and rep["shift_pairs"] == 1
    key = next(o for o in result.objects if o.path.endswith(f"#{KEY_SLOT}@shift=0,2,2"))
    assert key.member_vas == (procs[0].spans[0].start + KEY_SLOT * ELEM,
                              procs[1].spans[0].start + (KEY_SLOT + SHIFT) * ELEM,
                              procs[2].spans[0].start + (KEY_SLOT + SHIFT) * ELEM)
    assert key.state == "free"
    assert rep["objects"] == NELEMS - SHIFT  # rows where every member has the slot


def test_shift_pairing_is_member_order_independent():
    fwd = pair_go_spans([p.member() for p in _v2c_like()])
    rev = pair_go_spans([p.member() for p in _v2c_like((2, 1, 0))])

    def rows(result, order):
        return sorted((o.path.split("@")[0], tuple(o.member_vas[order.index(i)]
                                                   for i in range(3)))
                      for o in result.objects)
    assert rows(fwd, [0, 1, 2]) == rows(rev, [2, 1, 0])
    assert {o.path.split("@shift=")[1] for o in rev.objects} == {"2,2,0"}


def test_an_ambiguous_match_below_the_margin_is_skipped():
    procs = _v2c_like()[:2]
    twin = procs[0].span(7, live=[0])  # a second, identical candidate in member 0
    _fill_live(procs[0], twin, [0])
    for step in range(1, 9):
        procs[0].put(twin.start + step * ELEM, _residue(step))
    rep = pair_go_spans([p.member() for p in procs]).report
    assert rep["shift_candidates"] == 3 and rep["shift_pairs"] == 0


def test_ties_between_shifts_are_never_accepted_in_any_order():
    # Periodic residue: every shift scores the same, so no shift is "clearly" right.
    procs = [_GoProc(i) for i in range(2)]
    for p, live in zip(procs, ([0], [0, 1])):
        span = p.span(3, live=live)
        for slot in range(len(live), NELEMS):
            p.put(span.start + slot * ELEM, _residue(1))
    for members in ([p.member() for p in procs], [p.member() for p in reversed(procs)]):
        assert pair_go_spans(members).report["shift_pairs"] == 0


def test_near_empty_spans_are_not_paired_on_noise():
    procs = [_GoProc(i) for i in range(2)]
    procs[0].span(3, live=[0])
    procs[1].span(3, live=[0, 1])
    rep = pair_go_spans([p.member() for p in procs]).report
    assert rep["shift_candidates"] == 2 and rep["shift_pairs"] == 0


def _pointer_object(procs, slots) -> PairedObject:
    vas = tuple(p.spans[0].start + slot * ELEM for p, slot in zip(procs, slots))
    return PairedObject(ELEM, vas, "mod:/usr/bin/app:+0x10 -> +0x0", 1, "allocator")


def test_pointer_evidence_against_the_shift_rejects_the_pair():
    procs = _v2c_like()
    against = [_pointer_object(procs, (slot, slot, slot)) for slot in (1, 4)]  # unshifted
    rep = pair_go_spans([p.member() for p in procs], claimed_by=against).report
    assert rep["shift_pairs"] == 0 and rep["shift_rejected_by_pointer"] == 1


def test_a_single_contradiction_is_tolerated():
    procs = _v2c_like()
    rep = pair_go_spans([p.member() for p in procs],
                        claimed_by=[_pointer_object(procs, (1, 1, 1))]).report
    assert rep["shift_pairs"] == 1 and rep["shift_rejected_by_pointer"] == 0


def test_pointer_evidence_for_the_shift_keeps_the_pair():
    procs = _v2c_like()
    confirming = _pointer_object(procs, (1, 1 + SHIFT, 1 + SHIFT))
    rep = pair_go_spans([p.member() for p in procs], claimed_by=[confirming]).report
    assert rep["shift_pairs"] == 1 and rep["shift_rejected_by_pointer"] == 0
    assert rep["claimed_by_pointer"] == 1  # its slot row is the pointer's, not the span's


def test_a_zero_window_turns_the_stage_off():
    rep = pair_go_spans([p.member() for p in _v2c_like()], shift_window=0).report
    assert rep["shift_pairs"] == 0 and rep["objects"] == 0


def test_shift_groups_need_every_member_pair_to_agree():
    good = _profile([1, 0, 0], [[9], [11], [12]])
    other = _profile([1, 0, 0], [[7], [21], [22]])
    strong = MIN_SHIFT_SCORE + MIN_SHIFT_MARGIN
    good = SlotProfile(good.states, np.repeat(good.words, strong, axis=1),
                       np.zeros((3, strong), dtype=np.uint64))
    other = SlotProfile(other.states, np.repeat(other.words, strong, axis=1),
                        np.zeros((3, strong), dtype=np.uint64))
    assert [g.spans for g in shift_groups([[good], [good], [good]], 2)] == [(0, 0, 0)]
    assert shift_groups([[good], [good], [other]], 2) == []

"""Synthetic tests of Go span signature pairing (R2 step 3).

Each member is a fake Go process: a module ``/usr/bin/app`` (r-x text + rw-
data) at a member-specific base and an anonymous arena whose spans sit at
member-specific addresses. Spans are real :class:`GoSpan` records, the heap a
real :class:`GoHeap`, so slot states come from ``freeindex`` / ``allocBits``
exactly as on a parsed dump.
"""

from __future__ import annotations

import struct
from dataclasses import replace
from typing import Dict, List, Optional, Sequence, Tuple

import numpy as np

from memdiver.core.module_relative import AlignmentVma
from memdiver.engine.consensus import ConsensusVector
from memdiver.engine.consensus_propagation import propagate_into
from memdiver.engine.go_span_pairing import (EXTENT_GO_SPAN, go_heap_of,
                                             pair_go_spans, span_signature)
from memdiver.engine.pointer_alignment import (GoHeapObjects, Member, ObjectExtent,
                                               PairedObject)
from memdiver.heap.allocators.golang import GoHeap
from memdiver.heap.allocators.golang_runtime import SPAN_IN_USE, GoSpan

APP = "/usr/bin/app"
SPAN_PAGE = 8192
ELEM = 128
NELEMS = SPAN_PAGE // ELEM
CLASS_128_NOSCAN = 10 << 1 | 1
KEY_SLOT, KEY_OFFSET = 4, 32


class _Memory:
    def __init__(self) -> None:
        self.segments: Dict[int, bytearray] = {}

    def read(self, va: int, n: int) -> Optional[bytes]:
        for start, data in self.segments.items():
            if start <= va and va + n <= start + len(data):
                return bytes(data[va - start:va - start + n])
        return None


class _GoProc:
    """A fake Go process; *index* moves its module and arena."""

    def __init__(self, index: int) -> None:
        self.mod = 0x5550_0000_0000 + index * 0x10_0000_0000
        self.arena = 0xC000_0000_00 + index * 0x10_0000
        self.memory = _Memory()
        self.memory.segments[self.arena] = bytearray(0x10_0000)
        self.spans: List[GoSpan] = []

    def span(self, page: int, live: Sequence[int], spanclass: int = CLASS_128_NOSCAN,
             elemsize: int = ELEM) -> GoSpan:
        """A one-page span at arena page *page* whose slots *live* are allocated."""
        bits = bytearray(8)
        for i in live:
            bits[i // 8] |= 1 << (i % 8)
        start = self.arena + page * SPAN_PAGE
        span = GoSpan(va=0, start=start, npages=1, spanclass=spanclass, state=SPAN_IN_USE,
                      elemsize=elemsize, nelems=SPAN_PAGE // elemsize, freeindex=0,
                      alloc_count=len(live), alloc_bits_va=0,
                      limit=start + SPAN_PAGE // elemsize * elemsize, alloc_bits=bytes(bits))
        self.spans.append(span)
        return span

    def put(self, va: int, data: bytes) -> None:
        buf = self.memory.segments[self.arena]
        buf[va - self.arena:va - self.arena + len(data)] = data

    def word(self, va: int, value: int) -> None:
        self.put(va, struct.pack("<Q", value))

    def member(self) -> Member:
        vmas = [AlignmentVma(self.mod, self.mod + 0x1000, APP, True, False, "r-x"),
                AlignmentVma(self.mod + 0x1000, self.mod + 0x2000, APP, True, False, "rw-"),
                AlignmentVma(self.arena, self.arena + 0x10_0000, "", False, False, "rw-")]
        return Member(self.memory, GoHeapObjects(GoHeap(spans=tuple(self.spans))), vmas)


def _fill_live(proc: _GoProc, span: GoSpan, slots: Sequence[int], tag: int = 7) -> None:
    """Live slots: a module pointer, a zero word, then *tag* words (same shape everywhere)."""
    for i in slots:
        base = span.start + i * ELEM
        proc.word(base, proc.mod + 0x1100)
        proc.word(base + 16, tag)
        proc.word(base + 24, 0xFFFF)


def _key_spans(n: int, *, page_of=lambda i: 3 + 2 * i) -> Tuple[List[_GoProc], List[GoSpan]]:
    """*n* members, each a 128-B span (slots 0..1 live) with a key in freed slot 4."""
    procs, spans = [], []
    for i in range(n):
        p = _GoProc(i)
        span = p.span(page_of(i), live=[0, 1])
        _fill_live(p, span, [0, 1])
        p.put(span.start + KEY_SLOT * ELEM + KEY_OFFSET, bytes([0x40 + i]) * 32)
        procs.append(p)
        spans.append(span)
    return procs, spans


# -- the adapter ------------------------------------------------------------------------


def test_go_heap_objects_resolve_elemsize_slots_with_their_state():
    proc = _GoProc(0)
    span = proc.span(2, live=[0])
    objects = proc.member().objects
    assert objects.object_at(span.start + 5) == ObjectExtent(span.start, ELEM, "in_use")
    assert objects.object_at(span.start + ELEM + 9) == ObjectExtent(span.start + ELEM,
                                                                     ELEM, "free")
    assert objects.object_at(proc.arena) is None  # no span there
    assert objects.size_slack == 0


# -- pairing -----------------------------------------------------------------------------


def test_a_unique_span_pairs_every_slot_free_ones_included():
    procs, spans = _key_spans(3)
    result = pair_go_spans([p.member() for p in procs])
    rep = result.report
    assert rep["enabled"] and rep["signature_pairs"] == 1 and rep["objects"] == NELEMS
    key = next(o for o in result.objects if o.path.endswith(f"#{KEY_SLOT}"))
    assert key.member_vas == tuple(s.start + KEY_SLOT * ELEM for s in spans)
    assert (key.state, key.depth, key.length, key.extent_source) == (
        "free", 0, ELEM, EXTENT_GO_SPAN)
    assert key.path.startswith(f"span:{CLASS_128_NOSCAN}:")
    assert rep["object_states"] == {"free": NELEMS - 2, "in_use": 2}


def test_module_pointers_are_compared_module_relative():
    procs, _spans = _key_spans(2)
    # Same module offset at different (ASLR) bases: still one signature.
    sigs = {span_signature(go_heap_of(p.member()), p.spans[0], p.member())[0] for p in procs}
    assert len(sigs) == 1
    procs[1].word(procs[1].spans[0].start, procs[1].mod + 0x1108)  # another offset
    assert pair_go_spans([p.member() for p in procs]).report["signature_pairs"] == 0


def test_freed_slot_residue_does_not_change_the_signature():
    procs, _spans = _key_spans(2)
    procs[1].put(procs[1].spans[0].start + 40 * ELEM, b"\x99" * 64)  # free-slot residue
    assert pair_go_spans([p.member() for p in procs]).report["signature_pairs"] == 1


def test_a_mismatched_size_class_is_not_paired():
    procs, _spans = _key_spans(2)
    procs[1].spans[0] = replace(procs[1].spans[0], spanclass=23)
    rep = pair_go_spans([p.member() for p in procs]).report
    assert rep["paired_spans"] == 0 and rep["objects"] == 0
    assert rep["missing_signatures"] == 2


def test_ambiguous_spans_are_split_by_pointer_masked_content():
    procs = [_GoProc(i) for i in range(2)]
    for i, p in enumerate(procs):
        for page, tag in ((3 + i, 7), (9 + 2 * i, 8)):  # same shape, other values
            span = p.span(page, live=[0, 1])
            _fill_live(p, span, [0, 1], tag=tag)
    result = pair_go_spans([p.member() for p in procs])
    rep = result.report
    assert rep["ambiguous_signatures"] == 1 and rep["content_pairs"] == 2
    assert rep["signature_pairs"] == 0 and rep["ambiguous_spans_skipped"] == 0
    tag8 = {o.member_vas for o in result.objects if o.path.endswith("#0")}
    assert (procs[0].arena + 9 * SPAN_PAGE, procs[1].arena + 11 * SPAN_PAGE) in tag8


def test_ambiguous_spans_with_equal_content_are_skipped_and_counted():
    procs = [_GoProc(i) for i in range(2)]
    for p in procs:
        for page in (3, 5):
            _fill_live(p, p.span(page, live=[0, 1]), [0, 1])
    rep = pair_go_spans([p.member() for p in procs]).report
    assert rep["paired_spans"] == 0 and rep["ambiguous_spans_skipped"] == 4


def test_pairing_is_member_order_independent():
    procs, _spans = _key_spans(3)
    fwd = pair_go_spans([p.member() for p in procs])
    rev = pair_go_spans([p.member() for p in reversed(procs)])
    assert [o.path for o in fwd.objects] == [o.path for o in rev.objects]
    assert [o.member_vas for o in fwd.objects] == [o.member_vas[::-1] for o in rev.objects]


def test_already_aligned_and_pointer_claimed_slots_are_skipped():
    procs, spans = _key_spans(2)
    claimed = PairedObject(ELEM, tuple(s.start for s in spans), "mod:x -> +0x8", 1, "allocator")
    rep = pair_go_spans([p.member() for p in procs], claimed_by=[claimed],
                        already_aligned=lambda vas: vas[0] == spans[0].start + ELEM).report
    assert rep["claimed_by_pointer"] == 1 and rep["already_aligned"] == 1
    assert rep["objects"] == NELEMS - 2


def test_a_member_without_a_go_heap_disables_span_pairing():
    procs, _spans = _key_spans(2)
    members = [p.member() for p in procs]
    members[1] = Member(members[1].memory, _NotGo(), members[1].vmas)
    assert go_heap_of(members[1]) is None
    assert pair_go_spans(members).report == {"enabled": False}


class _NotGo:
    def object_at(self, va: int) -> Optional[ObjectExtent]:
        return None


# -- the consensus rows --------------------------------------------------------------------


def test_span_rows_are_appended_with_their_path_and_state():
    procs, spans = _key_spans(2)
    cm = ConsensusVector()
    cm.num_dumps, cm.size, cm.msl_layout = 2, 0, []
    cm.variance, cm.reference_bytes = np.zeros(0, dtype=np.float32), b""
    report = propagate_into(cm, procs, member_factory=lambda p: p.member())
    assert report["go_spans"]["objects"] == NELEMS and report["rows"] == NELEMS
    row = next(r for r in cm.object_rows if r.path.endswith(f"#{KEY_SLOT}"))
    assert (row.state, row.extent_source, row.depth) == ("free", EXTENT_GO_SPAN, 0)
    key_va = [s.start + KEY_SLOT * ELEM + KEY_OFFSET for s in spans]
    for i, va in enumerate(key_va):
        walk = list(cm._walk_va_window(i, va, 32))
        assert [(n, slab) for _w, n, slab, _r in walk] == [(32, row.slab_offset + KEY_OFFSET)]
    assert cm.variance[row.slab_offset + KEY_OFFSET:row.slab_offset + KEY_OFFSET + 32].min() > 0

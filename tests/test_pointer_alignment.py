"""Synthetic tests of ``engine.pointer_alignment`` (R2 step 1).

Each member is a fake process: a module (``/bin/app``: r-x text + rw- data)
at a member-specific base, a ``[heap]`` at a member-specific base holding
objects at member-specific offsets, and an anonymous region no allocator
knows. Roots are the module's writable slots, aligned by module-relative key.
"""

from __future__ import annotations

import struct
from typing import Dict, List, Optional, Tuple

import numpy as np
import pytest

from memdiver.core.module_relative import AlignmentVma
from memdiver.engine.object_consensus import build_object_vector
from memdiver.engine.pointer_alignment import (
    EXTENT_ALLOCATOR, EXTENT_WINDOW, HeapLayoutObjects, Member, ObjectExtent,
    module_slot_runs, paired_slices, propagate)
from memdiver.heap.model import AllocatorKind, ChunkState, HeapChunk, HeapLayout

APP = "/bin/app"
PAGE = 0x1000
HEAP_SIZE = 0x8000


class _Memory:
    def __init__(self, segments: Dict[int, bytearray], holes=()) -> None:
        self._segments, self._holes = segments, list(holes)

    def read(self, va: int, n: int) -> Optional[bytes]:
        if any(lo < va + n and va < hi for lo, hi in self._holes):
            return None
        for start, data in self._segments.items():
            if start <= va and va + n <= start + len(data):
                return bytes(data[va - start:va - start + n])
        return None


class _Objects:
    def __init__(self, extents: List[ObjectExtent], size_slack: int = 0) -> None:
        self._extents, self.size_slack = extents, size_slack

    def object_at(self, va: int) -> Optional[ObjectExtent]:
        return next((e for e in self._extents if e.start <= va < e.start + e.size), None)


class _Proc:
    """A fake process; ``shift`` moves its module, heap objects and anon region."""

    def __init__(self, index: int, shift: int = 0) -> None:
        self.mod = 0x5550_0000_0000 + index * 0x10_0000_0000
        self.data_va = self.mod + PAGE
        self.heap_va = 0x5560_0000_0000 + index * 0x10_0000_0000
        self.anon_va = 0x7F00_0000_0000 + index * 0x10_0000_0000
        self.shift = shift
        self.data, self.heap, self.anon = bytearray(PAGE), bytearray(HEAP_SIZE), bytearray(PAGE)
        self.extents: List[ObjectExtent] = []
        self.holes: List[Tuple[int, int]] = []
        self.size_slack = 0

    def obj(self, off: int, size: int, state: str = "in_use") -> int:
        va = self.heap_va + off + self.shift
        self.extents.append(ObjectExtent(va, size, state))
        return va

    def put(self, va: int, value: int) -> None:
        for base, buf in ((self.data_va, self.data), (self.heap_va, self.heap),
                          (self.anon_va, self.anon)):
            if base <= va < base + len(buf):
                buf[va - base:va - base + 8] = struct.pack("<Q", value)
                return
        raise AssertionError(f"{va:#x} outside the fake process")

    def root(self, slot: int, value: int) -> None:
        self.put(self.data_va + slot, value)

    def member(self) -> Member:
        vmas = [AlignmentVma(self.mod, self.mod + PAGE, APP, True, False, "r-x"),
                AlignmentVma(self.data_va, self.data_va + PAGE, APP, True, False, "rw-"),
                AlignmentVma(self.heap_va, self.heap_va + HEAP_SIZE, "[heap]", False, True, "rw-"),
                AlignmentVma(self.anon_va, self.anon_va + PAGE, "", False, False, "rw-")]
        memory = _Memory({self.data_va: self.data, self.heap_va: self.heap,
                          self.anon_va: self.anon}, self.holes)
        return Member(memory, _Objects(self.extents, self.size_slack), vmas)


def _procs(n: int = 2) -> List[_Proc]:
    return [_Proc(i, shift=0x40 * i) for i in range(n)]


def _run(procs, **kw):
    members = [p.member() for p in procs]
    return propagate(members, module_slot_runs(members), **kw), members


def _chain(procs, sizes, field=0x8, root_slot=0x10):
    """root -> obj0 -(+field)-> obj1 -> ...; returns the per-process object VAs."""
    per_proc = []
    for p in procs:
        vas = [p.obj(0x100 * (k + 1), size) for k, size in enumerate(sizes)]
        p.root(root_slot, vas[0])
        for parent, child in zip(vas, vas[1:]):
            p.put(parent + field, child)
        per_proc.append(vas)
    return per_proc


# -- pairing ------------------------------------------------------------------------


@pytest.mark.parametrize("n", [2, 3])
def test_a_pointer_chain_pairs_shifted_objects_with_their_path(n):
    procs = _procs(n)
    vas = _chain(procs, [64, 32])
    res, _ = _run(procs)
    by_depth = {o.depth: o for o in res.objects}
    assert [o.depth for o in res.objects] == [1, 2]
    assert by_depth[1].member_vas == tuple(v[0] for v in vas)
    assert by_depth[2].member_vas == tuple(v[1] for v in vas)
    assert by_depth[2].length == 32
    assert by_depth[2].extent_source == EXTENT_ALLOCATOR
    assert by_depth[2].path == f"mod:{APP}:{0x1010:#014x} -> +0x8"
    assert res.report["roots"] == 1
    assert res.report["pairs"] == 2 and res.report["bytes"] == 96
    assert res.report["depth_hist"] == {1: 1, 2: 1}


def test_two_slots_pointing_at_one_object_pair_it_once():
    procs = _procs()
    vas = _chain(procs, [64])
    for p, v in zip(procs, vas):
        p.root(0x18, v[0] + 0x10)  # alias: a second slot, into the same object
    res, _ = _run(procs)
    assert res.report["pairs"] == 1
    assert res.report["rejected"]["aliases"] == 1
    assert res.report["roots"] == 2


def test_a_pointer_cycle_terminates():
    procs = _procs()
    vas = _chain(procs, [64, 64])
    for p, v in zip(procs, vas):
        p.put(v[1] + 0x8, v[0])  # obj1 points back at obj0
    res, _ = _run(procs)
    assert res.report["pairs"] == 2
    assert res.report["rejected"]["aliases"] == 1


def test_one_member_address_claimed_by_two_tuples_drops_both():
    procs = _procs()
    a0 = procs[0].obj(0x100, 64)
    procs[0].root(0x10, a0)
    procs[0].root(0x18, a0)
    b, c = procs[1].obj(0x100, 64), procs[1].obj(0x200, 64)
    procs[1].root(0x10, b)
    procs[1].root(0x18, c)
    res, _ = _run(procs)
    assert res.report["conflicts"] == 1
    assert res.objects == []


def test_a_size_mismatch_is_not_paired():
    procs = _procs()
    procs[0].root(0x10, procs[0].obj(0x100, 64))
    procs[1].root(0x10, procs[1].obj(0x100, 96))
    res, _ = _run(procs)
    assert res.objects == [] and res.report["rejected"]["size_mismatch"] == 1


def test_sizes_within_the_allocator_slack_pair_at_the_smaller_length():
    procs = _procs()
    for p in procs:
        p.size_slack = 16
    procs[0].root(0x10, procs[0].obj(0x100, 112))
    procs[1].root(0x10, procs[1].obj(0x100, 128))
    res, _ = _run(procs)
    assert [o.length for o in res.objects] == [112]
    assert res.report["rejected"]["size_slack_pairs"] == 1


def test_a_different_entry_offset_is_not_paired():
    procs = _procs()
    procs[0].root(0x10, procs[0].obj(0x100, 64) + 0x10)
    procs[1].root(0x10, procs[1].obj(0x100, 64) + 0x18)
    res, _ = _run(procs)
    assert res.objects == [] and res.report["rejected"]["offset_mismatch"] == 1


def test_a_freed_target_is_a_stale_copy_and_not_followed():
    procs = _procs()
    for p in procs:
        stale = p.obj(0x100, 64, "free" if p is procs[1] else "in_use")
        p.root(0x10, stale)
        p.put(stale + 0x8, p.obj(0x300, 32))  # would be depth 2 if followed
    res, _ = _run(procs)
    assert res.objects == []
    assert [(o.state, o.depth) for o in res.stale_copies] == [("free", 1)]
    assert res.report["stale_copies"] == 1


def test_an_uncaptured_target_is_not_paired():
    procs = _procs()
    vas = _chain(procs, [64])
    procs[1].holes.append((vas[1][0] + 0x20, vas[1][0] + 0x28))
    res, _ = _run(procs)
    assert res.objects == [] and res.report["rejected"]["uncaptured"] == 1


def test_recursion_stops_at_the_depth_cap():
    procs = _procs()
    _chain(procs, [64] * 6)
    res, _ = _run(procs, max_depth=4)
    assert res.report["depth_hist"] == {1: 1, 2: 1, 3: 1, 4: 1}
    assert res.report["caps_hit"] == {"depth_frontier": 1}


def test_pairing_stops_at_the_pair_cap():
    procs = _procs()
    _chain(procs, [64] * 6)
    res, _ = _run(procs, max_pairs=2)
    assert res.report["pairs"] == 2 and res.report["caps_hit"]["pairs"] >= 1


def test_an_unknown_allocator_pairs_a_window_clipped_to_the_mapping():
    procs = _procs()
    for p in procs:
        p.root(0x10, p.anon_va + PAGE - 0x40)  # 64 bytes before the VMA end
        p.root(0x18, p.anon_va + 0x100)
    res, _ = _run(procs, window=128)
    assert sorted(o.length for o in res.objects) == [64, 128]
    assert {o.extent_source for o in res.objects} == {EXTENT_WINDOW}
    assert res.report["extent_source"] == {EXTENT_WINDOW: 2}


def test_a_target_known_to_only_some_allocators_is_not_paired():
    procs = _procs()
    procs[0].root(0x10, procs[0].obj(0x100, 64))
    procs[1].root(0x10, procs[1].heap_va + 0x100)  # inside [heap], no object
    res, _ = _run(procs)
    assert res.objects == [] and res.report["rejected"]["mixed_extent"] == 1


def test_pointers_into_modules_are_not_roots():
    procs = _procs()
    for p in procs:
        p.root(0x10, p.mod + 0x10)
    res, _ = _run(procs)
    assert res.report["roots"] == 0 and res.objects == []


# -- roots ----------------------------------------------------------------------------


def test_module_slot_runs_pair_writable_module_pages_by_key():
    members = [p.member() for p in _procs(3)]
    runs = module_slot_runs(members)
    assert len(runs) == 1
    assert runs[0].length == PAGE
    assert runs[0].vas == tuple(m.vmas[1].start for m in members)


# -- rows for the consensus ------------------------------------------------------------


def test_paired_slices_feed_the_object_consensus():
    procs = _procs()
    vas = _chain(procs, [64, 32])
    for k, p in enumerate(procs):
        p.heap[vas[k][1] - p.heap_va] = 0x10 * (k + 1)  # one differing key byte
    res, members = _run(procs)
    slices = paired_slices(res.objects, members)
    cm, segments = build_object_vector(slices, ["a", "b"], None)
    assert cm.size == 96
    assert [row[:2] for row in cm.msl_layout] == [(0, 64), (64, 32)]
    assert cm.msl_layout[1][2] == list(res.objects[1].member_vas)
    varying = set(np.flatnonzero(cm.variance).tolist())
    assert 64 in varying  # the differing key byte
    assert varying - {64} <= set(range(8, 16))  # else only the pointer word varies
    assert segments[1].key == res.objects[1].path


# -- the ptmalloc2 adapter --------------------------------------------------------------


def _chunk(va, size, state, bin_=None):
    return HeapChunk(va=va, size=size, state=state, header_len=16,
                     user_va=va + 16, user_len=size - 16, bin=bin_)


def test_heap_layout_objects_resolve_user_data_header_and_top():
    layout = HeapLayout(AllocatorKind.PTMALLOC2, chunks=(
        _chunk(0x1000, 0x50, ChunkState.IN_USE),
        _chunk(0x1050, 0x30, ChunkState.CACHED),
        _chunk(0x1080, 0x1000, ChunkState.FREE, bin_="top")))
    objects = HeapLayoutObjects(layout)
    assert objects.object_at(0x1018) == ObjectExtent(0x1010, 0x40, "in_use")
    assert objects.object_at(0x1060) == ObjectExtent(0x1060, 0x20, "cached")
    assert objects.object_at(0x1004).state == "header"
    assert objects.object_at(0x1100).state == "top"
    assert objects.object_at(0x5000) is None
    assert objects.size_slack == 16


# -- level-synchronous settling (R2 step 3) ----------------------------------------------


def _conflicting_procs():
    """3 members; slot 0x10 and 0x18 reach one object in member 0, two in the
    others (a conflict), and slot 0x20 reaches a chain that pairs cleanly."""
    procs = _procs(3)
    for p in procs:
        a, b = p.obj(0x100, 64), p.obj(0x200, 64)
        p.root(0x10, a)
        p.root(0x18, a if p is procs[0] else b)
        c, d = p.obj(0x400, 64), p.obj(0x500, 32)
        p.root(0x20, c)
        p.put(c + 0x8, d)
    return procs


def _normalized(res, perm):
    return {tuple(o.member_vas[i] for i in perm): (o.path, o.depth, o.state)
            for o in res.objects + res.stale_copies}


def test_pairs_do_not_depend_on_the_member_order():
    procs = _conflicting_procs()
    fwd, _ = _run(procs)
    rev, _ = _run(procs[::-1])
    assert _normalized(fwd, [0, 1, 2]) == _normalized(rev, [2, 1, 0])
    assert fwd.report["conflicts"] == rev.report["conflicts"] == 1
    assert fwd.report["pairs"] == 2


def test_a_tuple_reached_twice_in_one_level_keeps_the_lowest_path():
    procs = _procs()
    for p in procs:
        target = p.obj(0x100, 64)
        p.root(0x28, target)
        p.root(0x10, target)
    res, _ = _run(procs)
    assert [o.path for o in res.objects] == [f"mod:{APP}:{0x1010:#014x}"]
    assert res.report["rejected"]["aliases"] == 1

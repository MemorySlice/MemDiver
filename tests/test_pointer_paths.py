"""Synthetic tests of ``engine.pointer_paths`` (the ``pointer_path`` locator's learner).

Each fake process maps a module ``/opt/x/bin/app`` (r-- header, rw- data) at a
process-specific base, a ``[heap]`` whose objects sit at process-specific
offsets (two "layout families"), and a key buffer reached through
``app.data+0x10 -> obj A (+0x18) -> obj B (+0x20) -> key``.
"""

from __future__ import annotations

import struct
from typing import Dict, List, Optional

import pytest

from memdiver.core.module_relative import AlignmentVma
from memdiver.engine.pointer_alignment import Member, ObjectExtent
from memdiver.engine.pointer_paths import (
    PointerPath, SourcePaths, learn_common_paths, paths_to_key)

PAGE = 0x1000
KEY = bytes(range(0x40, 0x60))
APP = "/opt/x/bin/app"


class _Memory:
    def __init__(self, segments: Dict[int, bytearray]) -> None:
        self.segments = segments

    def read(self, va: int, n: int) -> Optional[bytes]:
        for start, data in self.segments.items():
            if start <= va and va + n <= start + len(data):
                return bytes(data[va - start:va - start + n])
        return None


class _Objects:
    size_slack = 0

    def __init__(self, extents: List[ObjectExtent]) -> None:
        self.extents = extents

    def object_at(self, va: int) -> Optional[ObjectExtent]:
        return next((e for e in self.extents if e.start <= va < e.start + e.size), None)


class _NoAllocator:
    def object_at(self, va: int) -> Optional[ObjectExtent]:
        return None


class _Proc:
    def __init__(self, index: int, family: int = 0, module: str = APP) -> None:
        self.module = module
        self.base = 0x5550_0000_0000 + index * 0x10_0000_0000
        self.data_va = self.base + PAGE
        self.heap_va = 0x5560_0000_0000 + index * 0x10_0000_0000
        self.header = bytearray(PAGE)
        self.data, self.heap = bytearray(PAGE), bytearray(4 * PAGE)
        self.extents: List[ObjectExtent] = []
        offsets = (0x100, 0x400, 0x800) if family == 0 else (0x900, 0x200, 0x600)
        self.obj_a, self.obj_b, self.key_buf = (self.alloc(o, 0x80) for o in offsets)

    def alloc(self, offset: int, size: int) -> int:
        va = self.heap_va + offset
        self.extents.append(ObjectExtent(va, size, "in_use"))
        return va

    def put(self, va: int, value: int) -> None:
        for start, buf in ((self.data_va, self.data), (self.heap_va, self.heap)):
            if start <= va < start + len(buf):
                buf[va - start:va - start + 8] = struct.pack("<Q", value)
                return
        raise AssertionError(hex(va))

    def chain(self, root: int = 0x10, field_a: int = 0x18, field_b: int = 0x20,
              key_at: int = 0) -> "_Proc":
        self.put(self.data_va + root, self.obj_a)
        self.put(self.obj_a + field_a, self.obj_b)
        self.put(self.obj_b + field_b, self.key_buf)
        start = self.key_buf - self.heap_va + key_at
        self.heap[start:start + len(KEY)] = KEY
        return self

    def member(self, allocator: bool = True) -> Member:
        vmas = [AlignmentVma(self.base, self.base + PAGE, self.module, True, False, "r--"),
                AlignmentVma(self.data_va, self.data_va + PAGE, self.module, True, False, "rw-"),
                AlignmentVma(self.heap_va, self.heap_va + len(self.heap), "[heap]", False, True,
                             "rw-")]
        memory = _Memory({self.base: self.header, self.data_va: self.data,
                          self.heap_va: self.heap})
        return Member(memory, _Objects(self.extents) if allocator else _NoAllocator(), vmas)


EXPECTED = PointerPath("app", PAGE + 0x10, (0x18, 0x20), 0, len(KEY))


def _learn(procs, **kw):
    return learn_common_paths([paths_to_key(p.member(**kw), KEY) for p in procs])


def test_one_source_finds_the_module_rooted_path():
    found = paths_to_key(_Proc(0).chain().member(), KEY)
    assert found.key_vas and [p.signature for p in found.paths] == [EXPECTED.signature]
    assert found.paths[0].describe() == "app+0x1010 -> +0x18 -> +0x20 -> key+0x0"


def test_common_path_survives_two_layout_families_and_aslr():
    procs = [_Proc(0, 0).chain(), _Proc(1, 1).chain(), _Proc(2, 0).chain()]
    learned = _learn(procs)
    assert learned.reason is None
    assert [p.signature for p in learned.paths] == [EXPECTED.signature]


def test_the_module_is_matched_by_basename_across_container_paths():
    procs = [_Proc(0, module="/opt/x/bin/app").chain(),
             _Proc(1, 1, module="/var/lib/overlay/abc/bin/app").chain()]
    assert [p.module for p in _learn(procs).paths] == ["app"]


def test_divergent_paths_leave_no_common_path_and_say_why():
    procs = [_Proc(0).chain(field_b=0x20), _Proc(1, 1).chain(field_b=0x28)]
    learned = _learn(procs)
    assert learned.paths == []
    assert "different paths" in learned.reason


def test_no_path_when_the_key_is_not_referenced():
    proc = _Proc(0)
    start = proc.key_buf - proc.heap_va
    proc.heap[start:start + len(KEY)] = KEY
    learned = learn_common_paths([paths_to_key(proc.member(), KEY)])
    assert learned.paths == [] and "no module-rooted pointer path" in learned.reason


def test_a_key_absent_from_a_source_is_named():
    learned = learn_common_paths([paths_to_key(_Proc(0).chain().member(), KEY),
                                  paths_to_key(_Proc(1).member(), KEY)])
    assert learned.paths == [] and "source(s) [1]" in learned.reason


def test_final_offset_inside_the_key_object():
    procs = [_Proc(0).chain(key_at=0x30), _Proc(1, 1).chain(key_at=0x30)]
    (path,) = _learn(procs).paths
    assert (path.hops, path.final_offset) == ((0x18, 0x20), 0x30)


def test_a_pointer_into_another_object_is_not_followed_with_an_allocator():
    proc = _Proc(0).chain()
    # Retarget obj_b's slot to 8 bytes BEFORE the key buffer: another (no) object.
    proc.put(proc.obj_b + 0x20, proc.key_buf - 8)
    assert paths_to_key(proc.member(), KEY).paths == []


def test_without_an_allocator_a_window_admits_the_same_path():
    procs = [_Proc(0).chain(), _Proc(1, 1).chain()]
    learned = _learn(procs, allocator=False)
    assert EXPECTED.signature in [p.signature for p in learned.paths]


def test_contradicting_build_ids_drop_the_path_but_a_missing_one_does_not():
    def source(build_id):
        return SourcePaths([PointerPath(*EXPECTED.signature, build_id=build_id)], [1])
    assert learn_common_paths([source("aa"), source(None)]).paths[0].build_id == "aa"
    clash = learn_common_paths([source("aa"), source("bb")])
    assert clash.paths == [] and "build-ids differ" in clash.reason


def test_cycles_terminate_and_depth_is_capped():
    proc = _Proc(0).chain()
    proc.put(proc.obj_a + 0x40, proc.obj_b)   # a second way in
    proc.put(proc.obj_b + 0x40, proc.obj_a)   # and a cycle
    found = paths_to_key(proc.member(), KEY, max_depth=2)
    assert found.paths == []  # the root is 3 dereferences away
    deep = paths_to_key(proc.member(), KEY, max_depth=6)
    assert EXPECTED.signature in [p.signature for p in deep.paths]


def test_to_params_is_json_ready():
    params = EXPECTED.to_params("enc_c2s")
    assert params == {"label": "enc_c2s", "module": "app", "build_id": None,
                      "root_offset": PAGE + 0x10, "hops": [0x18, 0x20], "final_offset": 0,
                      "path": EXPECTED.describe()}


@pytest.mark.parametrize("count,label,expected", [
    (2, "enc_c2s", ["enc_c2s", "enc_c2s"]), (2, None, ["path#0", "path#1"])])
def test_labels(count, label, expected):
    from memdiver.architect.vol3_recipe import pointer_path_labels
    assert pointer_path_labels(count, label) == expected


def test_indexed_learning_matches_learning_from_the_sources():
    """One index per source, reused for every key, learns exactly what a fresh index does."""
    from memdiver.engine.pointer_paths import (
        IndexedMember, learn_paths_from_indexed, learn_paths_from_sources)

    procs = [_Proc(0, 0).chain(), _Proc(1, 1).chain(), _Proc(2, 0).chain(key_at=0x10)]
    members = {id(p): p.member() for p in procs}
    fresh = learn_paths_from_sources(procs, [KEY] * 3, member_factory=lambda p: members[id(p)])
    indexed = [IndexedMember.of(members[id(p)]) for p in procs]
    for _repeat in range(2):  # the same indexes, a second key pass
        again = learn_paths_from_indexed(indexed, [KEY] * 3)
        assert again == fresh

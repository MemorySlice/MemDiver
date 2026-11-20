"""Value-rooted pointer paths (``engine.pointer_paths.ValueRootedPath``), synthetic.

Each fake process maps a module ``/opt/x/bin/app`` (r-x text, r-- rodata, rw- data) at a
process-specific base and a ``[heap]`` whose objects sit at process-specific offsets. No
module slot points at the key; instead a live heap object holds a TYPE TAG (a pointer into
the module's rodata) next to its pointer to the key buffer::

    obj: [tag = app.rodata+0x40][ptr -> key buffer]      =>  [app+0x1040]@T+0x8 -> key+0x0

The tag is learned only from a read-only, non-exec segment, a live object, the same offset
in every source, compatible build-ids, and when it occurs at most ``max_tags`` times.
"""

from __future__ import annotations

import struct
from typing import Dict, List, Optional

from memdiver.core.module_relative import AlignmentVma
from memdiver.engine.pointer_alignment import Member, ObjectExtent
from memdiver.engine.pointer_paths import (
    IndexedMember, SourcePaths, ValueRootedPath, learn_common_paths,
    learn_value_paths_from_indexed, paths_to_key, value_rooted_paths_to_key)

PAGE = 0x1000
KEY = bytes(range(0x40, 0x60))
APP = "/opt/x/bin/app"
TEXT, RODATA, DATA = 0, PAGE, 2 * PAGE  # module-relative segment starts
TAG_OFFSET = RODATA + 0x40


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


class _Proc:
    def __init__(self, index: int, family: int = 0, *, obj_state: str = "in_use") -> None:
        self.base = 0x5550_0000_0000 + index * 0x10_0000_0000
        self.heap_va = 0x5560_0000_0000 + index * 0x10_0000_0000
        self.module = {off: bytearray(PAGE) for off in (TEXT, RODATA, DATA)}
        self.heap = bytearray(4 * PAGE)
        obj_at, key_at = (0x100, 0x800) if family == 0 else (0x900, 0x200)
        self.obj = self.heap_va + obj_at
        self.key_buf = self.heap_va + key_at
        self.extents = [ObjectExtent(self.obj, 0x40, obj_state),
                        ObjectExtent(self.key_buf, 0x40, "in_use")]

    def put(self, va: int, value: int) -> None:
        start = va - self.heap_va
        assert 0 <= start < len(self.heap), hex(va)
        self.heap[start:start + 8] = struct.pack("<Q", value)

    def tagged(self, *, tag_offset: int = TAG_OFFSET, tag_at: int = 0, ptr_at: int = 8
               ) -> "_Proc":
        self.put(self.obj + tag_at, self.base + tag_offset)
        self.put(self.obj + ptr_at, self.key_buf)
        start = self.key_buf - self.heap_va
        self.heap[start:start + len(KEY)] = KEY
        return self

    def member(self) -> Member:
        perms = {TEXT: "r-x", RODATA: "r--", DATA: "rw-"}
        vmas = [AlignmentVma(self.base + off, self.base + off + PAGE, APP, True, False, perms[off])
                for off in (TEXT, RODATA, DATA)]
        vmas.append(AlignmentVma(self.heap_va, self.heap_va + len(self.heap), "[heap]", False,
                                 True, "rw-"))
        segments = {self.base + off: buf for off, buf in self.module.items()}
        segments[self.heap_va] = self.heap
        return Member(_Memory(segments), _Objects(self.extents), vmas)


EXPECTED = ValueRootedPath("app", TAG_OFFSET, 8, (), 0, len(KEY))


def _learn(procs, **search):
    return learn_value_paths_from_indexed([IndexedMember.of(p.member()) for p in procs],
                                          [KEY] * len(procs), **search)


def test_a_type_tagged_object_is_a_root_when_no_module_slot_reaches_the_key():
    member = _Proc(0).tagged().member()
    assert paths_to_key(member, KEY).paths == []  # no module-rooted path
    found = value_rooted_paths_to_key(member, KEY)
    assert [p.signature for p in found.paths] == [EXPECTED.signature]
    assert found.paths[0].describe() == "[app+0x1040]@T+0x8 -> key+0x0"


def test_the_value_root_is_learned_across_layout_families_and_aslr():
    learned = _learn([_Proc(0, 0).tagged(), _Proc(1, 1).tagged(), _Proc(2, 0).tagged()])
    assert learned.reason is None
    assert [p.signature for p in learned.paths] == [EXPECTED.signature]


def test_a_tag_after_the_pointer_gives_a_negative_root_offset():
    learned = _learn([_Proc(0).tagged(tag_at=0x18, ptr_at=0x8),
                      _Proc(1, 1).tagged(tag_at=0x18, ptr_at=0x8)])
    (path,) = learned.paths
    assert path.root_offset == -0x10 and path.describe().startswith("[app+0x1040]@T-0x10")


def test_a_tag_into_writable_module_data_is_not_a_root():
    learned = _learn([_Proc(0).tagged(tag_offset=DATA + 0x40),
                      _Proc(1, 1).tagged(tag_offset=DATA + 0x40)])
    assert learned.paths == [] and "no value-rooted pointer path" in learned.reason


def test_a_tag_into_executable_text_is_not_a_root():
    learned = _learn([_Proc(0).tagged(tag_offset=TEXT + 0x40),
                      _Proc(1, 1).tagged(tag_offset=TEXT + 0x40)])
    assert learned.paths == []


def test_a_tag_in_a_free_object_is_not_a_root():
    proc = _Proc(0, obj_state="free").tagged()
    assert value_rooted_paths_to_key(proc.member(), KEY).paths == []


def test_a_tag_beyond_the_window_is_not_a_root():
    proc = _Proc(0).tagged(tag_at=0x0, ptr_at=0x30)
    assert value_rooted_paths_to_key(proc.member(), KEY, tag_window=0x20).paths == []
    assert value_rooted_paths_to_key(proc.member(), KEY, tag_window=0x40).paths


def test_a_tag_at_a_different_offset_per_source_leaves_no_common_path():
    learned = _learn([_Proc(0).tagged(tag_at=0x0), _Proc(1, 1).tagged(tag_at=0x10)])
    assert learned.paths == [] and "different paths" in learned.reason


def test_contradicting_build_ids_drop_the_value_root():
    def source(build_id):
        return SourcePaths([ValueRootedPath(*EXPECTED.signature[1:], build_id=build_id)], [1])
    assert learn_common_paths([source("aa"), source(None)]).paths[0].build_id == "aa"
    clash = learn_common_paths([source("aa"), source("bb")], kind="value-rooted")
    assert clash.paths == [] and "build-ids differ" in clash.reason


def test_a_tag_occurring_more_often_than_the_cap_is_dropped():
    proc = _Proc(0).tagged()
    for slot in range(3):  # three more copies of the tag elsewhere in the heap
        proc.put(proc.heap_va + 0x2000 + 0x10 * slot, proc.base + TAG_OFFSET)
    found = value_rooted_paths_to_key(proc.member(), KEY, max_tags=3)
    assert found.paths == [] and found.counts["tag_over_cap"] == 1
    assert value_rooted_paths_to_key(proc.member(), KEY, max_tags=4).paths


def test_value_and_module_signatures_never_collide():
    from memdiver.engine.pointer_paths import PointerPath

    module = PointerPath("app", 8, (), 0, len(KEY))
    assert module.signature != EXPECTED.signature
    assert EXPECTED.depth == 1


def test_to_params_names_the_value_root():
    assert EXPECTED.to_params("key_1") == {
        "label": "key_1", "root": "value", "module": "app", "build_id": None,
        "value_offset": TAG_OFFSET, "root_offset": 8, "hops": [], "final_offset": 0,
        "path": EXPECTED.describe()}

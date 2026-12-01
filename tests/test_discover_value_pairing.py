"""Discover pairs keys by value-rooted (static-data tag) paths after the module-rooted stage,
as ``vol3 synthesize`` learns each label (module, value, thread); and the image differential's
propagation flags and warnings reach the discover payload. Synthetic: no dump is read.

The fake learners mirror wireguard-go on a Go heap: a keypair object ``P`` holds two
``cipher.AEAD`` interfaces (``itab`` + data pointer) at ``+0x8`` / ``+0x18``, each data
pointer to a 32-byte key buffer; ``P`` hangs off a type-tagged object ``O`` (a malloc
header: a pointer into the module's rodata, then the first field). Every heap address moves
per learner and no module slot reaches the keys, so only value roots are common::

    O: [TYPE][ptr -> P]         P: [..][ITAB][send][ITAB][recv]

``[ITAB]@T+0x8 -> key`` reaches BOTH keys of a learner (it pairs neither); the paths
through ``O`` tell send (``+0x10``) from receive (``+0x20``).
"""

from __future__ import annotations

import struct
from contextlib import contextmanager
from typing import Dict, List, Optional

import pytest

from memdiver.app import discover_pairing as dp
from memdiver.app import tools_discover as td
from memdiver.core.module_relative import AlignmentVma
from memdiver.engine.pointer_alignment import Member, ObjectExtent
from memdiver.engine.pointer_paths import IndexedMember, value_rooted_paths_to_key
from memdiver.engine.thread_paths import NO_THREAD_CONTEXT

PAGE = 0x1000
APP = "/opt/wireguard-go"
TEXT, RODATA, DATA = 0, PAGE, 2 * PAGE
TYPE_TAG, ITAB_TAG = RODATA + 0x40, RODATA + 0x80
SEND, RECV = 0x10, 0x20          # the AEAD data pointers' offsets in the keypair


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


def _key(learner: int, field: int) -> bytes:
    return bytes((learner * 0x40 + field + i) % 251 + 1 for i in range(32))


class _GoLearner:
    """One process: the module at a fixed base (non-PIE), the heap objects moved per learner."""

    def __init__(self, index: int) -> None:
        self.index, self.base = index, 0x10000
        self.heap_va = 0x40_0000_0000
        self.heap = bytearray(4 * PAGE)
        shift = 0x100 * index                 # a different heap layout in every run
        self.tagged = self.heap_va + 0x200 + shift
        self.keypair = self.heap_va + 0xA00 - shift
        self.keys = {SEND: self.heap_va + 0x1800 + shift, RECV: self.heap_va + 0x2400 - shift}
        self.extents = [ObjectExtent(self.tagged, 0x40, "in_use"),
                        ObjectExtent(self.keypair, 0x40, "in_use")]
        self._put(self.tagged, self.base + TYPE_TAG)
        self._put(self.tagged + 8, self.keypair)
        for field, key_va in self.keys.items():
            self._put(self.keypair + field - 8, self.base + ITAB_TAG)
            self._put(self.keypair + field, key_va)
            self.extents.append(ObjectExtent(key_va, 0x20, "in_use"))
            start = key_va - self.heap_va
            self.heap[start:start + 32] = _key(index, field)

    def _put(self, va: int, value: int) -> None:
        start = va - self.heap_va
        self.heap[start:start + 8] = struct.pack("<Q", value)

    def member(self) -> Member:
        perms = {TEXT: "r-x", RODATA: "r--", DATA: "rw-"}
        vmas = [AlignmentVma(self.base + off, self.base + off + PAGE, APP, True, False,
                             perms[off]) for off in (TEXT, RODATA, DATA)]
        vmas.append(AlignmentVma(self.heap_va, self.heap_va + len(self.heap), "", False, True,
                                 "rw-"))
        segments = {self.base + off: bytearray(PAGE) for off in (TEXT, RODATA, DATA)}
        segments[self.heap_va] = self.heap
        return Member(_Memory(segments), _Objects(self.extents), vmas)


def _row(learner: int, field: int) -> Dict:
    return {"_key": _key(learner, field), "key_kind": "key", "chain": "pr:wireguard",
            "key_id": "k%d_%s" % (learner, "send" if field == SEND else "recv"),
            "low_entropy": False, "schedule_of": None}


LEARNERS = 3


def _members(count: int = LEARNERS) -> List[Dict]:
    return [{"pid": i, "path": "m%d.msl" % i, "proven": [_row(i, SEND), _row(i, RECV)]}
            for i in range(count)]


def _opener(unreadable=()):
    @contextmanager
    def opened(pid, _path):
        if pid in unreadable:
            raise OSError("cannot read")
        indexed = IndexedMember.of(_GoLearner(pid).member())
        yield indexed.member, indexed.index
    return opened


def _rows_of(member):
    return member["proven"]


def _ids(slot) -> List[str]:
    return [n.row["key_id"] for n in slot.nodes]


def test_no_module_rooted_path_is_common_to_the_moved_heap_objects():
    pairing = dp.pointer_pairing(_members(), _rows_of, opener=_opener())
    assert pairing.slots == [] and "module-rooted" in pairing.info["reason"]


def test_value_pairing_pairs_send_and_receive_by_the_tagged_object_paths():
    pairing = dp.value_pairing(_members(), _rows_of, opener=_opener())
    assert pairing.info["root_kind"] == "value" and pairing.refused == []
    assert sorted(_ids(s) for s in pairing.slots) == [
        ["k0_recv", "k1_recv", "k2_recv"], ["k0_send", "k1_send", "k2_send"]]
    common = {s.nodes[0].row["key_id"][3:]: [p.describe() for p in s.common]
              for s in pairing.slots}
    assert "[wireguard-go+0x1040]@T+0x8 -> +0x10 -> key+0x0" in common["send"]
    assert "[wireguard-go+0x1040]@T+0x8 -> +0x20 -> key+0x0" in common["recv"]


def test_a_tag_reaching_both_keys_of_each_learner_pairs_neither():
    members = _members()
    nodes, _, _ = dp.collect_nodes(members, _rows_of,
                                   dp._searching(_opener(), value_rooted_paths_to_key))
    itab = next(sig for sig in nodes[0].paths
                if nodes[0].paths[sig].describe() == "[wireguard-go+0x1080]@T+0x8 -> key+0x0")
    for node in nodes:
        node.paths = {itab: node.paths[itab]}      # only the shared itab path is left
    slots, refused, _ = dp.pair_nodes(nodes, LEARNERS)
    assert slots == [] and refused[0]["code"] == dp.AMBIGUOUS


def test_value_pairing_names_why_without_a_common_value_root():
    members = _members()
    members[1]["proven"] = [dict(_row(1, SEND), _key=bytes(range(32)))]  # not in memory
    members[1]["proven"][0]["key_id"] = "absent"
    pairing = dp.value_pairing(members, _rows_of, opener=_opener())
    assert [_ids(s) for s in pairing.slots] == [] and "value-rooted" in pairing.info["reason"]


def test_value_pairing_needs_every_learners_memory():
    pairing = dp.value_pairing(_members(), _rows_of, opener=_opener(unreadable=(1,)))
    assert pairing.slots == [] and "1: cannot read" in pairing.info["reason"]


@pytest.fixture
def staged(monkeypatch):
    """``_pointer_pairing`` over the fake learners: no Windows heap, no thread registers."""
    calls: List[str] = []

    def stage(name, real=None):
        def run(learners, rows_of, **_kw):
            calls.append(name)
            if real is None:
                return None
            return real(learners, rows_of, opener=_opener())
        return run
    monkeypatch.setattr(dp, "windows_bounded_pairing", stage("heap_bounded"))
    monkeypatch.setattr(dp, "pointer_pairing", stage("module_window", dp.pointer_pairing))
    monkeypatch.setattr(dp, "value_pairing", stage("value", dp.value_pairing))
    monkeypatch.setattr(dp, "thread_pairing", stage("thread"))
    return calls


def test_discover_tries_value_roots_after_module_roots_and_synthesizes_labelled(staged):
    pairing, labelled = td._pointer_pairing(_members(), None)
    assert staged == ["heap_bounded", "module_window", "value"]   # every key paired: no thread
    assert labelled is True and pairing.info["root_kind"] == "value"
    assert len(pairing.slots) == 2
    assert "module-rooted" in pairing.info["module_window"]["reason"]


def test_entries_carry_one_learned_key_per_learner(staged, monkeypatch):
    monkeypatch.setattr(td, "_entry_oracle", lambda row, choice: {"kind": "packet-residue"})
    pointer = td._pointer_path_entries(_members(), td.OracleChoice([]))
    assert pointer.labelled is True and len(pointer.entries) == 2
    by_slot = {e["slot"]: e["_keys"] for e in pointer.entries}
    assert sorted(by_slot.values()) == sorted(
        [[_key(i, f).hex() for i in range(LEARNERS)] for f in (SEND, RECV)])


def test_every_stage_reads_each_learner_from_one_open(monkeypatch):
    """The module-, value- and thread-rooted stages share one opened member per learner (so
    its index's search memo serves every stage); thread registers are asked once each."""
    opened: List[int] = []
    asked: List[int] = []

    @contextmanager
    def open_learner(pid, _path):
        opened.append(pid)
        indexed = IndexedMember.of(_GoLearner(pid).member())
        yield (indexed.member, indexed.index), lambda: asked.append(pid)
    monkeypatch.setattr(dp, "open_learner", open_learner)
    monkeypatch.setattr(dp, "windows_bounded_pairing", lambda *a, **k: None)
    members = _members()
    for i, member in enumerate(members):     # a key in no learner's memory: the thread stage runs
        member["proven"].append(dict(_row(i, SEND), _key=bytes([i]) * 32, key_id="x%d" % i))
    pairing, labelled = td._pointer_pairing(members, None)
    assert labelled is True and pairing.info["root_kind"] == "value" and len(pairing.slots) == 2
    assert pairing.info["thread"]["reason"].startswith(NO_THREAD_CONTEXT)
    assert sorted(opened) == list(range(LEARNERS)) and sorted(asked) == list(range(LEARNERS))


def test_every_stage_counts_each_learners_keys():
    pairing = dp.value_pairing(_members(), _rows_of, opener=_opener())
    assert pairing.info["keys"] == {str(i): 2 for i in range(LEARNERS)}


def test_the_refusal_names_the_value_stage_reason():
    pointer = {"slots": [], "refused": [], "left_out": [], "reason": "no module path",
               "value": {"reason": "no value path"}, "thread": {"reason": "no threads"}}
    refusal = td._no_slot_refusal({"pid": 3}, [{"pid": 1}, {"pid": 2}], [], pointer)
    assert refusal["reason"] == (
        "no key slot is proven in every learner; module-rooted: no module path; "
        "value-rooted: no value path; thread-rooted: no threads")


def test_the_image_differential_keeps_propagation_and_warnings(monkeypatch):
    warning = {"code": "sibling_diff.windows_member_skipped", "severity": "warning",
               "message": "pid 9: no slice"}
    payload = {"image": "/i.raw", "members": [{"pid": 1, "view_path": "a.msl", "comm": "x"}],
               "candidates": [], "propagate": True, "propagate_effective": False,
               "warnings": [warning], "num_candidates": 0}
    monkeypatch.setattr("memdiver.app.tools_sibling_diff.sibling_diff_result",
                        lambda *a, **k: type("R", (), {"payload": payload})())
    diff = td._image_differential("/i.raw", {}, {})
    assert diff.info["propagate"] is True and diff.info["propagate_effective"] is False
    assert diff.warnings == [warning]


def test_an_image_payload_without_warnings_gives_none():
    info = td._diff_info({"image": "/i.raw", "propagate": False}, "image")
    assert info == {"mode": "image", "image": "/i.raw", "propagate": False}

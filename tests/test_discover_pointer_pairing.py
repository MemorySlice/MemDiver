"""Discover's pointer-path pairing fallback and its OpenSSH ChaCha half pairs (synthetic only).

* ``app/discover_pairing``: keys of different learners are one slot iff they share a
  module-rooted pointer path; used by ``tools_discover._synthesize`` ONLY when rank pairing
  gives no entry (a rank-paired input keeps exactly today's result, pinned below).
* ``app/discover_chachapoly``: keyscan's unverified ``openssh-chacha_ctx`` halves, paired
  main || header and proven by the memory-only packet-residue oracle.

Every member here is a synthetic process: a module data page whose root slots lead through a
heap object to the key, at a DIFFERENT heap address and object layout per process.
"""

from __future__ import annotations

import hashlib
import struct
from contextlib import contextmanager
from typing import Dict, List, Optional, Tuple

import pytest

from memdiver.app import discover_chachapoly as cp
from memdiver.app import discover_pairing as dp
from memdiver.app import tools_discover as T
from memdiver.core.module_relative import AlignmentVma
from memdiver.core.service_errors import CapabilityError
from memdiver.core.service_result import ServiceResult
from memdiver.engine.pointer_alignment import Member, ObjectExtent
from memdiver.engine.pointer_paths import IndexedMember, PointerPath
from memdiver.vol3plugins.linux.secrets import aes
from memdiver.vol3plugins.linux.secrets import chacha_state_proof as csp

PAGE = 0x1000
MODULE = "/opt/ssh/bin/ssh"
PIDS = [21, 22, 23]
ROOT_ENC, ROOT_DEC = 0x10, 0x18          # module data slots -> object -> key
FIELD = 0x20                             # the object's pointer to the key buffer
ENC = {pid: hashlib.sha256(b"enc %d" % pid).digest() for pid in PIDS}
DEC = {pid: hashlib.sha256(b"dec %d" % pid).digest() for pid in PIDS}
AES_ORACLE = {"kind": "derived-state", "params": {"chain": "aes"}}


def _view(pid: int) -> str:
    return f"/views/{pid}.mdview"


class _Memory:
    def __init__(self, segments: Dict[int, bytearray]) -> None:
        self.segments = segments

    def read(self, va: int, n: int) -> Optional[bytes]:
        for start, data in self.segments.items():
            if start <= va and va + n <= start + len(data):
                return bytes(data[va - start:va - start + n])
        return None


class _NoHeapParser:
    """A minidump member: no allocator, so the pointer search uses its fixed window."""

    def object_at(self, va: int) -> Optional[ObjectExtent]:
        return None


class Proc:
    """One synthetic process; ``index`` moves its module and heap, ``family`` its layout."""

    def __init__(self, pid: int, index: int, family: int = 0) -> None:
        self.pid = pid
        self.base = 0x7FF6_0000_0000 + index * 0x1_0000_0000
        self.data_va = self.base + PAGE
        self.heap_va = 0x2A0_0000_0000 + index * 0x10_0000_0000 + family * 0x7000
        self.header, self.data, self.heap = bytearray(PAGE), bytearray(PAGE), bytearray(8 * PAGE)
        self.next_free = 0x200 + family * 0x1300

    def alloc(self, size: int) -> int:
        """Objects a page apart: beyond the 0x800 window, so only the planted chain links."""
        va = self.heap_va + self.next_free
        self.next_free += max(PAGE, (size + 0xFFF) & ~0xFFF)
        return va

    def put(self, va: int, blob: bytes) -> None:
        for start, buf in ((self.data_va, self.data), (self.heap_va, self.heap)):
            if start <= va and va + len(blob) <= start + len(buf):
                buf[va - start:va - start + len(blob)] = blob
                return
        raise AssertionError(hex(va))

    def pointer(self, at: int, value: int) -> None:
        self.put(at, struct.pack("<Q", value))

    def key_via(self, root: int, blob: bytes) -> int:
        """``module data + root -> object -> +FIELD -> blob``; the blob's VA."""
        obj, buf = self.alloc(0x80), self.alloc(len(blob))
        self.pointer(self.data_va + root, obj)
        self.pointer(obj + FIELD, buf)
        self.put(buf, blob)
        return buf

    def runs(self) -> List[Tuple[int, bytes]]:
        return [(self.data_va, bytes(self.data)), (self.heap_va, bytes(self.heap))]

    def member(self) -> Member:
        vmas = [AlignmentVma(self.base, self.base + PAGE, MODULE, True, False, "r--"),
                AlignmentVma(self.data_va, self.data_va + PAGE, MODULE, True, False, "rw-"),
                AlignmentVma(self.heap_va, self.heap_va + len(self.heap), "[heap]", False, True,
                             "rw-")]
        memory = _Memory({self.base: self.header, self.data_va: self.data,
                          self.heap_va: self.heap})
        return Member(memory, _NoHeapParser(), vmas, pointer_window=0x800)


def _two_key_procs() -> Dict[int, Proc]:
    """Every pid: an AES-256 schedule per root, in a different heap and layout per process."""
    procs = {}
    for index, pid in enumerate(PIDS):
        proc = Proc(pid, index, family=index % 2)
        proc.key_via(ROOT_ENC, aes.expand_key(ENC[pid]))
        proc.key_via(ROOT_DEC, aes.expand_key(DEC[pid]))
        procs[pid] = proc
    return procs


@pytest.fixture
def world(monkeypatch):
    """Discover over the synthetic processes; their pointer members open by view path."""
    state: Dict[str, object] = {"procs": {}, "rows": [], "synth": [], "opened": []}

    def sibling_diff_result(image_path, **kwargs):
        return ServiceResult.ok({
            "image": image_path, "capture_id": "cd" * 32, "isf": "/isf.json",
            "members": [{"pid": p, "comm": "ssh", "view_path": _view(p)} for p in PIDS],
            "candidates": state["rows"], "num_candidates": len(state["rows"]),  # type: ignore
            "regime": {"regime": "module_relative"}, "timings": {}})
    monkeypatch.setattr("memdiver.app.tools_sibling_diff.sibling_diff_result",
                        sibling_diff_result)
    monkeypatch.setattr(T, "_member_runs",
                        lambda path: state["procs"][int(path.split("/")[-1].split(".")[0])].runs())
    monkeypatch.setattr("memdiver.app.oracle_autoconfig.suggest_format_oracle",
                        lambda path, **kwargs: (None, "fake: no signal"))

    def synthesize(**kwargs):
        state["synth"].append(kwargs)  # type: ignore[attr-defined]
        refuse = state.get("refuse")
        if refuse is not None:
            refuse(kwargs)  # type: ignore[operator]
        return {"source": "PLUGIN SOURCE", "proven": True, "held_out_proven": True}
    monkeypatch.setattr("memdiver.app.vol3_synth.synthesize_vol3_plugin", synthesize)

    @contextmanager
    def opener(pid, path):
        state["opened"].append(pid)  # type: ignore[attr-defined]
        proc = state["procs"][int(path.split("/")[-1].split(".")[0])]  # type: ignore[index]
        indexed = IndexedMember.of(proc.member())
        yield indexed.member, indexed.index
    monkeypatch.setattr(dp, "open_member", opener)
    return state


def _run(**options):
    options.setdefault("budget_s", None)
    return T.discover_keys_result(image_path="/img.lime", comm="ssh", **options).payload


def _path(root: int) -> str:
    return "ssh+%#x -> +%#x -> key+0x0" % (PAGE + root, FIELD)


# --------------------------------------------------------------------------- pairing


def test_keys_at_different_heap_addresses_pair_by_their_shared_module_rooted_path(world):
    world["procs"] = _two_key_procs()
    out = _run(sources=["keyscan"], synthesize=True)
    synthesis = out["synthesis"]
    assert out["key_slots"] == []                        # no rank: keys sit in no region
    assert synthesis["status"] == "done" and synthesis["pairing"] == "pointer_path"
    assert synthesis["held_out"] == 23 and synthesis["learners"] == [21, 22]
    assert [(lab["label"], lab["slot"], lab["oracle"]) for lab in synthesis["labels"]] == [
        ("enc_1", "enc@ptr:%s/32" % _path(ROOT_ENC), AES_ORACLE),
        ("enc_2", "enc@ptr:%s/32" % _path(ROOT_DEC), AES_ORACLE)]
    call = world["synth"][0]
    assert call["dump_paths"] == [_view(21), _view(22)] and call["locator"] == "auto"
    assert call["keys"] == [
        {"label": "enc_1", "key_hex": [ENC[21].hex(), ENC[22].hex()], "oracles": [AES_ORACLE]},
        {"label": "enc_2", "key_hex": [DEC[21].hex(), DEC[22].hex()], "oracles": [AES_ORACLE]}]
    slots = synthesis["pointer_path"]["slots"]
    assert [s["pids"] for s in slots] == [[21, 22], [21, 22]]
    assert slots[0]["paths"][0] == _path(ROOT_ENC) and slots[0]["common_paths"] >= 1
    assert world["opened"] == [21, 22]                   # learners only, never the held-out
    for pid in PIDS:                                      # no key bytes in the payload
        assert ENC[pid].hex() not in str(out) and DEC[pid].hex() not in str(out)


def test_a_swapped_schedule_pairs_through_the_natural_copy_its_path_reaches(world):
    """keyscan proves the word-swapped schedule (stored form) where no pointer leads; the
    cipher context's natural copy is what the path reaches: the slot uses that form."""
    procs = {}
    for index, pid in enumerate(PIDS):
        proc = Proc(pid, index, family=index % 2)
        proc.key_via(ROOT_ENC, ENC[pid])                       # natural key, no schedule
        proc.put(proc.alloc(0x100), aes.swap_words(aes.expand_key(ENC[pid])))
        procs[pid] = proc
    world["procs"] = procs
    out = _run(sources=["keyscan"], synthesize=True)
    rows = [r for m in out["members"] for r in m["proven"]]
    assert {r["encoding"] for r in rows} == {"swapped"} and len(rows) == 3
    assert out["synthesis"]["pairing"] == "pointer_path"
    (call,) = world["synth"]
    assert call["key_hex"] == [ENC[21].hex(), ENC[22].hex()]  # the natural form


def test_the_held_out_choice_moves_the_learners(world):
    world["procs"] = _two_key_procs()
    out = _run(sources=["keyscan"], synthesize=True, hold_out=21)
    call = world["synth"][0]
    assert out["synthesis"]["learners"] == [22, 23]
    assert call["keys"][0]["key_hex"] == [ENC[22].hex(), ENC[23].hex()]


def test_an_ambiguous_member_is_a_named_refusal(world):
    procs = _two_key_procs()
    twin = Proc(22, 1)                     # 22: ONE key reached from both roots
    buf = twin.key_via(ROOT_ENC, aes.expand_key(ENC[22]))
    obj = twin.alloc(0x80)
    twin.pointer(twin.data_va + ROOT_DEC, obj)
    twin.pointer(obj + FIELD, buf)
    procs[22] = twin
    world["procs"] = procs
    out = _run(sources=["keyscan"], synthesize=True)
    synthesis = out["synthesis"]
    assert world["synth"] == []
    assert synthesis["status"] == "refused" and synthesis["code"] == dp.AMBIGUOUS
    refused = synthesis["pointer_path"]["refused"]
    assert len(refused) == 1 and refused[0]["code"] == dp.AMBIGUOUS
    assert refused[0]["pids"] == [21, 22] and len(refused[0]["key_ids"]) == 3
    assert "21" in refused[0]["reason"] and synthesis["reason"].endswith(refused[0]["reason"])


def test_no_shared_path_keeps_the_no_common_key_refusal(world):
    procs = _two_key_procs()
    other = Proc(22, 1)
    other.key_via(0x40, aes.expand_key(ENC[22]))         # a root no other learner uses
    procs[22] = other
    world["procs"] = procs
    synthesis = _run(sources=["keyscan"], synthesize=True)["synthesis"]
    assert synthesis["code"] == "discover.no_common_key"
    assert synthesis["pointer_path"]["slots"] == [] and synthesis["pointer_path"]["reason"]


def test_an_unreadable_learner_keeps_the_no_common_key_refusal(world, monkeypatch):
    world["procs"] = _two_key_procs()

    @contextmanager
    def missing(pid, path):
        raise FileNotFoundError(path)
        yield  # pragma: no cover
    monkeypatch.setattr(dp, "open_member", missing)
    synthesis = _run(sources=["keyscan"], synthesize=True)["synthesis"]
    assert synthesis["code"] == "discover.no_common_key"
    assert "/views/21.mdview" in synthesis["pointer_path"]["reason"]


# --------------------------------------------------------------------------- pin: rank unchanged


def test_an_input_that_rank_pairs_today_gives_exactly_todays_result(world, monkeypatch):
    world["procs"] = procs = _two_key_procs()
    enc_va = {pid: procs[pid].heap_va + bytes(procs[pid].heap).find(ENC[pid]) for pid in PIDS}
    world["rows"] = [{"rank": 1, "length": 128, "slab_offset": 0x100, "members": [
        {"pid": pid, "va": enc_va[pid] - 32, "va_last": enc_va[pid] + 95} for pid in PIDS]}]

    def never(pid, path):
        raise AssertionError("rank pairing must not open a learner for pointer paths")
    monkeypatch.setattr(dp, "open_member", never)
    out = _run(sources=["keyscan"], synthesize=True)
    assert out["key_slots"] == [{
        "slot": "enc@r1+32/32", "rank": 1, "offset": 32, "length": 32, "key_kind": "enc",
        "pids": [21, 22, 23], "distinct_keys": 3, "agreed": True, "low_entropy": False,
        "chains": ["ks:aes"], "label": "enc_1", "oracle": AES_ORACLE}]   # + the wire fields
    assert out["synthesis"] == {
        "status": "done", "held_out": 23, "learners": [21, 22], "left_out": [],
        "labels": [{"label": "enc_1", "slot": "enc@r1+32/32", "oracle": AES_ORACLE}],
        "result": {"proven": True, "held_out_proven": True}, "pairing": "rank"}
    assert world["synth"] == [{
        "dump_paths": [_view(21), _view(22)], "name": "memdiver_discovered", "locator": "auto",
        "prove_pids": [23], "key_hex": [ENC[21].hex(), ENC[22].hex()], "key_label": "enc_1",
        "oracle_kind": "derived-state", "oracle_params": {"chain": "aes"}, "is_cancelled": None}]


def test_entries_are_identical_to_synthesis_entries_whenever_rank_pairs(world, monkeypatch):
    """The fallback is reached only through an EMPTY rank result: same learners, same slots
    -> the entries ``synthesis_entries`` gives, untouched."""
    world["procs"] = procs = _two_key_procs()
    enc_va = {pid: procs[pid].heap_va + bytes(procs[pid].heap).find(ENC[pid]) for pid in PIDS}
    world["rows"] = [{"rank": 4, "length": 64, "slab_offset": 0, "members": [
        {"pid": pid, "va": enc_va[pid], "va_last": enc_va[pid] + 63} for pid in PIDS]}]
    calls = []
    real = T.synthesis_entries

    def spy(learners, slots, choice):
        calls.append(real(learners, slots, choice))
        return calls[-1]
    monkeypatch.setattr(T, "synthesis_entries", spy)
    monkeypatch.setattr(T, "_pointer_path_entries",
                        lambda *a, **k: pytest.fail("fallback reached with rank entries"))
    out = _run(sources=["keyscan"], synthesize=True)
    entries, _left = calls[0]
    assert [e["label"] for e in entries] == [lab["label"] for lab in out["synthesis"]["labels"]]
    assert out["synthesis"]["pairing"] == "rank"


# --------------------------------------------------------------------------- rank refused


def _rank_on_swapped_schedules(world) -> None:
    """Rank pairs the keyscan schedules (word-swapped, no pointer reaches them); the
    natural copies are what the module path reaches."""
    procs = {}
    for index, pid in enumerate(PIDS):
        proc = Proc(pid, index, family=index % 2)
        proc.key_via(ROOT_ENC, ENC[pid])
        proc.schedule_va = proc.alloc(0x100)  # type: ignore[attr-defined]
        proc.put(proc.schedule_va, aes.swap_words(aes.expand_key(ENC[pid])))  # type: ignore
        procs[pid] = proc
    world["procs"] = procs
    world["rows"] = [{"rank": 1, "length": 64, "slab_offset": 0, "members": [
        {"pid": pid, "va": procs[pid].schedule_va, "va_last": procs[pid].schedule_va + 63}
        for pid in PIDS]}]


def _refuse_swapped(code: str):
    def refuse(kwargs):
        if kwargs.get("key_hex") == [aes.swap_words(ENC[p]).hex() for p in (21, 22)]:
            raise CapabilityError("the anchor is degenerate", code=code)
    return refuse


def test_a_rank_slot_the_recipe_builder_refuses_gets_one_pointer_path_try(world):
    _rank_on_swapped_schedules(world)
    world["refuse"] = _refuse_swapped("synth.vol3_plugin.degenerate_anchor")
    synthesis = _run(sources=["keyscan"], synthesize=True)["synthesis"]
    assert synthesis["status"] == "done" and synthesis["pairing"] == "pointer_path"
    assert synthesis["rank_refused"]["code"] == "synth.vol3_plugin.degenerate_anchor"
    assert synthesis["rank_refused"]["slots"] == ["enc@r1+0/32"]
    rank_call, pointer_call = world["synth"]
    assert pointer_call["key_hex"] == [ENC[21].hex(), ENC[22].hex()]


def test_other_synthesis_errors_and_fruitless_retries_raise_as_before(world, monkeypatch):
    _rank_on_swapped_schedules(world)
    world["refuse"] = _refuse_swapped("synth.vol3_plugin.key_not_found")
    with pytest.raises(CapabilityError) as caught:          # not a recipe refusal: as before
        _run(sources=["keyscan"], synthesize=True)
    assert caught.value.code == "synth.vol3_plugin.key_not_found" and world["opened"] == []

    def always(kwargs):
        raise CapabilityError("no locator", code="synth.vol3_plugin.recipe")
    world["refuse"], world["synth"] = always, []
    with pytest.raises(CapabilityError) as caught:          # the retry fails too: rank's error
        _run(sources=["keyscan"], synthesize=True)
    assert str(caught.value) == "no locator" and len(world["synth"]) == 2
    monkeypatch.setattr(T, "_pointer_path_entries",
                        lambda *a, **k: T._PointerEntries([], {}, False))
    world["synth"] = []
    with pytest.raises(CapabilityError):                    # no pointer slot: rank's error
        _run(sources=["keyscan"], synthesize=True)
    assert len(world["synth"]) == 1


# --------------------------------------------------------------------------- pair_nodes unit


def _node(learner: int, pid: int, name: str, *sigs: int) -> dp.KeyNode:
    key = hashlib.sha256(name.encode()).digest()
    paths = {}
    for root in sigs:
        path = PointerPath("mod.dll", root, (0x8,), 0, 32)
        paths[path.signature] = path
    return dp.KeyNode(learner, pid, {"_key": key, "key_kind": "enc", "key_id": name}, paths)


def test_a_component_is_split_by_the_paths_every_learner_shares():
    """a1/b1/c1 share 0x100 (all three); a2 reaches b1 only through 0x200 (no c): one slot,
    a2 refused by name."""
    nodes = [_node(0, 1, "a1", 0x100), _node(0, 1, "a2", 0x200), _node(1, 2, "b1", 0x100, 0x200),
             _node(2, 3, "c1", 0x100)]
    slots, refused, left_out = dp.pair_nodes(nodes, 3)
    assert [[n.row["key_id"] for n in s.nodes] for s in slots] == [["a1", "b1", "c1"]]
    assert [r["key_ids"] for r in refused] == [["a2"]] and refused[0]["code"] == dp.AMBIGUOUS
    assert left_out == []


def test_a_heap_coincidence_loses_to_the_pair_that_shares_more_paths():
    """The real shape: two directions per learner, each true pair sharing many paths, one
    coincidental path from one direction of A to the other direction of B."""
    a1, a2 = _node(0, 1, "a1", 1, 2, 3), _node(0, 1, "a2", 4, 5, 6, 9)
    b1, b2 = _node(1, 2, "b1", 1, 2, 3, 9), _node(1, 2, "b2", 4, 5, 6)
    slots, refused, left_out = dp.pair_nodes([a1, a2, b1, b2], 2)
    assert [[n.row["key_id"] for n in s.nodes] for s in slots] == [["a1", "b1"], ["a2", "b2"]]
    assert refused == [] and left_out == []
    assert [len(s.common) for s in slots] == [3, 3]


def test_a_tie_between_two_pairings_is_refused():
    a1, a2, b1 = _node(0, 1, "a1", 1), _node(0, 1, "a2", 2), _node(1, 2, "b1", 1, 2)
    slots, refused, _left = dp.pair_nodes([a1, a2, b1], 2)
    assert slots == [] and refused[0]["key_ids"] == ["a1", "a2", "b1"]
    assert refused[0]["pids"] == [1, 2] and "[1]" in refused[0]["reason"]


def test_keys_of_another_length_or_kind_never_pair_and_partial_components_are_left_out():
    a = _node(0, 1, "a", 0x100)
    b = _node(1, 2, "b", 0x100)
    b.row = dict(b.row, key_kind="mac")
    c = _node(1, 2, "c", 0x300)
    d = _node(0, 1, "d", 0x300)
    e = _node(0, 1, "e", 0x500)
    f = _node(1, 2, "f", 0x500)
    g = _node(0, 1, "g", 0x700)                          # shares nothing: dropped silently
    slots, refused, left_out = dp.pair_nodes([a, b, c, d, e, f, g], 2)
    assert [[n.row["key_id"] for n in s.nodes] for s in slots] == [["d", "c"], ["e", "f"]]
    assert refused == [] and left_out == []
    slots, _r, left_out = dp.pair_nodes([a, c, d], 3)   # a third learner has nothing
    assert slots == [] and len(left_out) == 1 and "c" in left_out[0]


# --------------------------------------------------------------------------- ChaCha halves


NONCE = struct.pack(">Q", 7)


def _chacha_ctx(half: bytes) -> bytes:
    """OpenSSH's own ``chacha_ctx``: constant, key, counter, nonce; no cached block."""
    return csp.SIGMA + half + struct.pack("<Q", 1) + NONCE


def _chacha_proc(pid: int, index: int, *, packet: bool = True, copy: bool = True,
                 neighbour: Optional[bytes] = None) -> Tuple[Proc, bytes, int]:
    """A chachapoly_ctx (+ a following context *neighbour*), a wire packet the key sealed,
    and the key's contiguous copy (OpenSSH's ``sshenc.key``) at a heap address."""
    pytest.importorskip("cryptography")
    from tests import _ssh_chacha_fixtures as F
    key = hashlib.sha256(b"k2 %d" % pid).digest() + hashlib.sha256(b"k1 %d" % pid).digest()
    proc = Proc(pid, index)
    ctx = proc.alloc(0x100)
    blob = _chacha_ctx(key[:32]) + _chacha_ctx(key[32:]) + (_chacha_ctx(neighbour)
                                                              if neighbour else b"")
    proc.put(ctx, blob)
    copy_va = proc.key_via(ROOT_ENC, key) if copy else ctx + 16
    if packet:
        proc.put(proc.alloc(0x100), F.wire(key, seq=9))
    return proc, key, copy_va


def test_unverified_openssh_halves_become_a_residue_proven_64_byte_key(world):
    made = {pid: _chacha_proc(pid, i) for i, pid in enumerate(PIDS)}
    world["procs"] = {pid: m[0] for pid, m in made.items()}
    out = _run(sources=["keyscan"])
    assert out["verdict"] == "recovered"
    for pid, (_proc, key, copy_va) in made.items():
        member = next(m for m in out["members"] if m["pid"] == pid)
        assert member["keyscan"]["keys"] == {"proven": 0, "unverified": 2, "test_vectors": 0}
        report = member["keyscan"]["chachapoly"]
        assert (report["pairs"], report["verified"], report["proven"]) == (1, 1, 1)
        (row,) = member["proven"]
        assert row["chain"] == "ks:chacha20-poly1305" and row["length"] == 64
        assert row["key_kind"] == "enc" and row["outcome"] == "oracle:packet-residue"
        assert row["va"] == copy_va and row["fingerprint"] == key[:4].hex() + "/64"
        assert "openssh-chacha_ctx halves at" in row["detail"] and "seq=9" in row["detail"]
        assert key.hex() not in str(out)


def test_without_a_packet_the_pair_stays_unproven_and_residue_off_skips_it(world):
    world["procs"] = {pid: _chacha_proc(pid, i, packet=False)[0] for i, pid in enumerate(PIDS)}
    out = _run(sources=["keyscan"])
    member = out["members"][0]
    assert member["proven"] == [] and out["verdict"] == "none_proven"
    assert member["keyscan"]["chachapoly"]["proven"] == 0
    world["procs"] = {pid: _chacha_proc(pid, i)[0] for i, pid in enumerate(PIDS)}
    off = _run(sources=["keyscan"], residue=False)
    assert all(m["proven"] == [] and "chachapoly" not in m["keyscan"] for m in off["members"])


def test_a_bogus_pair_across_two_contexts_proves_nothing():
    neighbour = hashlib.sha256(b"next ctx").digest()
    proc, key, _copy = _chacha_proc(21, 0, neighbour=neighbour)
    hits, _stats = T._keyscan(proc.runs(), None)
    pairs = cp.half_pairs(hits)
    assert [p.key for p in pairs] == [key, key[32:] + neighbour]
    proven, report = cp.prove_pairs(proc.runs(), pairs, None)
    assert [p.key for p, _v in proven] == [key] and report["verified"] == 2


def test_a_proven_pair_without_a_contiguous_copy_sits_at_its_main_half(world):
    made = {pid: _chacha_proc(pid, i, copy=False) for i, pid in enumerate(PIDS)}
    world["procs"] = {pid: m[0] for pid, m in made.items()}
    out = _run(sources=["keyscan"])
    for pid, (_proc, _key, main_va) in made.items():
        row = next(m for m in out["members"] if m["pid"] == pid)["proven"][0]
        assert row["va"] == main_va


def test_chacha_keys_synthesize_with_the_packet_residue_oracle_by_pointer_path(world):
    world["procs"] = {pid: _chacha_proc(pid, i)[0] for i, pid in enumerate(PIDS)}
    keys = {pid: _chacha_proc(pid, i)[1] for i, pid in enumerate(PIDS)}
    out = _run(sources=["keyscan"], synthesize=True)
    assert out["synthesis"]["pairing"] == "pointer_path"
    (entry,) = world["synth"]
    assert entry["key_hex"] == [keys[21].hex(), keys[22].hex()]
    assert entry["oracle_kind"] == "packet-residue"
    assert entry["oracle_params"] == {"protocol": "ssh"}
    assert out["synthesis"]["labels"][0]["slot"] == "enc@ptr:%s/64" % _path(ROOT_ENC)


def test_half_pairs_ignore_proven_states_test_vectors_and_other_layouts():
    base = {"algorithm": "chacha20", "proof": "unverified", "layout": cp.OPENSSH_CHACHA_LAYOUT,
            "test_vector": False, "copies": []}
    k2, k1 = b"\x11" * 32, b"\x22" * 32
    hits = [dict(base, va=0x1000, key=k2), dict(base, va=0x1040, key=k1)]
    assert [(p.main_va, p.header_va) for p in cp.half_pairs(hits)] == [(0x1000, 0x1040)]
    for change in ({"proof": "proven"}, {"test_vector": True}, {"layout": "libtomcrypt"},
                   {"algorithm": "aes"}):
        assert cp.half_pairs([dict(hits[0], **change), hits[1]]) == []
    moved = [dict(base, va=0x9000, key=k2, copies=[0x1000]), dict(base, va=0x1040, key=k1)]
    assert [p.key for p in cp.half_pairs(moved)] == [k2 + k1]   # a copy's address pairs too


# --------------------------------------------------------------------------- surfaces


def test_the_vol_plugin_row_and_the_cli_summary_name_the_pairing(tmp_path, monkeypatch, capsys):
    pytest.importorskip("volatility3")
    from argparse import Namespace

    from memdiver.cli import vol3_discover as cli
    from memdiver.vol3plugins.memdiver import discover as vd
    emitted = tmp_path / (vd.SYNTH_TEMP_PREFIX + "x")
    emitted.mkdir()
    (emitted / "p.py").write_text("# synthesized\n")
    synthesis = {"status": "done", "held_out": 2, "learners": [0, 1], "pairing": "pointer_path",
                 "labels": [{"label": "enc_1"}],
                 "result": {"plugin_dir": str(emitted), "proven": True, "held_out_proven": None}}
    row = vd.synthesis_row({"members": [], "synthesis": synthesis}, str(tmp_path / "out"), "p")
    assert row[1] == "written" and row[-1].endswith("; pairing pointer_path")
    legacy = dict(synthesis, result=dict(synthesis["result"]))
    legacy.pop("pairing")                         # a payload without the field: today's text
    (tmp_path / "e2").mkdir()
    (tmp_path / "e2" / "q.py").write_text("#\n")
    legacy["result"]["plugin_dir"] = str(tmp_path / "e2")
    row = vd.synthesis_row({"members": [], "synthesis": legacy}, str(tmp_path / "out"), "q")
    assert row[-1].endswith("held_out_proven None")

    payload = {"verdict": "recovered", "verdict_reason": "r", "members": [], "key_slots": [],
               "synthesis": synthesis}
    monkeypatch.setattr("memdiver.app.tools_discover.discover_keys_result",
                        lambda **kw: ServiceResult.ok(payload))
    monkeypatch.setattr(cli, "discover_kwargs", lambda args: {})
    monkeypatch.setattr(cli, "emit", lambda args, data: None)
    assert cli.cmd_vol3_discover(Namespace(json=False)) == 0
    assert "memdiver: synthesis=done pairing=pointer_path labels=1" in capsys.readouterr().err

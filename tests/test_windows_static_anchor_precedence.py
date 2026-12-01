"""Windows static-data anchors before the 0x800 window (synthetic only).

On a Windows minidump the default member pairs by a 0x800 window, and the module-rooted
paths it finds cross heap blocks by fixed offsets (they hold only while the allocation
order repeats). Over the parsed heap's real blocks, a VALUE-rooted path is the
allocation-order independent alternative: OpenSSH's ``struct sshenc`` holds ``cipher``
(+0x08, into ssh.exe's static cipher table in ``.rdata``) and ``key`` (+0x20) in one busy
block, so ``[ssh.exe+X]@T+0x18 -> key+0x0``. The precedence -- heap-bounded module-rooted,
heap-bounded value-rooted, then the window -- applies only when every source is a Windows
minidump whose heap parses; every other input is learned and paired exactly as before.

Every process, VA and key below is invented::

    bcrypt.dll .data  G  -> H            (H: a 0x100-byte block)
    H + 0x400            -> NK           (in block J, NOT H's block: a window-only hop)
    NK = struct sshenc   [name][cipher = ssh.exe+RDATA+0x278][..][key ptr @ +0x20]
"""

from __future__ import annotations

import hashlib
import struct
from contextlib import contextmanager
from types import SimpleNamespace
from typing import Dict, List, Optional

import pytest

from memdiver.app import discover_pairing as dp
from memdiver.app import tools_discover as td
from memdiver.core.module_relative import AlignmentVma
from memdiver.engine import pointer_alignment as PA
from memdiver.engine import pointer_paths as pp
from memdiver.engine.pointer_alignment import Member, ObjectExtent
from memdiver.engine.pointer_paths import (
    ROOT_MODULE, ROOT_MODULE_WINDOW, ROOT_VALUE, IndexedMember, LearnedPaths, PointerPath,
    ValueRootedPath, learn_paths_from_indexed, learn_windows_bounded_paths)

PAGE = 0x1000
TEXT, RDATA, DATA = 0, PAGE, 2 * PAGE
CIPHER_ENTRY = RDATA + 0x278          # the static cipher-table entry the tag points at
G_OFFSET = DATA + 0x440               # bcrypt.dll's global
KEY_LEN = 64
STATIC_ANCHOR = ("value", "ssh.exe", CIPHER_ENTRY, 0x18, (), 0, KEY_LEN)


class _Memory:
    def __init__(self, segments: Dict[int, bytearray]) -> None:
        self.segments = segments

    def read(self, va: int, n: int) -> Optional[bytes]:
        for start, data in self.segments.items():
            if start <= va and va + n <= start + len(data):
                return bytes(data[va - start:va - start + n])
        return None


class _Blocks:
    """The parsed heap's busy blocks (an allocator: ``size_slack`` set)."""

    size_slack = 0

    def __init__(self, extents: List[ObjectExtent]) -> None:
        self.extents = extents

    def object_at(self, va: int) -> Optional[ObjectExtent]:
        return next((e for e in self.extents if e.start <= va < e.start + e.size), None)


class _NoBlocks:
    def object_at(self, va: int) -> Optional[ObjectExtent]:
        return None


class _Proc:
    """One ssh.exe process; *shift* moves its heap blocks (ASLR + allocation order)."""

    def __init__(self, index: int, *, shift: int = 0, tagged: bool = True,
                 keys: int = 1) -> None:
        self.ssh = 0x7FF6_0000_0000 + index * 0x1_0000_0000
        self.bcrypt = 0x7FFA_0000_0000 + index * 0x1_0000_0000
        self.heap_va = 0x2000_0000 + index * 0x100_0000
        self.heap = bytearray(16 * PAGE)
        self.modules = {(self.ssh, off): bytearray(PAGE) for off in (TEXT, RDATA, DATA)}
        self.modules.update({(self.bcrypt, off): bytearray(PAGE) for off in (TEXT, RDATA, DATA)})
        h = self.heap_va + 0x1000 + shift
        self.extents = [ObjectExtent(h, 0x100, "in_use"),
                        ObjectExtent(h + 0x380, 0x100, "in_use")]       # J holds H+0x400
        self.keys: List[bytes] = []
        self._put_module(self.bcrypt, G_OFFSET, h)
        for k in range(keys):
            nk = self.heap_va + 0x4000 + shift * 3 + k * 0x200
            key_va = self.heap_va + 0x8000 + shift * 5 + k * 0x100
            key = hashlib.sha256(b"key %d %d" % (index, k)).digest() * 2
            self.extents += [ObjectExtent(nk, 0x78, "in_use"),
                             ObjectExtent(key_va, KEY_LEN, "in_use")]
            if k == 0:
                self._put(h + 0x400, nk)                                  # the window hop
            if tagged:
                self._put(nk + 0x08, self.ssh + CIPHER_ENTRY)
            self._put(nk + 0x20, key_va)
            self._bytes(key_va, key)
            self.keys.append(key)

    def _put(self, va: int, value: int) -> None:
        self._bytes(va, struct.pack("<Q", value))

    def _bytes(self, va: int, data: bytes) -> None:
        start = va - self.heap_va
        self.heap[start:start + len(data)] = data

    def _put_module(self, base: int, offset: int, value: int) -> None:
        page = offset - offset % PAGE
        self.modules[(base, page)][offset - page:offset - page + 8] = struct.pack("<Q", value)

    def _vmas(self) -> List[AlignmentVma]:
        perms = {TEXT: "r-x", RDATA: "r--", DATA: "rw-"}
        names = {self.ssh: "C:/Program Files/OpenSSH/ssh.exe",
                 self.bcrypt: "C:/Windows/System32/bcrypt.dll"}
        vmas = [AlignmentVma(base + off, base + off + PAGE, names[base], True, False, perms[off])
                for base, off in self.modules]
        return vmas + [AlignmentVma(self.heap_va, self.heap_va + len(self.heap), "", False,
                                    True, "rw-")]

    def _memory(self) -> _Memory:
        segments = {base + off: buf for (base, off), buf in self.modules.items()}
        segments[self.heap_va] = self.heap
        return _Memory(segments)

    def bounded(self) -> Member:
        return Member(self._memory(), _Blocks(self.extents), self._vmas())

    def window(self) -> Member:
        member = Member(self._memory(), _NoBlocks(), self._vmas())
        member.pointer_window = PA.UNPARSED_HEAP_WINDOW
        return member


def _indexed(members: List[Member]) -> List[IndexedMember]:
    return [IndexedMember.of(m) for m in members]


PROCS = [_Proc(0), _Proc(1, shift=0x40), _Proc(2, shift=0x90)]


# --------------------------------------------------------------------------- engine


def test_the_window_finds_a_module_path_that_the_heap_blocks_do_not():
    keys = [p.keys[0] for p in PROCS]
    window = learn_paths_from_indexed(_indexed([p.window() for p in PROCS]), keys)
    assert any(p.describe() == "bcrypt.dll+0x2440 -> +0x400 -> +0x20 -> key+0x0"
               for p in window.paths)
    bounded = learn_paths_from_indexed(_indexed([p.bounded() for p in PROCS]), keys)
    assert bounded.paths == []


def test_the_static_anchor_is_chosen_over_the_window_with_its_root_kind():
    learned = learn_windows_bounded_paths(_indexed([p.bounded() for p in PROCS]),
                                          [p.keys[0] for p in PROCS])
    assert learned.root_kind == ROOT_VALUE
    assert [p.signature for p in learned.paths] == [STATIC_ANCHOR]
    assert learned.paths[0].describe() == "[ssh.exe+0x1278]@T+0x18 -> key+0x0"
    assert learned.summary()["root_kind"] == ROOT_VALUE


def test_a_heap_bounded_module_path_comes_before_the_static_anchor(monkeypatch):
    module = LearnedPaths([PointerPath("ssh.exe", 0x2010, (0x20,), 0, KEY_LEN)], [])
    monkeypatch.setattr(pp, "learn_paths_from_indexed", lambda *a, **k: module)
    learned = learn_windows_bounded_paths([], [])
    assert learned.root_kind == ROOT_MODULE and learned.paths == module.paths


def test_without_a_tag_neither_bounded_stage_finds_a_path_and_both_are_named():
    procs = [_Proc(0, tagged=False), _Proc(1, shift=0x40, tagged=False)]
    learned = learn_windows_bounded_paths(_indexed([p.bounded() for p in procs]),
                                          [p.keys[0] for p in procs])
    assert learned.paths == [] and learned.root_kind is None
    assert "heap-bounded module-rooted" in learned.reason
    assert "heap-bounded value-rooted" in learned.reason


def test_learned_paths_of_other_inputs_have_no_root_kind_in_their_summary():
    summary = LearnedPaths([], [], "x").summary()
    assert summary == {"paths": [], "per_source": [], "reason": "x"}


def test_only_a_minidump_whose_heap_parses_has_a_bounded_member(monkeypatch):
    assert PA.windows_heap_bounded_member(SimpleNamespace(format_name="mdview")) is None
    assert pp.windows_bounded_members([SimpleNamespace(format_name="mdview")]) is None
    assert pp.windows_bounded_members([]) is None
    from memdiver.core import module_relative
    monkeypatch.setattr(module_relative, "is_minidump_module_msl", lambda source: True)
    monkeypatch.setattr(PA, "_windows_heap_layout", lambda source: None)
    assert PA.windows_heap_bounded_member(SimpleNamespace(format_name="msl")) is None


# --------------------------------------------------------------------------- recipes


def test_single_key_recipe_records_the_static_anchor(monkeypatch):
    from memdiver.architect import vol3_recipe as vr
    value = LearnedPaths([ValueRootedPath("ssh.exe", CIPHER_ENTRY, 0x18, (), 0, KEY_LEN)], [],
                         root_kind=ROOT_VALUE)
    monkeypatch.setattr(vr, "_open_pointer_sources", lambda *a: [object()])
    monkeypatch.setattr(vr, "_indexed_pointer_sources", lambda s, c: (["default"], ["bounded"]))
    monkeypatch.setattr(pp, "learn_windows_bounded_paths", lambda *a, **k: value)
    monkeypatch.setattr(pp, "learn_paths_from_indexed",
                        lambda *a, **k: pytest.fail("the window must not be learned"))
    assert vr._learn_pointer_paths(["a"], [b"k"], None, None, None) is value


def test_single_key_window_fallback_is_named_and_other_inputs_unchanged(monkeypatch):
    from memdiver.architect import vol3_recipe as vr
    window = LearnedPaths([PointerPath("bcrypt.dll", G_OFFSET, (0x400,), 0x20, KEY_LEN)], [])
    default = [SimpleNamespace(threads=None)]
    monkeypatch.setattr(vr, "_open_pointer_sources", lambda *a: [object()])
    monkeypatch.setattr(pp, "learn_paths_from_indexed", lambda *a, **k: window)
    monkeypatch.setattr(vr, "_indexed_pointer_sources", lambda s, c: (default, None))
    assert vr._learn_pointer_paths(["a"], [b"k"], None, None, None) is window   # Linux: as-is
    monkeypatch.setattr(vr, "_indexed_pointer_sources", lambda s, c: (default, ["bounded"]))
    monkeypatch.setattr(pp, "learn_windows_bounded_paths",
                        lambda *a, **k: LearnedPaths([], [], "no bounded path"))
    learned = vr._learn_pointer_paths(["a"], [b"k"], None, None, None)
    assert learned.root_kind == ROOT_MODULE_WINDOW and learned.paths == window.paths


@pytest.fixture
def multikey(monkeypatch, tmp_path):
    """The multi-key fallbacks' flat captures, ``learn`` = window module path for every label."""
    pytest.importorskip("volatility3")
    from tests.test_vol3_recipe_multikey_fallbacks import KEYS, LABELS
    from memdiver.architect import vol3_recipe_multikey as mk
    dumps = []
    for index in range(2):
        filler = hashlib.sha256(b"filler %d" % index).digest() * 4
        path = tmp_path / f"dump{index}.bin"
        path.write_bytes(b"".join(filler + KEYS[label] + filler for label in LABELS))
        dumps.append(str(path))
    window = SimpleNamespace(paths=[PointerPath("bcrypt.dll", G_OFFSET, (0x400,), 0x20, 32)],
                             reason=None)
    monkeypatch.setattr(mk._IndexedSources, "learn", lambda _self, keys: window)
    monkeypatch.setattr(mk._IndexedSources, "learn_value",
                        lambda _self, keys: pytest.fail("window value search not expected"))
    items = [mk.LabelledKey(label, KEYS[label].hex(),
                            (mk.OracleRequest("derived-state", {"chain": "aes"}),))
             for label in ("enc_c2s", "enc_s2c")]
    return mk, dumps, items, KEYS


def test_multikey_prefers_the_static_anchor_and_names_the_window_fallback(multikey, monkeypatch):
    mk, dumps, items, keys = multikey
    anchor = LearnedPaths([ValueRootedPath("ssh.exe", CIPHER_ENTRY, 0x18, (), 0, 32)], [],
                          root_kind=ROOT_VALUE)

    def bounded(_self, k):
        return anchor if k[0] == keys["enc_c2s"] else LearnedPaths([], [], "no bounded path")
    monkeypatch.setattr(mk._IndexedSources, "learn_bounded", bounded)
    monkeypatch.setattr(mk._IndexedSources, "bounded", lambda _self: ["bounded"])
    recipe, extras = mk.recipe_from_labelled_pointer_paths(dumps, items, fallbacks=True)
    assert extras["label_locators"] == {"enc_c2s": "value_path", "enc_s2c": "pointer_path"}
    assert extras["label_roots"] == {"enc_c2s": ROOT_VALUE, "enc_s2c": ROOT_MODULE_WINDOW}
    assert recipe.provenance["labels"]["enc_c2s"]["root_kind"] == ROOT_VALUE
    params = recipe.locators[0].params["paths"]
    assert [(p["label"], p.get("root", "module")) for p in params] == [
        ("enc_c2s", "value"), ("enc_s2c", "module")]


def test_multikey_on_other_inputs_records_no_root_kind(multikey, monkeypatch):
    mk, dumps, items, _keys = multikey
    monkeypatch.setattr(mk._IndexedSources, "learn_bounded", lambda _self, k: None)
    recipe, extras = mk.recipe_from_labelled_pointer_paths(dumps, items, fallbacks=True)
    assert "label_roots" not in extras
    assert all("root_kind" not in label for label in recipe.provenance["labels"].values())
    assert extras["label_locators"] == {"enc_c2s": "pointer_path", "enc_s2c": "pointer_path"}


def test_the_bounded_stage_never_runs_on_sources_that_are_not_windows(multikey, monkeypatch):
    mk, dumps, items, _keys = multikey
    monkeypatch.setattr(pp, "windows_bounded_members", lambda sources, default=None: None)
    monkeypatch.setattr(mk._IndexedSources, "_build", lambda self: [])
    indexed = mk._IndexedSources(None, dumps, None, None, None)
    assert indexed.learn_bounded([b"k"]) is None


# --------------------------------------------------------------------------- pairing


def _value_node(learner: int, pid: int, name: str, *offsets: int) -> dp.KeyNode:
    key = hashlib.sha256(name.encode()).digest()
    paths = {}
    for value_offset in offsets:
        path = ValueRootedPath("ssh.exe", value_offset, 0x18, (), 0, 32)
        paths[path.signature] = path
    return dp.KeyNode(learner, pid, {"_key": key, "key_kind": "enc", "key_id": name}, paths)


def test_both_directions_reached_by_one_static_anchor_are_one_slot():
    nodes = [_value_node(0, 1, "a2", CIPHER_ENTRY), _value_node(0, 1, "a1", CIPHER_ENTRY),
             _value_node(1, 2, "b1", CIPHER_ENTRY), _value_node(1, 2, "b2", CIPHER_ENTRY)]
    slots, refused, left_out = dp.pair_static_anchor_nodes(nodes, 2)
    (slot,) = slots
    assert [n.row["key_id"] for n in slot.nodes] == ["a1", "b1"]
    summary = slot.summary()
    assert summary["keys_per_learner"] == 2 and summary["peer_key_ids"] == ["a2", "b2"]
    assert summary["paths"] == ["[ssh.exe+0x1278]@T+0x18 -> key+0x0"]
    assert refused == [] and left_out == []


def test_a_static_anchor_reaching_different_key_counts_is_a_named_refusal():
    nodes = [_value_node(0, 1, "a1", CIPHER_ENTRY), _value_node(0, 1, "a2", CIPHER_ENTRY),
             _value_node(1, 2, "b1", CIPHER_ENTRY)]
    slots, refused, _left = dp.pair_static_anchor_nodes(nodes, 2)
    assert slots == []
    assert refused[0]["code"] == dp.AMBIGUOUS_STATIC_ANCHOR
    assert "different numbers" in refused[0]["reason"]


def test_one_key_per_learner_pairs_as_pair_nodes_does():
    nodes = [_value_node(0, 1, "a1", CIPHER_ENTRY), _value_node(1, 2, "b1", CIPHER_ENTRY)]
    ours, theirs = dp.pair_static_anchor_nodes(nodes, 2), dp.pair_nodes(nodes, 2)
    assert [s.summary() for s in ours[0]] == [s.summary() for s in theirs[0]]
    assert "keys_per_learner" not in ours[0][0].summary()


def _learners(procs):
    return [{"pid": i + 1, "path": "p%d" % i} for i in range(len(procs))]


def _rows_of(procs):
    def rows(member):
        proc = procs[int(member["pid"]) - 1]
        return [{"_key": key, "key_kind": "enc", "key_id": "%d.%d" % (member["pid"], k),
                 "chain": "chacha"} for k, key in enumerate(proc.keys)]
    return rows


def _opener(procs):
    @contextmanager
    def opened(pid, path):
        member = procs[pid - 1].bounded()
        yield member, pp._Index(member)
    return opened


def test_windows_learners_pair_by_the_static_anchor_with_its_root_kind():
    procs = [_Proc(0, keys=2), _Proc(1, shift=0x40, keys=2), _Proc(2, shift=0x90, keys=2)]
    pairing = dp.windows_bounded_pairing(_learners(procs), _rows_of(procs),
                                         opener=_opener(procs))
    assert pairing is not None and pairing.info["root_kind"] == "value"
    (slot,) = pairing.slots
    assert slot.summary()["keys_per_learner"] == 2
    assert slot.name == "enc@ptr:[ssh.exe+0x1278]@T+0x18 -> key+0x0/64"


def test_learners_that_are_not_heap_bounded_windows_dumps_skip_the_precedence():
    @contextmanager
    def linux(pid, path):
        raise dp.NotHeapBounded(path)
        yield  # pragma: no cover
    assert dp.windows_bounded_pairing(_learners(PROCS), _rows_of(PROCS), opener=linux) is None


def test_discover_pairs_linux_learners_exactly_as_before(monkeypatch):
    today = dp.Pairing([], [], [], {"keys": {}, "keys_with_paths": 0, "seconds": 0.0,
                                    "reason": "none"})
    monkeypatch.setattr(dp, "windows_bounded_pairing", lambda *a, **k: None)
    monkeypatch.setattr(dp, "pointer_pairing", lambda *a, **k: today)
    pairing, bounded = td._pointer_pairing([], None)
    assert pairing is today and bounded is False
    # the module-rooted result leads; the value- and thread-rooted stages (after it, as in the
    # synthesis precedence) add only their own summaries when they pair nothing
    assert set(pairing.summary()) == {"slots", "refused", "left_out", "keys", "keys_with_paths",
                                      "seconds", "reason", "value", "thread"}
    assert pairing.info["value"]["root_kind"] == "value" and not pairing.info["value"]["slots"]


def test_discover_falls_back_to_the_window_and_names_it(monkeypatch):
    slot = dp.PointerSlot([], [PointerPath("bcrypt.dll", G_OFFSET, (0x400,), 0x20, 32)])
    window = dp.Pairing([slot], [], [], {})
    failed = dp.Pairing([], [], [], {"reason": "no value-rooted path"})
    monkeypatch.setattr(dp, "windows_bounded_pairing", lambda *a, **k: failed)
    monkeypatch.setattr(dp, "pointer_pairing", lambda *a, **k: window)
    pairing, bounded = td._pointer_pairing([], None)
    assert bounded is False and pairing.info["root_kind"] == ROOT_MODULE_WINDOW
    assert pairing.info["heap_bounded"]["reason"] == "no value-rooted path"


def test_a_single_static_anchor_entry_synthesizes_as_a_labelled_key(monkeypatch):
    from memdiver.app import vol3_synth
    seen = {}
    monkeypatch.setattr(vol3_synth, "synthesize_vol3_plugin", lambda **kw: seen.update(kw))
    entry = {"label": "enc_1", "slot": "s", "_keys": ["aa", "bb"],
             "oracle": {"kind": "packet-residue", "params": {"protocol": "ssh"}}}
    learners = [{"path": "a"}, {"path": "b"}]
    td._synth_call([entry], learners, {}, "n", {}, labelled=True)
    assert seen["keys"] == [{"label": "enc_1", "key_hex": ["aa", "bb"],
                             "oracles": [entry["oracle"]]}] and "key_hex" not in seen
    seen.clear()
    td._synth_call([entry], learners, {}, "n", {})
    assert seen["key_hex"] == ["aa", "bb"] and "keys" not in seen   # today's single-key route

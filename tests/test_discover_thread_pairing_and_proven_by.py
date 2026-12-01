"""Discover's synthesis pairs keys by the precedence ``vol3 synthesize`` learns by (heap-bounded,
window module-rooted, then thread-rooted paths, each later stage over the keys no earlier one
paired); its refusal names every stage's reason; and the verdict names the oracles that
actually proved keys, not the differential's configured chains. Synthetic: no dump is read."""

from __future__ import annotations

from contextlib import contextmanager
from types import SimpleNamespace

import pytest

from memdiver.app import discover_pairing as dp
from memdiver.app import tools_discover as td
from memdiver.engine.thread_paths import ANCHOR_FRAME, NO_THREAD_CONTEXT, ThreadRootedPath


def _path(slot_offset: int) -> ThreadRootedPath:
    return ThreadRootedPath(anchor=ANCHOR_FRAME, frame_module="ssh.exe", frame_return=0x1234,
                            slot_offset=slot_offset, hops=(0x10,), final_offset=0,
                            key_length=4, arch="x86_64")


#: Per learner pid: key bytes -> the thread paths that reach it. Key a* shares one path
#: in every learner, key b* another; c is in one learner only.
REACH = {1: {b"a1a1": [_path(0x20)], b"b1b1": [_path(0x40)]},
         2: {b"a2a2": [_path(0x20)], b"b2b2": [_path(0x40)], b"c2c2": [_path(0x60)]}}


def _learners(pids=(1, 2)):
    return [{"pid": pid, "path": "m%d.msl" % pid} for pid in pids]


def _row(key: bytes, chain: str = "ks:chacha20-poly1305", **extra):
    return {"_key": key, "key_kind": "enc", "key_id": key.decode(), "chain": chain,
            "low_entropy": False, "schedule_of": None, **extra}


def _rows_of(member):
    return [_row(key) for key in REACH[int(member["pid"])]]


def _thread_opener(with_threads=(1, 2)):
    @contextmanager
    def opened(pid, path):
        def search(member, key, index=None):
            return SimpleNamespace(paths=list(REACH[pid].get(bytes(key), ())))
        yield (None, None), (search if pid in with_threads else None)
    return opened


def test_thread_pairing_pairs_keys_by_a_shared_thread_rooted_path():
    pairing = dp.thread_pairing(_learners(), _rows_of, opener=_thread_opener())
    assert pairing is not None and pairing.info["root_kind"] == "thread"
    assert sorted([n.row["key_id"] for n in s.nodes] for s in pairing.slots) == [
        ["a1a1", "a2a2"], ["b1b1", "b2b2"]]
    assert all(s.name.startswith("enc@ptr:thread[ssh.exe+0x1234]@F") for s in pairing.slots)


def test_thread_pairing_says_no_learner_carries_thread_registers():
    # the synthesizer's thread stage applies only when some source carries thread registers
    pairing = dp.thread_pairing(_learners(), _rows_of, opener=_thread_opener(()))
    assert pairing.slots == [] and pairing.info["reason"].startswith(
        "%s: no learner carries thread registers" % NO_THREAD_CONTEXT)


def test_thread_pairing_names_the_learner_without_thread_registers():
    pairing = dp.thread_pairing(_learners(), _rows_of, opener=_thread_opener((1,)))
    assert pairing.slots == [] and pairing.info["reason"].startswith(NO_THREAD_CONTEXT)
    assert "[2]" in pairing.info["reason"]


def _keys_of(member):
    return member["rows"]


def _staged(monkeypatch, bounded, window, thread_calls):
    monkeypatch.setattr(dp, "windows_bounded_pairing", lambda *a, **k: bounded)
    monkeypatch.setattr(dp, "pointer_pairing", lambda *a, **k: window)

    def thread(learners, rows_of, **_kw):
        remaining = [[r["key_id"] for r in rows_of(m)] for m in learners]
        thread_calls.append(remaining)
        nodes = [dp.KeyNode(i, int(m["pid"]), r) for i, m in enumerate(learners)
                 for r in rows_of(m)]
        for node in nodes:
            node.paths = {p.signature: p for p in REACH[node.pid][node.key]}
        slots, refused, left_out = dp.pair_nodes(nodes, len(learners))
        return dp.Pairing(slots, refused, left_out, {"root_kind": "thread"})
    monkeypatch.setattr(dp, "thread_pairing", thread)


def _members():
    return [{"pid": pid, "path": "m%d" % pid, "rows": [_row(k) for k in REACH[pid]]}
            for pid in (1, 2)]


def test_later_stages_pair_only_the_keys_earlier_stages_left(monkeypatch):
    members = _members()
    a_slot = dp.PointerSlot([dp.KeyNode(0, 1, members[0]["rows"][0]),
                             dp.KeyNode(1, 2, members[1]["rows"][0])], [])
    bounded = dp.Pairing([a_slot], [], [], {"root_kind": "value"})
    calls = []
    _staged(monkeypatch, bounded, dp.Pairing([], [], [], {"reason": "no module path"}), calls)
    monkeypatch.setattr(td, "_keys_of", _keys_of)
    pairing, labelled = td._pointer_pairing(members, None)
    assert calls == [[["b1b1"], ["b2b2", "c2c2"]]]          # a* went to the bounded slot
    assert labelled is True and pairing.info["root_kind"] == "value"
    assert [[n.row["key_id"] for n in s.nodes] for s in pairing.slots] == [
        ["a1a1", "a2a2"], ["b1b1", "b2b2"]]
    assert pairing.info["module_window"]["reason"] == "no module path"
    assert pairing.info["thread"]["root_kind"] == "thread"


def test_thread_stage_reaches_keys_no_module_path_reaches(monkeypatch):
    calls = []
    _staged(monkeypatch, None, dp.Pairing([], [], [], {"reason": "no module path"}), calls)
    monkeypatch.setattr(td, "_keys_of", _keys_of)
    pairing, labelled = td._pointer_pairing(_members(), None)
    assert labelled is True and len(pairing.slots) == 2
    assert pairing.info["module_window"]["reason"] == "no module path"


def test_no_slot_refusal_carries_every_pointer_stage_reason():
    pointer = {"slots": [], "refused": [], "left_out": [], "reason": "no module path",
               "heap_bounded": {"reason": "no value-rooted path"},
               "thread": {"reason": "%s: learner(s) [2] carry no thread registers"
                                    % NO_THREAD_CONTEXT}}
    refusal = td._no_slot_refusal({"pid": 3}, [{"pid": 1}, {"pid": 2}], [], pointer)
    assert refusal["code"] == "discover.no_common_key"
    assert refusal["reason"] == (
        "no key slot is proven in every learner; heap-bounded: no value-rooted path; "
        "module-rooted: no module path; thread-rooted: %s: learner(s) [2] carry no thread "
        "registers" % NO_THREAD_CONTEXT)


def test_proven_by_names_the_proving_oracles_not_the_configured_chains():
    residue = {"kind": "packet-residue", "params": {"protocol": "ssh"}}
    members = [{"proven": [_row(b"k1", oracle=residue), _row(b"k2", "ds:aes"),
                           _row(b"k3", "ds:aes", schedule_of="ds:aes@r1+0/16")]},
               {"proven": [_row(b"k4", oracle=residue)]}]
    assert td._proven_by(members) == ["ks:chacha20-poly1305+packet-residue", "ds:aes"]
    assert td._proven_by([{"proven": []}]) == []


@pytest.fixture
def discover_plugin():
    pytest.importorskip("volatility3")
    from memdiver.vol3plugins.memdiver import discover
    return discover


def test_verdict_row_lists_the_oracles_that_proved_keys(discover_plugin):
    payload = {"verdict": "recovered", "verdict_reason": "r", "members": [], "key_slots": [],
               "oracle": {"chains": ["ds:aes", "ds:hmac-sha256", "ds:hkdf-sha256"]},
               "proven_by": ["ks:chacha20-poly1305+packet-residue"]}
    assert discover_plugin.verdict_row(payload)[9] == "ks:chacha20-poly1305+packet-residue"
    payload["proven_by"] = []                                # nothing proven: configured chains
    assert discover_plugin.verdict_row(payload)[9] == "ds:aes,ds:hmac-sha256,ds:hkdf-sha256"


def test_a_windows_image_differential_gets_the_symbol_dirs(monkeypatch):
    from pathlib import Path

    from memdiver.app import tools_sibling_diff, windows_sibling_diff
    seen = {}
    monkeypatch.setattr(tools_sibling_diff, "_windows_isf", lambda isf: Path(isf))
    monkeypatch.setattr(tools_sibling_diff, "_image_file", lambda p: Path(p))
    monkeypatch.setattr(windows_sibling_diff, "windows_sibling_diff_result",
                        lambda image, isf, **kw: seen.update(kw, image=image, isf=isf) or "r")
    out = tools_sibling_diff.sibling_diff_result("img.raw", isf="nt.json.xz", comm="ssh.exe",
                                                 symbol_dirs=["/sym"], threads=True)
    assert out == "r"
    assert seen["symbol_dirs"] == ["/sym"] and seen["isf"] == Path("nt.json.xz")
    assert seen["comm"] == "ssh.exe" and seen["threads"] is True


@pytest.mark.parametrize("synthesize", [False, True])
def test_discover_extracts_thread_registers_only_to_synthesize(monkeypatch, synthesize):
    """Thread registers (~2 s per Windows process) feed only the synthesis' thread pairing."""
    from memdiver.app import tools_sibling_diff
    seen = {}

    class Stop(Exception):
        pass

    def diff(image_path, **kw):
        seen.update(kw)
        raise Stop()
    monkeypatch.setattr(tools_sibling_diff, "sibling_diff_result", diff)
    with pytest.raises(Stop):
        td.discover_keys_result(image_path="img.raw", isf="nt.json.xz", comm="ssh.exe",
                                synthesize=synthesize,
                                synth_options={"symbol_dirs": ["/sym"]})
    assert seen["threads"] is synthesize and seen["symbol_dirs"] == ["/sym"]


def test_a_refusal_without_thread_registers_says_the_thread_stage_could_not_run(monkeypatch):
    monkeypatch.setattr(dp, "windows_bounded_pairing", lambda *a, **k: None)
    monkeypatch.setattr(dp, "pointer_pairing",
                        lambda *a, **k: dp.Pairing([], [], [], {"reason": "no module path"}))
    monkeypatch.setattr(dp, "value_pairing",
                        lambda *a, **k: dp.Pairing([], [], [], {"reason": "no value path"}))
    real = dp.thread_pairing
    monkeypatch.setattr(dp, "thread_pairing",
                        lambda learners, rows_of, **_k: real(learners, rows_of,
                                                             opener=_thread_opener(())))
    monkeypatch.setattr(td, "_keys_of", _keys_of)
    pairing, labelled = td._pointer_pairing(_members(), None)
    assert labelled is False and pairing.slots == []
    assert pairing.info["thread"]["reason"].startswith(NO_THREAD_CONTEXT)
    refusal = td._no_slot_refusal({"pid": 3}, _members(), [], pairing.summary())
    assert ("module-rooted: no module path; value-rooted: no value path; thread-rooted: %s"
            % NO_THREAD_CONTEXT) in refusal["reason"]


# --- held-out proof on a Windows image: the slices' image becomes full_image ---------------------

def test_image_slices_prove_the_held_out_pid_in_their_image():
    from memdiver.app.tools_discover import Differential, Member, _image_synth_options
    sliced = Differential({}, [Member(796, "/c/views/windows/a.msl", "ssh.exe", 796),
                               Member(5996, "/c/views/windows/b.msl", "ssh.exe", 5996)],
                          {"mode": "image"}, "/img/win10.raw")
    assert _image_synth_options(sliced, {"symbol_dirs": ["s"]}) == {
        "symbol_dirs": ["s"], "full_image": "/img/win10.raw"}
    assert _image_synth_options(sliced, {"full_image": "/other.raw"})["full_image"] == "/other.raw"


def test_mdview_members_and_dumps_get_no_full_image():
    from memdiver.app.tools_discover import Differential, Member, _image_synth_options
    views = Differential({}, [Member(1, "/c/a.mdview"), Member(2, "/c/b.mdview")], {}, "/img/v2b.lime")
    dumps = Differential({}, [Member(0, "/d/a.msl"), Member(1, "/d/b.msl")], {})
    assert "full_image" not in _image_synth_options(views, None)
    assert "full_image" not in _image_synth_options(dumps, {})


def test_synth_call_proves_the_held_out_pid_in_the_full_image(monkeypatch):
    from memdiver.app import tools_discover, vol3_synth
    seen = {}
    monkeypatch.setattr(vol3_synth, "synthesize_vol3_plugin", lambda **kw: seen.update(kw) or {})
    entry = {"_keys": ["00" * 32], "label": "enc_1", "oracle": {"kind": "packet-residue", "params": {}}}
    learners = [{"path": "/c/a.msl"}, {"path": "/c/b.msl"}]
    tools_discover._synth_call([entry], learners, {"process_pid": 5996}, "n", {"full_image": "/img.raw"})
    assert seen["pid"] == 5996 and "prove_pids" not in seen
    seen.clear()
    tools_discover._synth_call([entry], learners, {"process_pid": 5996}, "n", {})
    assert seen["prove_pids"] == [5996] and "pid" not in seen

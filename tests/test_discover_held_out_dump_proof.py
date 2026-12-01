"""N-dump discover proves its synthesized plugin on the held-out dump itself.

Before, a held-out member of an N-dump run (no process pid: ``.msl`` files) was left out
of synthesis AND of its verification, so ``held_out_proven`` stayed ``None``. Now the
held-out dump goes to ``synthesize_vol3_plugin(prove_paths=...)``, which runs the plugin
there with stock vol and judges it keyless (the plugin's oracle alone).
"""

from __future__ import annotations

from pathlib import Path

from memdiver.app import tools_discover as td
from memdiver.app import vol3_synth as vs

ENTRY = {"label": "mac_1", "slot": "s", "_keys": ["aa", "bb"],
         "oracle": {"kind": "packet-residue", "params": {"protocol": "ssh"}}}
LEARNERS = [{"path": "a.msl"}, {"path": "b.msl"}]


def _seen(monkeypatch, held):
    seen = {}
    monkeypatch.setattr(vs, "synthesize_vol3_plugin", lambda **kw: seen.update(kw))
    td._synth_call([ENTRY], LEARNERS, held, "n", {}, labelled=True)
    return seen


def test_a_held_out_dump_is_proven_by_path(monkeypatch):
    seen = _seen(monkeypatch, {"pid": 2, "path": "held.msl", "process_pid": None})
    assert seen["prove_paths"] == ["held.msl"] and "prove_pids" not in seen


def test_a_held_out_process_keeps_its_pid_proof(monkeypatch):
    seen = _seen(monkeypatch, {"pid": 7, "path": "v.mdview", "process_pid": 7})
    assert seen["prove_pids"] == [7] and "prove_paths" not in seen


class _Prover:
    def __init__(self, learned):
        self.learned, self.calls = learned, []

    def symbol_dirs(self, isf):
        return []

    def prove(self, image, pid, symbol_dirs, steps, **kwargs):
        self.calls.append((image, pid, kwargs))
        return {"proven": True, "dump_path": str(image)}


def test_each_held_out_dump_runs_keyless_and_is_marked_held_out(tmp_path):
    learned_dump, held_dump = tmp_path / "learned.msl", tmp_path / "held.msl"
    prover = _Prover(vs._synth_learned_identities([learned_dump]))
    verdicts = vs._synth_prove_held_out_dumps(prover, [held_dump, learned_dump],
                                              vs._SynthSteps())
    assert [v["held_out"] for v in verdicts] == [True, False]   # a learned dump never counts
    assert [(Path(c[0]).name, c[1], c[2]) for c in prover.calls] == [
        ("held.msl", None, {"attempts": [(None, None, [])]}),
        ("learned.msl", None, {"attempts": [(None, None, [])]})]
    assert vs._synth_held_out_proven(verdicts) is True

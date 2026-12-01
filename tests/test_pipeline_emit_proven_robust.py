"""The proven emit path under ``auto``: robust fallback, one terminal event, cheap memory.

* An unexpected error in the proven path (not a cancel) under ``template="auto"`` is the
  named refusal ``pipeline.emit.proven_failed`` and the anchor plugin is emitted; an
  explicit ``proven`` still raises.
* Under ``auto`` a proven refusal is a progress event, so the stage has exactly ONE
  ``stage_end`` (the anchor's); an explicit ``proven`` refusal still ends it ``skipped``.
* ``emit_peers`` reads each dump zero-copy (memoryviews while the dump is open) with the
  same answers as a ``bytes`` copy, and opens every dump with the run's key material.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

import pytest

from memdiver.app.pipeline import emit_peers as P
from memdiver.app.pipeline import emit_proven as EP

KEY_HEX = "ab" * 32


class _Ctx:
    task_id = "t"

    def __init__(self) -> None:
        self.events: List[tuple] = []

    def emit(self, event: str, **fields: Any) -> None:
        self.events.append((event, fields))

    def is_cancelled(self) -> bool:
        return False


@pytest.fixture
def stage(monkeypatch, tmp_path):
    """The emit stage over one fake hit, with fake peers and a fake anchor producer that
    brackets its own ``emit_plugin`` stage like the real one."""
    from memdiver.app.pipeline import pipeline_runner as R
    from memdiver.engine.resources.builtin_oracle import BUILTIN_ORACLE_PATH

    hits = tmp_path / "hits.json"
    hits.write_text(json.dumps({"hits": [{"offset": 0, "length": 32, "key_hex": KEY_HEX}]}))
    state: Dict[str, Any] = {"keys_error": None, "peer": P.DumpKey(
        1, "d1", P.PROOF_DERIVED, "ds", b"\x01" * 32, chain="hkdf-sha256")}

    def keys(reference_key, dump_paths, **kw):
        if state["keys_error"] is not None:
            raise state["keys_error"]
        return [P.DumpKey(0, dump_paths[0], P.PROOF_BRUTE_FORCE, "bf", reference_key, "/s0"),
                state["peer"]]

    def anchor(**kw):
        kw["on_progress"]("stage_start", stage="emit_plugin", pct=0.0, msg="anchor")
        out = Path(kw["output_dir"])
        out.mkdir(parents=True, exist_ok=True)
        for suffix in (".py", "_fields.json", ".yar"):
            (out / (kw["name"] + suffix)).write_text("#\n")
        kw["on_progress"]("stage_end", stage="emit_plugin", pct=1.0, msg="anchor done")
    monkeypatch.setattr(P, "dump_keys", keys)
    monkeypatch.setattr("memdiver.app.tools_pipeline.emit_plugin", anchor)

    def run(template: str) -> Dict[str, Any]:
        summary: Dict[str, Any] = {}
        ctx = _Ctx()
        out = R._run_emit_plugin(
            hits, tmp_path / "ref.bin", {"name": "plug", "template": template}, ctx=ctx,
            artifact_dir=tmp_path / "art", artifacts=[],
            proven=EP.ProvenEmitInputs(["d0", "d1"], Path(BUILTIN_ORACLE_PATH),
                                       {"resource_type": "format:gocryptfs-gcm"}, summary))
        return {"plugin": out, "emit": summary.get("emit"), "events": ctx.events}
    state["run"] = run
    return state


def _stage_ends(events: List[tuple]) -> List[Dict[str, Any]]:
    return [f for e, f in events if e == "stage_end" and f.get("stage") == "emit_plugin"]


# -- #2: an unexpected error under auto falls back -------------------------------------------

def test_auto_falls_back_when_the_peer_keys_raise(stage):
    stage["keys_error"] = OSError(f"cannot read peer holding {KEY_HEX.upper()}")
    out = stage["run"]("auto")
    emit = out["emit"]
    assert out["plugin"].name == "plug.py" and out["plugin"].is_file()
    assert emit["template"] == "anchor" and emit["template_requested"] == "auto"
    fallback = emit["fallback"]
    assert fallback["code"] == EP.FALLBACK_ANCHOR
    assert fallback["cause"] == EP.REFUSAL_PROVEN_FAILED == "pipeline.emit.proven_failed"
    assert fallback["severity"] == "warning"
    assert "OSError: cannot read peer" in fallback["message"]
    assert KEY_HEX not in fallback["message"].lower() and "<key>" in fallback["message"]
    assert [w["code"] for w in EP.emit_warnings(emit)] == [EP.FALLBACK_ANCHOR]


def test_auto_falls_back_when_adopting_the_synthesis_files_raises(stage, monkeypatch, tmp_path):
    temp = tmp_path / "synth_tmp"
    temp.mkdir()
    (temp / "plug.py").write_text("#\n")

    def synth(**kw):
        return {"plugin_dir": str(temp), "export_files": [str(temp / "plug.py")],
                "verdicts": [], "proven": True, "proven_hits": 1, "vol_command": "v",
                "diagnostics": []}

    def copy_fails(*_args, **_kw):
        raise PermissionError("read-only artifact dir")
    monkeypatch.setattr("memdiver.app.vol3_synth.synthesize_vol3_plugin", synth)
    monkeypatch.setattr(EP.shutil, "copyfile", copy_fails)
    emit = stage["run"]("auto")["emit"]
    assert emit["fallback"]["cause"] == EP.REFUSAL_PROVEN_FAILED
    assert "PermissionError" in emit["fallback"]["message"]


def test_explicit_proven_still_raises_an_unexpected_error(stage):
    stage["keys_error"] = OSError("boom")
    with pytest.raises(OSError, match="boom"):
        stage["run"]("proven")


def test_auto_never_turns_a_cancel_into_a_fallback(stage):
    from memdiver.app.pipeline.pipeline_runner import _CancelledByContext
    from memdiver.engine.progress import Cancelled

    stage["keys_error"] = Cancelled()
    with pytest.raises(_CancelledByContext):
        stage["run"]("auto")


def test_proven_failed_refusal_names_the_type_and_redacts_the_key():
    reason = EP.proven_failed_refusal(ValueError("bad " + KEY_HEX), KEY_HEX)
    assert reason["code"] == EP.REFUSAL_PROVEN_FAILED and reason["error_type"] == "ValueError"
    assert KEY_HEX not in reason["message"] and "ValueError: bad <key>" in reason["message"]


# -- #7a: one terminal stage_end under auto ---------------------------------------------------

def test_auto_refusal_is_a_progress_event_and_the_anchor_ends_the_stage(stage):
    stage["peer"] = P.DumpKey(1, "d1", P.PROOF_NONE, "none proven")
    out = stage["run"]("auto")
    ends = _stage_ends(out["events"])
    assert len(ends) == 1 and not ends[0].get("extra", {}).get("skipped")
    assert ends[0]["msg"] == "anchor done"
    refusals = [f for e, f in out["events"]
                if e == "progress" and (f.get("extra") or {}).get("refusal")]
    assert [f["extra"]["refusal"]["code"] for f in refusals] == [EP.REFUSAL_SINGLE_CAPTURE]
    assert "falling back to the anchor plugin" in refusals[0]["msg"]


def test_auto_unexpected_error_also_has_one_stage_end(stage):
    stage["keys_error"] = RuntimeError("x")
    ends = _stage_ends(stage["run"]("auto")["events"])
    assert len(ends) == 1 and ends[0]["msg"] == "anchor done"


def test_explicit_proven_refusal_still_ends_the_stage_skipped(stage):
    stage["peer"] = P.DumpKey(1, "d1", P.PROOF_NONE, "none proven")
    out = stage["run"]("proven")
    ends = _stage_ends(out["events"])
    assert len(ends) == 1 and ends[0]["extra"]["skipped"] is True
    assert ends[0]["extra"]["refusal"]["code"] == EP.REFUSAL_SINGLE_CAPTURE


# -- #3: zero-copy runs, same answers; key material reaches every open ------------------------

def _plain_msl(path: Path, master: bytes) -> Path:
    from memdiver.msl.enums import ArchType, OSType
    from memdiver.msl.writer import MslWriter
    from tests import _vol3_recipe_fixtures as fx

    writer = MslWriter(path, pid=4242, os_type=OSType.LINUX, arch_type=ArchType.X86_64)
    writer.add_memory_region(0x7F0000000000, fx.process_buffer(master))
    writer.add_memory_region(0x7F0000100000, fx.filler(0x3000, b"second"))
    writer.add_end_of_capture()
    writer.write()
    return path


def test_open_runs_are_views_equal_to_the_copied_ranges(tmp_path):
    from memdiver.core.dump_source import open_dump
    from memdiver.engine.oracle_memory import find_in_runs
    from tests import _vol3_recipe_fixtures as fx

    dump = _plain_msl(tmp_path / "a.msl", fx.MASTER)
    with open_dump(dump) as source:
        copied = [(int(va), bytes(data)) for va, _n, data in source.iter_ranges()]
    with P._open_runs(str(dump)) as runs:
        assert all(isinstance(data, memoryview) for _va, data in runs)
        assert [(va, bytes(data)) for va, data in runs] == copied
        assert P._find_all(runs, fx.MASTER) == find_in_runs(copied, fx.MASTER)
        assert len(P._find_all(runs, fx.MASTER)) == 2
        assert P._find_all(runs, b"\x00" * 8, limit=5) == find_in_runs(copied, b"\x00" * 8, 5)
        views = runs
    assert all(_released(view) for _va, view in views)


def _released(view: memoryview) -> bool:
    try:
        len(view)
    except ValueError:
        return True
    return False


def test_locator_candidates_are_bytes_and_match_on_views(tmp_path):
    from memdiver.engine.oracle_memory import oracle_context
    from tests import _vol3_recipe_fixtures as fx

    a = _plain_msl(tmp_path / "a.msl", fx.MASTER)
    b = _plain_msl(tmp_path / "b.msl", fx.OTHER_MASTER)
    locate = P._anchor(str(a), fx.MASTER)
    assert isinstance(locate, P._Locator)
    with P._open_runs(str(b)) as runs:
        found = locate.candidates(runs)
        ctx = oracle_context(runs=runs)
        assert ctx["find"](fx.OTHER_MASTER) == P._find_all(runs, fx.OTHER_MASTER)
    assert {key for _va, key in found} == {fx.OTHER_MASTER}
    assert all(type(key) is bytes for _va, key in found)


def _encrypted_msl(path: Path, master: bytes, container_key: bytes) -> Path:
    from memdiver.msl.enums import ArchType, OSType
    from memdiver.msl.writer import MslEncryptionConfig, MslWriter
    from tests import _vol3_recipe_fixtures as fx

    writer = MslWriter(path, pid=4242, os_type=OSType.LINUX, arch_type=ArchType.X86_64,
                       encryption=MslEncryptionConfig(raw_key=container_key))
    writer.add_memory_region(0x7F0000000000, fx.process_buffer(master))
    writer.add_end_of_capture()
    writer.write()
    return path


def test_an_encrypted_peer_opened_with_the_runs_key_material_yields_its_key(tmp_path):
    pytest.importorskip("cryptography")
    from tests import _vol3_recipe_fixtures as fx

    container_key = bytes(range(32))
    km = {"key": container_key, "passphrase": None, "kem_private_key": None}
    dumps = [str(_encrypted_msl(tmp_path / f"{n}.msl", m, container_key))
             for n, m in (("a", fx.MASTER), ("b", fx.OTHER_MASTER))]
    samples = []
    for name, master in (("a", fx.MASTER), ("b", fx.OTHER_MASTER)):
        sample = tmp_path / f"{name}.oracle"
        sample.write_bytes(fx.sample(master=master))
        samples.append(str(sample))
    keys = P.dump_keys(fx.MASTER, dumps, kind=fx.KIND, params=None, samples=samples,
                       key_material=km)
    assert [k.proof for k in keys] == [P.PROOF_BRUTE_FORCE, P.PROOF_FORMAT]
    assert keys[1].key == fx.OTHER_MASTER
    assert keys[0].vas == [0x7F0000000000 + s for s in fx.KEY_SITES]
    assert keys[1].vas == [0x7F0000000000 + s for s in fx.KEY_SITES]

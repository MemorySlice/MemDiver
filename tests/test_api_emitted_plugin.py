"""The emitted plugin of a pipeline run: described and run under vol by TASK ID.

``GET /api/pipeline/runs/{id}/emitted-plugin`` and ``POST /api/vol3/exec`` with
``task_id``: the server resolves the plugin folder through the artifact store,
so a client never sends that directory, and only the run's own dumps can be the
image.
"""

from __future__ import annotations

import json
import sys
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from memdiver.api.emitted_plugin import (
    describe_emitted_plugin, emitted_plugin_file, read_proof, run_dump_or_400, run_plan_for_task,
)
from memdiver.api.services.artifact_store import ArtifactSpec, ArtifactStore

TASK = "a" * 32

FAKE_VOL = '''\
import json, sys
sys.stderr.write("Volatility 3 Framework 9.8.7\\n")
print(json.dumps([{"argv": sys.argv[1:]}]))
'''


@pytest.fixture
def run(tmp_path):
    """A pipeline run with an emitted plugin + proof, and two dumps."""
    store = ArtifactStore(tmp_path / "tasks")
    emit = tmp_path / "tasks" / TASK / "emit_plugin"
    emit.mkdir(parents=True)
    (emit / "memdiver_plugin.py").write_text("# plugin\n")
    dumps = [tmp_path / "aes.msl", tmp_path / "xchacha.msl"]
    for dump in dumps:
        dump.write_bytes(b"\0" * 64)
    proof = {
        "proven": True, "proven_hits": 4, "oracle": {"kind": "gocryptfs-gcm"},
        "recipe": {"class_name": "MemDiverSynthPlugin"},
        "self_test": {"rows": 2, "proven": 2, "error": None, "found": True},
        "verdicts": [
            {"dump_path": str(dumps[0]), "proven": True, "proven_hits": [{}, {}],
             "exec": {"args": []}},
            {"dump_path": str(dumps[1]), "proven": True, "proven_hits": [{}, {}],
             "exec": {"args": ["--oracle-sample", "/s/x.oracle", "--other", "1"]}},
        ],
    }
    (emit / "memdiver_plugin_proof.json").write_text(json.dumps(proof))
    record = SimpleNamespace(
        kind="pipeline", params={"source_paths": [str(d) for d in dumps]},
        artifacts=[ArtifactSpec(name="vol3_plugin", relpath="emit_plugin/memdiver_plugin.py")])
    manager = SimpleNamespace(artifact_store=store,
                              get=lambda task_id: record if task_id == TASK else None)
    return SimpleNamespace(manager=manager, record=record, emit=emit, dumps=dumps, tmp=tmp_path)


def test_describe_names_folder_vol_name_proof_and_per_dump_sample_args(run):
    info = describe_emitted_plugin(TASK, emitted_plugin_file(run.manager, TASK),
                                   run.record.params["source_paths"], read_proof(run.manager, TASK))
    assert info["plugin_dir"] == str(run.emit.resolve())
    assert info["plugin_name"] == "memdiver_plugin.MemDiverSynthPlugin"
    assert (info["proven"], info["proven_hits"], info["oracle_kind"]) == (True, 4, "gocryptfs-gcm")
    assert info["self_test"] == {"rows": 2, "proven": 2, "error": None}
    assert [d["name"] for d in info["dumps"]] == ["aes.msl", "xchacha.msl"]
    assert [d["args"] for d in info["dumps"]] == [[], ["--oracle-sample", "/s/x.oracle"]]
    assert [d["proven_hits"] for d in info["dumps"]] == [2, 2]


def test_describe_without_a_proof_still_names_the_module(run):
    (run.emit / "memdiver_plugin_proof.json").unlink()
    info = describe_emitted_plugin(TASK, emitted_plugin_file(run.manager, TASK), ["d"],
                                   read_proof(run.manager, TASK))
    assert info["plugin_name"] == "memdiver_plugin" and info["proven"] is None
    assert info["dumps"] == [{"index": 0, "path": "d", "name": "d", "proven": None,
                              "proven_hits": None, "args": []}]


def test_unknown_run_or_run_without_plugin_is_404(run):
    with pytest.raises(HTTPException) as exc:
        emitted_plugin_file(run.manager, "b" * 32)
    assert exc.value.status_code == 404
    run.record.artifacts = []
    with pytest.raises(HTTPException) as exc:
        emitted_plugin_file(run.manager, TASK)
    assert exc.value.status_code == 404


def test_a_plugin_symlinked_out_of_the_task_dir_is_refused(run):
    outside = run.tmp / "evil.py"
    outside.write_text("# evil\n")
    (run.emit / "memdiver_plugin.py").unlink()
    (run.emit / "memdiver_plugin.py").symlink_to(outside)
    with pytest.raises(HTTPException) as exc:
        emitted_plugin_file(run.manager, TASK)
    assert exc.value.status_code == 404


def test_a_symlinked_proof_is_ignored_like_a_missing_one(run):
    """The proof goes through the store's guard too: a link out of the task dir is not read."""
    outside = run.tmp / "forged_proof.json"
    outside.write_text(json.dumps({"proven": True, "proven_hits": 99,
                                   "recipe": {"class_name": "Forged"}}))
    proof = run.emit / "memdiver_plugin_proof.json"
    proof.unlink()
    proof.symlink_to(outside)
    assert read_proof(run.manager, TASK) == {}
    info = describe_emitted_plugin(TASK, emitted_plugin_file(run.manager, TASK), [],
                                   read_proof(run.manager, TASK))
    assert info["plugin_name"] == "memdiver_plugin" and info["proven_hits"] is None


def test_only_the_runs_own_dumps_are_runnable(run):
    info = {"dumps": [{"path": str(d)} for d in run.dumps], "plugin_dir": "/p"}
    assert run_dump_or_400(info, str(run.dumps[1])) == run.dumps[1].resolve()
    with pytest.raises(HTTPException) as exc:
        run_dump_or_400(info, str(run.tmp / "other.msl"))
    assert exc.value.status_code == 400 and exc.value.detail["code"] == "vol3.exec.task_image"


def test_task_id_means_this_runs_plugin_only(run):
    name = "memdiver_plugin.MemDiverSynthPlugin"
    dirs, image = run_plan_for_task(run.manager, TASK, name, str(run.dumps[0]), [])
    assert dirs == [str(run.emit.resolve())] and image == run.dumps[0].resolve()
    for plugin, extra, code in ((name.replace("Synth", "Other"), [], "vol3.exec.task_plugin"),
                                (name, ["/elsewhere"], "vol3.exec.task_plugin_dirs")):
        with pytest.raises(HTTPException) as exc:
            run_plan_for_task(run.manager, TASK, plugin, str(run.dumps[0]), extra)
        assert exc.value.status_code == 400 and exc.value.detail["code"] == code


def test_exec_uses_the_resolved_dump_it_was_handed(tmp_path, monkeypatch):
    """With ``resolved_image`` the image is not resolved again (no second lookup to race)."""
    from memdiver.app import tools_vol3_dev
    real = tmp_path / "real.msl"
    real.write_bytes(b"\0" * 64)
    seen = {}

    def fake_run(launcher, plugin, image, **kwargs):
        seen["image"] = image
        raise RuntimeError("stop here")
    monkeypatch.setattr(tools_vol3_dev, "require_launcher", lambda *a, **k: "vol")
    monkeypatch.setattr(tools_vol3_dev, "_exec_run", fake_run)
    with pytest.raises(RuntimeError):
        tools_vol3_dev.vol3_exec_result("p.C", str(tmp_path / "does-not-exist"),
                                        include_memdiver_plugins=False, resolved_image=real)
    assert seen["image"] == real


@pytest.fixture
def client(monkeypatch, tmp_path, run):
    from fastapi.testclient import TestClient

    from memdiver.api.config import get_settings
    from memdiver.api.main import create_app
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    monkeypatch.delenv("MEMDIVER_ALLOWED_ROOTS", raising=False)
    monkeypatch.setenv("MEMDIVER_UPLOAD_DIR", str(tmp_path / "uploads"))
    get_settings.cache_clear()
    monkeypatch.setattr("memdiver.api.routers.pipeline._task_manager_or_503", lambda: run.manager)
    monkeypatch.setattr("memdiver.api.routers.vol3.task_manager_or_503", lambda: run.manager)
    yield TestClient(create_app())
    get_settings.cache_clear()


def test_rest_describes_the_emitted_plugin(client, run):
    resp = client.get(f"/api/pipeline/runs/{TASK}/emitted-plugin")
    assert resp.status_code == 200, resp.text
    assert resp.json()["plugin_name"] == "memdiver_plugin.MemDiverSynthPlugin"
    assert client.get(f"/api/pipeline/runs/{'b' * 32}/emitted-plugin").status_code == 404


def test_rest_exec_by_task_id_puts_the_runs_plugin_dir_on_p(client, run, tmp_path):
    fake = tmp_path / "bin" / "vol.py"
    fake.parent.mkdir()
    fake.write_text(FAKE_VOL)
    body = {"plugin": "memdiver_plugin.MemDiverSynthPlugin", "image_path": str(run.dumps[1]),
            "task_id": TASK, "args": ["--oracle-sample", "/s/x.oracle"],
            "include_memdiver_plugins": False, "vol_bin": str(fake), "vol_python": sys.executable}
    resp = client.post("/api/vol3/exec", json=body)
    assert resp.status_code == 200, resp.text
    argv = resp.json()["rows"][0]["argv"]
    assert argv[argv.index("-p") + 1] == str(run.emit.resolve())
    assert argv[-3:] == ["memdiver_plugin.MemDiverSynthPlugin", "--oracle-sample", "/s/x.oracle"]
    other = tmp_path / "other.msl"
    other.write_bytes(b"\0")
    resp = client.post("/api/vol3/exec", json={**body, "image_path": str(other)})
    assert resp.status_code == 400 and "vol3.exec.task_image" in resp.text


@pytest.mark.parametrize("change, status, code", [
    ({"task_id": "../x"}, 404, None),
    ({"task_id": "../" + TASK}, 404, None),
    ({"plugin": "memdiver_plugin.Forged"}, 400, "vol3.exec.task_plugin"),
    ({"plugin_dirs": ["/tmp"]}, 400, "vol3.exec.task_plugin_dirs"),
])
def test_rest_exec_by_task_id_refusals(client, run, change, status, code):
    body = {"plugin": "memdiver_plugin.MemDiverSynthPlugin", "image_path": str(run.dumps[1]),
            "task_id": TASK, **change}
    resp = client.post("/api/vol3/exec", json=body)
    assert resp.status_code == status, resp.text
    if code:
        assert code in resp.text


def test_rest_describe_ignores_a_symlinked_proof(client, run):
    proof = run.emit / "memdiver_plugin_proof.json"
    outside = run.tmp / "forged.json"
    outside.write_text(json.dumps({"proven": True, "recipe": {"class_name": "Forged"}}))
    proof.unlink()
    proof.symlink_to(outside)
    body = client.get(f"/api/pipeline/runs/{TASK}/emitted-plugin").json()
    assert body["plugin_name"] == "memdiver_plugin" and body["proven"] is None

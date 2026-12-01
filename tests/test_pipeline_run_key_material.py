"""``pipeline run`` over an ENCRYPTED ``.msl`` cohort: key material on every surface.

The library / CLI / MCP / REST ``pipeline run`` take the decryption inputs every
other dump-opening command takes (``key_file`` / ``passphrase`` /
``kem_key_file``), admitted once by ``app.pipeline.run_setup``:

* without them an encrypted cohort is refused as locked (``encrypted_dump_locked``)
  and ``auto`` cannot see its heap (``method.encrypted``);
* with them the ``auto`` probe sees the real Scudo heap, the reduction and brute
  force read the decrypted dumps and recover the run's secret, and the emit stage
  gets the decoded key material;
* the probe memo never holds a keyed row (no secret in a cache key);
* no passphrase or key byte reaches the result, an artifact, a progress event or
  the task record (redacted).

Synthetic AES-256-GCM Scudo cohort (``tests.fixtures.generate_scudo_msl_fixtures``);
the minimal fixtures detect as GENERIC, so ``auto`` tests monkeypatch the detector.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List

import pytest

from memdiver.app import pipeline_method as pm
from memdiver.app import tools_pipeline_run as T
from memdiver.app.pipeline import pipeline_runner as R
from memdiver.app.pipeline.run_setup import KEY_FILE_NOT_FOUND_CODE, checked_key_inputs
from memdiver.core.service_errors import CapabilityError, ErrorCategory
from tests.fixtures.generate_scudo_msl_fixtures import (
    SECRET_SIZE,
    neighbour_secret_user_va,
    secret_value,
    write_neighbour_runs,
)

N_RUNS = 3
PASSPHRASE = "pipeline-run-passphrase-do-not-leak"


@dataclass
class _Ctx:
    task_id: str = "keyed"
    events: List[Dict[str, Any]] = field(default_factory=list)

    def emit(self, event_type: str, **fields: Any) -> None:
        self.events.append({"type": event_type, **fields})

    def is_cancelled(self) -> bool:
        return False


@pytest.fixture
def aes_key() -> bytes:
    from memdiver.msl import crypto
    from memdiver.msl.enums import EncAlgo

    if not crypto.cipher_is_available(EncAlgo.AES_256_GCM):
        pytest.skip("AES-256-GCM backend not installed")
    return os.urandom(32)


@pytest.fixture
def cohort(tmp_path, aes_key) -> List[str]:
    """Three encrypted Scudo runs (a primary-naming VAS map each)."""
    pm.clear_probe_cache()
    runs = write_neighbour_runs(tmp_path / "enc", N_RUNS, key=aes_key, vas=True)
    yield [str(p) for p in runs]
    pm.clear_probe_cache()


@pytest.fixture
def key_file(tmp_path, aes_key) -> str:
    path = tmp_path / "content.key"
    path.write_bytes(aes_key)
    return str(path)


@pytest.fixture
def detects_scudo(monkeypatch):
    """The minimal fixtures detect as GENERIC: make detection call them Scudo."""
    import memdiver.heap.detect as detect
    from memdiver.heap.detect import DetectionResult
    from memdiver.heap.model import AllocatorKind

    monkeypatch.setattr(detect, "detect_allocator", lambda *_a, **_k: DetectionResult(
        candidates=[], best=AllocatorKind.SCUDO, confidence=1.0))


@pytest.fixture
def oracle(tmp_path) -> str:
    path = tmp_path / "oracle.py"
    path.write_text(f"TARGET = bytes.fromhex({secret_value(0).hex()!r})\n"
                    "def verify(candidate):\n"
                    "    return candidate == TARGET\n")
    os.chmod(path, 0o600)
    return str(path)


def _run(cohort, tmp_path, oracle, **kw) -> Dict[str, Any]:
    return T.pipeline_run(dump_paths=cohort, output_dir=str(tmp_path / "run"),
                          oracle_path=oracle, key_sizes=(SECRET_SIZE,), stride=1, jobs=1,
                          **kw)


def _artifact_text(root: Path) -> bytes:
    return b"".join(p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file())


# ----------------------------------------------------------------------------- library

def test_without_key_material_the_cohort_is_refused_as_locked(cohort, tmp_path, oracle,
                                                              detects_scudo):
    with pytest.raises(CapabilityError) as refused:
        _run(cohort, tmp_path, oracle)
    assert refused.value.code == "encrypted_dump_locked"
    assert refused.value.category is ErrorCategory.PRECONDITION


def test_with_the_key_file_auto_sees_the_heap_and_recovers_the_secret(
        cohort, tmp_path, oracle, key_file, aes_key, detects_scudo):
    events: List[Any] = []
    out = _run(cohort, tmp_path, oracle, key_file=key_file,
               on_progress=lambda event, **fields: events.append((event, fields)))

    assert (out["method_effective"], out["method_source"]) == ("scudo", "auto")
    assert out["verdict_label"] == "Recovered" and out["verified_count"] == 1
    (hit,) = out["hits"]
    assert hit["key_hex"] == secret_value(0).hex()
    regions = json.loads(Path(out["summary"]["candidates_path"]).read_text())["regions"]
    assert int(regions[0]["va"], 16) == neighbour_secret_user_va(0)
    # No key byte anywhere the run wrote or said.
    blob = json.dumps(out, default=str) + json.dumps(events, default=str)
    assert aes_key.hex() not in blob
    assert aes_key not in _artifact_text(tmp_path / "run")


def test_a_positional_run_decrypts_every_stage(cohort, tmp_path, oracle, key_file, aes_key):
    """No heap method: consensus folds the decrypted dumps and brute force finds the
    reference's secret in the plaintext ``reference.bin``."""
    out = _run(cohort, tmp_path, oracle, key_file=key_file, method="positional",
               emit=False, escalate=False,
               reduce_kwargs={"min_variance": 0.0, "entropy_threshold": 0.0,
                              "min_region": 1, "alignment": 1})
    assert out["method_effective"] == "positional"
    assert any(h["key_hex"] == secret_value(0).hex() for h in out["hits"]), out["hits"]
    assert aes_key not in _artifact_text(tmp_path / "run")


def test_a_missing_key_file_is_refused_before_any_stage(cohort, tmp_path, oracle):
    with pytest.raises(CapabilityError) as refused:
        _run(cohort, tmp_path, oracle, key_file=str(tmp_path / "nope.key"))
    assert refused.value.code == KEY_FILE_NOT_FOUND_CODE
    assert refused.value.category is ErrorCategory.NOT_FOUND
    assert not (tmp_path / "run").exists()


def test_checked_key_inputs_drops_empty_values_and_expands_paths(key_file):
    assert checked_key_inputs(None) == {}
    assert checked_key_inputs({"key_file": "", "passphrase": None}) == {}
    assert checked_key_inputs({"key_file": key_file, "passphrase": PASSPHRASE}) == {
        "key_file": key_file, "passphrase": PASSPHRASE}


# ----------------------------------------------------------------------------- method probe

def test_the_probe_sees_the_heap_only_with_the_key(cohort, aes_key, detects_scudo):
    km = {"key": aes_key, "passphrase": None, "kem_private_key": None}
    locked = pm.detect_pipeline_method(cohort)
    assert (locked["method"], locked["reason_code"]) == ("positional", pm.REASON_ENCRYPTED)
    keyed = pm.detect_pipeline_method(cohort, key_material=km)
    assert keyed["method"] == "scudo"
    assert {d["tag_status"] for d in keyed["dumps"]} == {"valid"}


def test_a_keyed_probe_is_never_memoized(cohort, aes_key, detects_scudo):
    pm.clear_probe_cache()
    km = {"key": aes_key, "passphrase": None, "kem_private_key": None}
    pm.detect_pipeline_method(cohort, key_material=km)
    assert pm._probe_cached.cache_info().currsize == 0
    # ...and a keyless probe afterwards is not answered by a keyed row.
    assert pm.detect_pipeline_method(cohort)["reason_code"] == pm.REASON_ENCRYPTED


# ----------------------------------------------------------------------------- emit stage

def test_the_emit_stage_gets_the_decoded_key_material(tmp_path, key_file, aes_key,
                                                      monkeypatch):
    seen: Dict[str, Any] = {}
    monkeypatch.setattr(R, "_run_emit_plugin",
                        lambda *_a, proven=None, **_k: seen.update(proven=proven))
    state = R.PipelineState(
        ctx=_Ctx(), artifact_dir=tmp_path, reduce_kwargs={}, oracle_path=None,
        bf_kwargs={}, nsweep_params=None, emit_params={"template": "proven"},
        source_paths=["/d/a.msl", "/d/b.msl"], key_inputs={"key_file": key_file})
    state.hits_path = tmp_path / "hits.json"
    state.consensus = {"reference_path": str(tmp_path / "reference.bin")}

    R._stage_emit_plugin(state)

    assert seen["proven"].key_material == {"key": aes_key, "passphrase": None,
                                           "kem_private_key": None}
    assert PASSPHRASE not in repr(R.PipelineState(
        ctx=None, artifact_dir=tmp_path, reduce_kwargs={}, oracle_path=None, bf_kwargs={},
        nsweep_params=None, emit_params=None, key_inputs={"passphrase": PASSPHRASE}))


def test_a_plaintext_run_hands_the_emit_stage_no_key_material(tmp_path, monkeypatch):
    seen: Dict[str, Any] = {}
    monkeypatch.setattr(R, "_run_emit_plugin",
                        lambda *_a, proven=None, **_k: seen.update(proven=proven))
    state = R.PipelineState(
        ctx=_Ctx(), artifact_dir=tmp_path, reduce_kwargs={}, oracle_path=None,
        bf_kwargs={}, nsweep_params=None, emit_params={}, source_paths=["/a", "/b"])
    state.hits_path = tmp_path / "hits.json"
    state.consensus = {"reference_path": str(tmp_path / "reference.bin")}
    R._stage_emit_plugin(state)
    assert seen["proven"].key_material is None


# ----------------------------------------------------------------------------- surfaces

@pytest.fixture
def producer(monkeypatch):
    calls: List[Dict[str, Any]] = []

    def fake(**kwargs):
        calls.append(kwargs)
        return {"verdict": "ABSENT", "verdict_label": "Absent", "verdict_reason": "r",
                "verified_count": 0, "plugin_path": None, "exit_code": 2}
    monkeypatch.setattr(T, "pipeline_run", fake)
    return calls


KEY_KWARGS = ("key_file", "passphrase", "kem_key_file")


def _two_dumps(tmp_path) -> List[str]:
    dumps = []
    for i in range(2):
        (tmp_path / f"d{i}.bin").write_bytes(b"\0" * 64)
        dumps.append(str(tmp_path / f"d{i}.bin"))
    return dumps


def test_cli_maps_the_decryption_flags(producer, tmp_path, capsys):
    from memdiver.cli import _build_parser, _cmd_pipeline

    dumps = _two_dumps(tmp_path)
    args = _build_parser().parse_args([
        "pipeline", "run", *dumps, "--output-dir", "o", "--oracle", "/o.py",
        "--key-file", "/k.bin", "--passphrase", PASSPHRASE, "--kem-key-file", "/kem.bin"])
    _cmd_pipeline(args)
    (kw,) = producer
    assert {k: kw[k] for k in KEY_KWARGS} == {
        "key_file": "/k.bin", "passphrase": PASSPHRASE, "kem_key_file": "/kem.bin"}
    assert PASSPHRASE not in capsys.readouterr().err


def test_cli_without_the_flags_passes_none(producer, tmp_path, capsys):
    from memdiver.cli import _build_parser, _cmd_pipeline

    args = _build_parser().parse_args(["pipeline", "run", *_two_dumps(tmp_path),
                                       "--output-dir", "o", "--oracle", "/o.py"])
    _cmd_pipeline(args)
    assert {producer[0][k] for k in KEY_KWARGS} == {None}


def test_mcp_tool_passes_the_decryption_inputs(producer):
    pytest.importorskip("mcp")
    from memdiver.mcp_server.server import create_server

    tool = {t.name: t for t in create_server()._tool_manager.list_tools()}["pipeline_run"]
    tool.fn(dump_paths=["a", "b"], output_dir="/o", oracle_path="/o.py",
            key_file="/k.bin", passphrase=PASSPHRASE, kem_key_file="/kem.bin")
    (kw,) = producer
    assert {k: kw[k] for k in KEY_KWARGS} == {
        "key_file": "/k.bin", "passphrase": PASSPHRASE, "kem_key_file": "/kem.bin"}


def test_library_and_rest_admit_the_same_inputs(cohort, tmp_path, key_file, monkeypatch,
                                                detects_scudo):
    """Same dumps + same inputs -> the same prepared run (method included) on both."""
    from memdiver.api.routers import pipeline as router

    seen: Dict[str, Any] = {}

    class _Stop(Exception):
        pass

    def stop(params, _ctx):
        seen["params"] = params
        raise _Stop

    monkeypatch.setattr(T, "_run", stop)
    pcap = tmp_path / "s.pcap"
    pcap.write_bytes(b"")
    with pytest.raises(_Stop):
        T.pipeline_run(dump_paths=cohort, output_dir=str(tmp_path / "o"), pcap_path=str(pcap),
                       key_file=key_file, passphrase=PASSPHRASE)
    request = router.PipelineRunRequest(source_paths=cohort, pcap_path=str(pcap),
                                        key_file=key_file, passphrase=PASSPHRASE)
    _request, prepared = router._prepare_run(request)

    expected = {"key_file": key_file, "passphrase": PASSPHRASE}
    assert seen["params"]["key_inputs"] == expected == prepared.worker_fields()["key_inputs"]
    assert seen["params"]["method_effective"] == prepared.method_record["method_effective"] \
        == "scudo"
    assert PASSPHRASE not in repr(prepared)


def test_rest_refuses_a_missing_key_file(cohort, tmp_path):
    from memdiver.api.routers import pipeline as router

    request = router.PipelineRunRequest(source_paths=cohort, pcap_path="/x.pcap",
                                        key_file=str(tmp_path / "missing.key"))
    with pytest.raises(CapabilityError) as refused:
        router._prepare_run(request)
    assert refused.value.code == KEY_FILE_NOT_FOUND_CODE


# ----------------------------------------------------------------------------- REST, real worker

@pytest.fixture
def client(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from memdiver.api.config import get_settings
    from memdiver.api.main import create_app

    for name, sub in (("MEMDIVER_ORACLE_DIR", "oracles"), ("MEMDIVER_TASK_ROOT", "tasks")):
        (tmp_path / sub).mkdir()
        monkeypatch.setenv(name, str(tmp_path / sub))
    monkeypatch.setenv("MEMDIVER_TASK_QUOTA_BYTES", "10485760")
    monkeypatch.setenv("MEMDIVER_PIPELINE_MAX_WORKERS", "1")
    get_settings.cache_clear()
    with TestClient(create_app()) as test_client:
        yield test_client
    get_settings.cache_clear()


def _armed_oracle(client) -> str:
    source = (f"TARGET = bytes.fromhex({secret_value(0).hex()!r})\n"
              "def verify(candidate):\n"
              "    return candidate == TARGET\n")
    body = client.post("/api/oracles/upload",
                       files={"file": ("t.py", source.encode(), "text/x-python")}).json()
    armed = client.post(f"/api/oracles/{body['id']}/arm", json={"sha256": body["sha256"]})
    assert armed.status_code == 200, armed.text
    return body["id"]


def _wait_terminal(client, task_id: str, timeout: float = 90.0) -> dict:
    import time

    deadline = time.time() + timeout
    while time.time() < deadline:
        record = client.get(f"/api/pipeline/runs/{task_id}").json()
        if record["status"] in ("succeeded", "failed", "cancelled"):
            return record
        time.sleep(0.1)
    raise AssertionError(f"task {task_id} never reached a terminal state")


def test_rest_run_decrypts_in_the_worker_and_redacts_the_record(
        client, cohort, key_file, aes_key, tmp_path):
    response = client.post("/api/pipeline/run", json={
        "source_paths": cohort, "oracle_id": _armed_oracle(client),
        "brute_force": {"key_sizes": [SECRET_SIZE], "stride": 1, "jobs": 1},
        "scudo": {"allocator": "scudo"}, "key_file": key_file, "passphrase": PASSPHRASE})
    assert response.status_code == 200, response.text
    assert PASSPHRASE not in response.text
    record = _wait_terminal(client, response.json()["task_id"])
    assert record["status"] == "succeeded", record.get("error")
    text = json.dumps(record)
    assert PASSPHRASE not in text and aes_key.hex() not in text
    assert record["params"]["key_inputs"] == {"key_file": key_file,
                                              "passphrase": "<redacted>"}
    # The worker recovered the run's secret from the decrypted reference.
    task_dir = tmp_path / "tasks" / record["task_id"]
    hits = json.loads((task_dir / "brute_force" / "hits.json").read_text())
    assert [h["key_hex"] for h in hits["hits"]] == [secret_value(0).hex()]
    blob = _artifact_text(tmp_path / "tasks")
    assert PASSPHRASE.encode() not in blob and aes_key not in blob


def test_rest_run_without_key_material_fails_locked(client, cohort):
    response = client.post("/api/pipeline/run", json={
        "source_paths": cohort, "oracle_id": _armed_oracle(client),
        "brute_force": {"key_sizes": [SECRET_SIZE], "stride": 1, "jobs": 1},
        "scudo": {"allocator": "scudo"}})
    assert response.status_code == 200, response.text
    record = _wait_terminal(client, response.json()["task_id"])
    assert record["status"] == "failed"
    assert "encrypt" in json.dumps(record).lower() or "locked" in json.dumps(record).lower()


@pytest.mark.parametrize("field_name", ["key_file", "kem_key_file"])
def test_rest_key_files_go_through_the_read_path_sandbox(tmp_path, monkeypatch, cohort,
                                                         field_name):
    """With a sandbox configured, a key file outside its roots is a 403 before any run."""
    from fastapi.testclient import TestClient

    from memdiver.api.config import get_settings
    from memdiver.api.main import create_app
    from memdiver.core import path_sandbox

    outside = "/definitely/not/admitted/content.key"
    monkeypatch.setenv("MEMDIVER_ALLOWED_ROOTS", str(tmp_path))
    monkeypatch.setattr(path_sandbox, "STARTUP_CWD", str(tmp_path))
    get_settings.cache_clear()
    try:
        with TestClient(create_app()) as sandboxed:
            response = sandboxed.post("/api/pipeline/run", json={
                "source_paths": cohort, "pcap_path": str(tmp_path / "s.pcap"),
                field_name: outside})
    finally:
        get_settings.cache_clear()
    assert response.status_code == 403, response.text
    assert path_sandbox.OUTSIDE_SANDBOX in response.text and outside in response.text


# ----------------------------------------------------------------------------- method suggestion

def _suggest_everywhere(client, cohort, tmp_path, **key_inputs) -> Dict[str, Dict[str, Any]]:
    """The suggestion of every surface (library / CLI / MCP / REST) for *cohort*."""
    import contextlib
    import io

    from memdiver.app.tools_pipeline_windows import suggest_pipeline_method
    from memdiver.cli import _build_parser, _cmd_pipeline

    pytest.importorskip("mcp")
    from memdiver.mcp_server.server import create_server

    flags = [arg for name, value in key_inputs.items()
             for arg in (f"--{name.replace('_', '-')}", value)]
    out_file = tmp_path / f"suggest_{len(key_inputs)}.json"
    stderr = io.StringIO()
    with contextlib.redirect_stderr(stderr):
        assert _cmd_pipeline(_build_parser().parse_args(
            ["pipeline", "suggest-method", *cohort, *flags, "-o", str(out_file)])) == 0
    assert PASSPHRASE not in stderr.getvalue()
    tool = {t.name: t for t in create_server()._tool_manager.list_tools()}[
        "suggest_pipeline_method"]
    response = client.post("/api/pipeline/method-suggestion",
                           json={"dump_paths": cohort, **key_inputs})
    assert response.status_code == 200, response.text
    return {"library": suggest_pipeline_method(cohort, **key_inputs),
            "cli": json.loads(out_file.read_text()),
            "mcp": json.loads(tool.fn(dump_paths=cohort, **key_inputs)),
            "rest": response.json()}


def test_suggestion_without_key_material_names_the_encryption(client, cohort, tmp_path,
                                                              detects_scudo):
    surfaces = _suggest_everywhere(client, cohort, tmp_path)
    for surface, payload in surfaces.items():
        assert (payload["method"], payload["reason_code"]) == \
            ("positional", pm.REASON_ENCRYPTED), surface
    assert "key material" in surfaces["library"]["reason"]


def test_suggestion_with_the_key_file_names_the_heap_method_on_every_surface(
        client, cohort, tmp_path, key_file, aes_key, detects_scudo):
    surfaces = _suggest_everywhere(client, cohort, tmp_path, key_file=key_file)
    expected = surfaces["library"]
    assert expected["method"] == "scudo"
    assert {d["tag_status"] for d in expected["dumps"]} == {"valid"}
    for surface, payload in surfaces.items():
        assert payload == expected, surface
    assert aes_key.hex() not in json.dumps(surfaces)
    # The keyed probe left nothing in the memo, so the keyless hint is still locked.
    assert pm._probe_cached.cache_info().currsize == 0


def test_suggestion_with_the_key_matches_what_the_keyed_run_picks(cohort, key_file,
                                                                  detects_scudo):
    from memdiver.app.pipeline.run_setup import prepare_pipeline_run
    from memdiver.app.tools_pipeline_windows import suggest_pipeline_method

    prepared = prepare_pipeline_run(
        sources=cohort, method=None, positional_options=[], escalate=None, emit=None,
        brute_force={"key_sizes": [SECRET_SIZE], "stride": 1, "exhaustive": False},
        reduce_kwargs={}, nsweep=None, mixed_ok=False, key_inputs={"key_file": key_file})
    suggested = suggest_pipeline_method(cohort, key_file=key_file)
    assert suggested["method"] == prepared.method_record["method_effective"] == "scudo"
    assert suggested["reason_code"] == prepared.method_record["method_reason_code"]


def test_suggestion_passphrase_never_reaches_the_answer(client, cohort, detects_scudo):
    response = client.post("/api/pipeline/method-suggestion",
                           json={"dump_paths": cohort, "passphrase": PASSPHRASE})
    assert response.status_code == 200, response.text
    assert PASSPHRASE not in response.text
    assert response.json()["reason_code"] == pm.REASON_ENCRYPTED  # wrong secret: still locked


def test_suggestion_refuses_a_missing_key_file(client, cohort, tmp_path):
    from memdiver.app.tools_pipeline_windows import suggest_pipeline_method

    missing = str(tmp_path / "missing.key")
    with pytest.raises(CapabilityError) as refused:
        suggest_pipeline_method(cohort, key_file=missing)
    assert refused.value.code == KEY_FILE_NOT_FOUND_CODE
    assert refused.value.category == ErrorCategory.NOT_FOUND
    response = client.post("/api/pipeline/method-suggestion",
                           json={"dump_paths": cohort, "key_file": missing})
    assert response.status_code == 404, response.text
    assert KEY_FILE_NOT_FOUND_CODE in response.text


@pytest.mark.parametrize("field_name", ["key_file", "kem_key_file"])
def test_suggestion_key_files_go_through_the_read_path_sandbox(tmp_path, monkeypatch, cohort,
                                                               field_name):
    from fastapi.testclient import TestClient

    from memdiver.api.config import get_settings
    from memdiver.api.main import create_app
    from memdiver.core import path_sandbox

    outside = "/definitely/not/admitted/content.key"
    monkeypatch.setenv("MEMDIVER_ALLOWED_ROOTS", str(tmp_path))
    monkeypatch.setattr(path_sandbox, "STARTUP_CWD", str(tmp_path))
    get_settings.cache_clear()
    try:
        with TestClient(create_app()) as sandboxed:
            response = sandboxed.post("/api/pipeline/method-suggestion", json={
                "dump_paths": cohort, field_name: outside})
    finally:
        get_settings.cache_clear()
    assert response.status_code == 403, response.text
    assert path_sandbox.OUTSIDE_SANDBOX in response.text

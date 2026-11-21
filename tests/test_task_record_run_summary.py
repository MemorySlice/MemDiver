"""``TaskRecord.run_summary``: the persisted escalation verdict / emit refusal.

A reload sees only the persisted task record, so the slice of the ``done``
summary the run panel must repaint (verdict, refusal) rides on the record. The
field is optional and additive: an older record without it still loads, and a
record whose value is ``None`` serializes exactly as before.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from memdiver.api.config import get_settings
from memdiver.api.main import create_app
from memdiver.api.services.artifact_store import ArtifactStore
from memdiver.api.services.progress_bus import ProgressBus
from memdiver.api.services.task_manager import (
    TaskManager,
    TaskRecord,
    TaskStatus,
    get_task_manager,
)
from memdiver.app.pipeline.run_summary import record_summary

SUMMARY = {
    "escalation": {"verdict": "ABSENT", "hit_tier": None, "inconclusive_reason": None,
                   "assumptions": ["target process resident in all N captures"]},
    "emit": {"template": "proven",
             "refusal": {"code": "pipeline.emit.proven_needs_format_oracle", "message": "m"}},
}

#: A record exactly as written before ``run_summary`` existed.
LEGACY_RECORD = {
    "schema_version": 1, "task_id": "old", "kind": "pipeline", "status": "succeeded",
    "params": {}, "stages": [], "artifacts": [], "created_at": 1.0, "started_at": 1.0,
    "ended_at": 2.0, "error": None, "error_info": None,
}


# ----------------------------------------------------------------------------- record

def test_run_summary_round_trips():
    record = TaskRecord(task_id="t", kind="pipeline", run_summary=SUMMARY)
    restored = TaskRecord.from_dict(json.loads(json.dumps(record.to_dict())))
    assert restored.run_summary == SUMMARY
    assert restored.to_dict()["run_summary"] == SUMMARY


def test_a_record_without_the_field_still_loads_and_serializes_unchanged():
    restored = TaskRecord.from_dict(dict(LEGACY_RECORD))
    assert restored.run_summary is None
    assert restored.to_dict() == LEGACY_RECORD


def test_a_malformed_run_summary_loads_as_none():
    restored = TaskRecord.from_dict({**LEGACY_RECORD, "run_summary": "not a dict"})
    assert restored.run_summary is None and "run_summary" not in restored.to_dict()


def _manager(tmp_path: Path) -> TaskManager:
    return TaskManager(task_root=tmp_path / "tasks", artifact_store=ArtifactStore(
        tmp_path / "artifacts"), progress_bus=ProgressBus(), max_workers=1)


@pytest.mark.parametrize("result, expected", [
    ({"artifacts": [], "summary": {}, "record_summary": SUMMARY}, SUMMARY),
    ({"artifacts": [], "summary": {}}, None),   # every runner that hands back none
])
def test_on_success_persists_the_runner_record_summary(tmp_path, result, expected):
    mgr = _manager(tmp_path)
    with mgr._lock:  # noqa: SLF001 — what submit() installs
        mgr._records["t"] = TaskRecord(task_id="t", kind="pipeline",
                                       status=TaskStatus.RUNNING)
    mgr._on_success("t", result)  # noqa: SLF001
    assert mgr.get("t").run_summary == expected
    on_disk = json.loads((tmp_path / "tasks" / "t" / "record.json").read_text())
    assert on_disk.get("run_summary") == expected
    assert ("run_summary" in on_disk) is (expected is not None)


# ----------------------------------------------------------------------------- summary slice

def test_record_summary_keeps_no_key_bytes():
    escalation = {"verdict": "RECOVERED", "key_hex": "ab" * 32, "offset": 256,
                  "hit_tier": "default", "neighborhood_variance": [1.0] * 64,
                  "sweep": [{"phi": 1.0}], "phi_star": 4096.0}
    out = record_summary({"escalation": escalation, "hits_path": "/x/hits.json"})
    assert out == {"escalation": {"verdict": "RECOVERED", "offset": 256,
                                  "hit_tier": "default", "phi_star": 4096.0}}
    assert "ab" * 32 not in json.dumps(out)


@pytest.mark.parametrize("summary", [
    {},
    {"hits_path": "h", "plugin_path": "p"},
    {"emit": {"template": "proven", "proven": True, "plugin_path": "p"}},  # no refusal
    {"escalation": {"no": "verdict"}},
])
def test_record_summary_is_none_without_a_verdict_or_refusal(summary):
    assert record_summary(summary) is None


def test_record_summary_keeps_only_the_refusal_code_and_message():
    out = record_summary({"emit": {"template": "proven", "plugin_path": None, "refusal": {
        "code": "pipeline.emit.proven_synthesis_refused", "message": "m", "cause": "c"}}})
    assert out == {"emit": {"template": "proven", "refusal": {
        "code": "pipeline.emit.proven_synthesis_refused", "message": "m"}}}


# ----------------------------------------------------------------------------- HTTP / WS

@pytest.fixture
def client(tmp_path: Path, monkeypatch):
    for sub, env in [("oracles", "MEMDIVER_ORACLE_DIR"), ("tasks", "MEMDIVER_TASK_ROOT"),
                     ("uploads", "MEMDIVER_UPLOAD_DIR"), ("sessions", "MEMDIVER_SESSION_DIR")]:
        (tmp_path / sub).mkdir()
        monkeypatch.setenv(env, str(tmp_path / sub))
    monkeypatch.setenv("MEMDIVER_PIPELINE_MAX_WORKERS", "1")
    get_settings.cache_clear()
    with TestClient(create_app()) as c:
        yield c
    get_settings.cache_clear()


def _install(record: TaskRecord) -> None:
    mgr = get_task_manager()
    with mgr._lock:  # noqa: SLF001 — what load_from_disk installs
        mgr._records[record.task_id] = record


def test_task_endpoints_return_the_run_summary(client):
    _install(TaskRecord(task_id="with", kind="pipeline", status=TaskStatus.SUCCEEDED,
                        run_summary=SUMMARY))
    _install(TaskRecord(task_id="without", kind="pipeline", status=TaskStatus.SUCCEEDED))
    assert client.get("/api/tasks/with").json()["run_summary"] == SUMMARY
    assert client.get("/api/pipeline/runs/with").json()["run_summary"] == SUMMARY
    listed = {t["task_id"]: t for t in client.get("/api/tasks/").json()["tasks"]}
    assert listed["with"]["run_summary"] == SUMMARY
    assert "run_summary" not in listed["without"]
    assert "run_summary" not in client.get("/api/tasks/without").json()


def test_ws_terminal_frame_of_an_earlier_life_carries_the_run_summary(client):
    _install(TaskRecord(task_id="ended", kind="pipeline", status=TaskStatus.SUCCEEDED,
                        run_summary=SUMMARY))
    with client.websocket_connect("/ws/tasks/ended?since=0") as ws:
        frame = ws.receive_json()
    assert frame["type"] == "done" and frame["extra"] == SUMMARY

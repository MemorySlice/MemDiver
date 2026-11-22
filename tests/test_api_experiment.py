"""End-to-end tests for ``api.routers.experiment`` — the SPA experiment
runner's ``POST /api/experiment/run`` endpoint.

Uses the same TestClient(create_app()) pattern as
``tests/test_api_analysis.py`` / ``tests/test_api_pipeline.py`` so the
lifespan + TaskManager ProcessPool substrate is exercised here too.

The happy-path test deliberately submits a non-existent target: the
endpoint accepts it (the worker fails fast over the WebSocket per the
endpoint docstring), so submission still returns 200 with a task_id.
That keeps the test light — we never wait for the worker to finish.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from memdiver.api.config import get_settings
from memdiver.api.main import create_app


@pytest.fixture
def tmp_env(tmp_path: Path, monkeypatch):
    """Isolate oracle dir + task root into tmp_path so the test never
    touches the real ``~/.memdiver`` paths.

    Mirrors the fixture in ``tests/test_api_analysis.py``.
    """
    oracle_dir = tmp_path / "oracles"
    task_root = tmp_path / "tasks"
    oracle_dir.mkdir()
    task_root.mkdir()
    monkeypatch.setenv("MEMDIVER_ORACLE_DIR", str(oracle_dir))
    monkeypatch.setenv("MEMDIVER_TASK_ROOT", str(task_root))
    monkeypatch.setenv("MEMDIVER_TASK_QUOTA_BYTES", "10485760")  # 10 MiB
    monkeypatch.setenv("MEMDIVER_PIPELINE_MAX_WORKERS", "1")
    get_settings.cache_clear()
    yield tmp_path
    get_settings.cache_clear()


@pytest.fixture
def client(tmp_env):
    app = create_app()
    with TestClient(app) as c:
        yield c


# ------------------------------------------------------------------
# happy path
# ------------------------------------------------------------------


def test_experiment_happy_path(client, monkeypatch):
    """POST a minimal experiment request and confirm task_id + early status.

    We do not wait for completion: spawning a real target is heavy and
    the early contract we care about is "submit returns 200 with a
    task_id and a non-terminal status". The bad target makes the worker
    fail fast, which is the documented behaviour of the endpoint.
    """
    from memdiver.core.dump_driver import DumpOrchestrator, DumpToolInfo

    monkeypatch.setattr(DumpOrchestrator, "_detect_tools", staticmethod(
        lambda: [DumpToolInfo("lldb", True, "dump")],
    ))
    r = client.post(
        "/api/experiment/run",
        json={"target": "/nonexistent/target", "num_runs": 1, "tools": ["memslicer", "lldb"]},
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert isinstance(body["task_id"], str) and body["task_id"]
    assert body["status"] in {"pending", "running", "succeeded", "failed"}

    # Best-effort: cancel so we don't leave the worker holding the
    # single ProcessPool slot longer than necessary. Experiment, batch
    # and pipeline tasks share one TaskManager, so the read/cancel path
    # is the pipeline router's.
    client.delete(f"/api/pipeline/runs/{body['task_id']}")


# ------------------------------------------------------------------
# validation errors
# ------------------------------------------------------------------


def test_experiment_empty_target_400(client):
    """A blank/whitespace target hits the endpoint's pre-flight guard
    and returns 400 (not a Pydantic 422) — see experiment.py:82."""
    r = client.post("/api/experiment/run", json={"target": "   "})
    assert r.status_code == 400


def test_experiment_validation_missing_target(client):
    """``target`` is required, so omitting it must trigger 422."""
    r = client.post("/api/experiment/run", json={"num_runs": 1})
    assert r.status_code == 422


def test_experiment_validation_num_runs_too_low(client):
    """``num_runs`` below 1 must be rejected by Pydantic (ge=1)."""
    r = client.post(
        "/api/experiment/run",
        json={"target": "/x", "num_runs": 0},
    )
    assert r.status_code == 422


def test_experiment_validation_num_runs_too_high(client):
    """``num_runs`` above 200 must be rejected by Pydantic (le=200)."""
    r = client.post(
        "/api/experiment/run",
        json={"target": "/x", "num_runs": 201},
    )
    assert r.status_code == 422


@pytest.mark.parametrize(
    ("operation", "selection"),
    [("capture", {"tool": "memslicer"}), ("run", {"tools": ["memslicer"]})],
)
def test_missing_capture_extra(tmp_env, monkeypatch, operation, selection):
    from types import SimpleNamespace
    from memdiver.api.routers import experiment

    def unexpected_submit(**kwargs):
        pytest.fail("A missing backend must be reported before task submission")

    manager = SimpleNamespace(artifact_store=SimpleNamespace(root=tmp_env),
                              submit=unexpected_submit)
    monkeypatch.setattr(experiment, "_task_manager_or_503", lambda: manager)
    monkeypatch.setattr("memdiver.core.dump_driver.shutil.which", lambda _: None)
    response = TestClient(create_app()).post(
        f"/api/experiment/{operation}", json={"target": "1234", **selection},
    )
    assert response.status_code == 412, response.text
    assert response.json()["code"] == "capture.extra_required"
    assert "memdiver[capture]" in response.json()["error"]
    assert not (tmp_env / "captures").exists()


def _post_without_submission(tmp_env, monkeypatch, operation, selection):
    """POST to an experiment route whose task manager must never be reached."""
    from types import SimpleNamespace
    from memdiver.api.routers import experiment

    def unexpected_submit(**kwargs):
        pytest.fail("A capture-backend failure must be reported before task submission")

    manager = SimpleNamespace(artifact_store=SimpleNamespace(root=tmp_env),
                              submit=unexpected_submit)
    monkeypatch.setattr(experiment, "_task_manager_or_503", lambda: manager)
    return TestClient(create_app(), raise_server_exceptions=False).post(
        f"/api/experiment/{operation}", json={"target": "1234", **selection},
    )


def _assert_capture_extra_contract(response) -> None:
    assert response.status_code == 412, response.text
    body = response.json()
    assert body["code"] == "capture.extra_required"
    assert "memdiver[capture]" in body["error"]


_OPERATIONS = pytest.mark.parametrize(
    ("operation", "selection"),
    [("capture", {"tool": "fridump"}), ("run", {"tools": ["fridump"]})],
)


@_OPERATIONS
def test_backend_detection_failure_is_the_capture_extra_contract(
        tmp_env, monkeypatch, operation, selection):
    """A DumpOrchestrator whose construction raises is a 412 remedy, not a 500."""
    from memdiver.core.dump_driver import DumpOrchestrator

    def exploding_probe():
        raise RuntimeError("probe exploded")

    monkeypatch.setattr(DumpOrchestrator, "_detect_tools", staticmethod(exploding_probe))
    response = _post_without_submission(tmp_env, monkeypatch, operation, selection)
    _assert_capture_extra_contract(response)
    assert "RuntimeError: probe exploded" in response.json()["error"]


@_OPERATIONS
@pytest.mark.parametrize("import_error", [OSError, RuntimeError])
def test_broken_frida_import_is_the_capture_extra_contract(
        tmp_env, monkeypatch, operation, selection, import_error):
    """A frida native module that raises at import reads as 'backend unusable'."""
    import importlib

    real_import_module = importlib.import_module

    def import_module(name, *args, **kwargs):
        if name == "fridump":
            raise import_error("_frida native module failed to load")
        return real_import_module(name, *args, **kwargs)

    monkeypatch.setattr("memdiver.core.dump_driver.shutil.which", lambda _: None)
    monkeypatch.setattr(importlib, "import_module", import_module)
    response = _post_without_submission(tmp_env, monkeypatch, operation, selection)
    _assert_capture_extra_contract(response)


def test_experiment_submits_when_selected_lldb_is_available(tmp_env, monkeypatch):
    from types import SimpleNamespace
    from memdiver.api.routers import experiment
    from memdiver.core.dump_driver import DumpOrchestrator, DumpToolInfo

    monkeypatch.setattr(DumpOrchestrator, "_detect_tools", staticmethod(
        lambda: [DumpToolInfo("memslicer", False, "msl"), DumpToolInfo("lldb", True, "dump")],
    ))
    manager = SimpleNamespace(
        artifact_store=SimpleNamespace(root=tmp_env),
        submit=lambda **_: SimpleNamespace(task_id="example", status=SimpleNamespace(value="pending")),
    )
    monkeypatch.setattr(experiment, "_task_manager_or_503", lambda: manager)
    response = TestClient(create_app()).post(
        "/api/experiment/run", json={"target": "/target", "tools": ["memslicer", "lldb"]},
    )
    assert response.status_code == 200, response.text
    assert response.json() == {"task_id": "example", "status": "pending"}

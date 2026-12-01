"""REST parity for ``synthesize_vol3_plugin(prove_paths=...)`` (MCP + CLI ``--prove-path``).

``POST /api/vol3/synthesize`` forwards ``prove_paths`` (resolved, read-sandboxed like
every other path field), runs it as a background job, and refuses a held-out capture
outside the read roots with ``path.outside_sandbox`` (HTTP 403).
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from memdiver.api.config import get_settings
from memdiver.core import path_sandbox

BAD = "/definitely/not/admitted/held.msl"
KIND = "gocryptfs"


def test_prove_paths_is_a_read_path_key():
    assert "prove_paths" in path_sandbox.READ_PATH_KEYS


def test_rest_forwards_prove_paths_and_runs_them_as_a_job(tmp_path):
    from memdiver.api.routers import vol3 as router

    held = tmp_path / "held.msl"
    req = router.SynthesizeRequest(dump_paths=["a.msl"], name="n", oracle_kind=KIND,
                                   secret_hex="00" * 32, prove_paths=[str(held)])
    assert router._synth_kwargs(req)["prove_paths"] == [str(held.resolve())]
    assert router._is_synth_job(req) is True


def test_rest_without_prove_paths_forwards_none():
    from memdiver.api.routers import vol3 as router

    plain = router.SynthesizeRequest(dump_paths=["a"], name="n", oracle_kind=KIND)
    assert router._synth_kwargs(plain)["prove_paths"] is None
    assert router._is_synth_job(plain) is False


@pytest.fixture()
def sandboxed(tmp_path, monkeypatch):
    ok, home = tmp_path / "ok", tmp_path / "home"
    for directory in (ok, home / "sessions"):
        directory.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("MEMDIVER_ALLOWED_ROOTS", str(ok))
    monkeypatch.setenv("MEMDIVER_SESSION_DIR", str(home / "sessions"))
    monkeypatch.setattr(path_sandbox, "STARTUP_CWD", str(ok))
    monkeypatch.setattr("memdiver.core.constants.memdiver_home", lambda: home)
    get_settings.cache_clear()
    yield ok
    get_settings.cache_clear()


def test_rest_refuses_a_held_out_capture_outside_the_sandbox(sandboxed: Path):
    from memdiver.api.main import create_app

    body = {"dump_paths": [str(sandboxed / "a.msl")], "name": "n", "oracle_kind": KIND,
            "secret_hex": "00" * 32, "prove_paths": [BAD]}
    with TestClient(create_app()) as client:
        response = client.post("/api/vol3/synthesize", json=body)
    assert response.status_code == 403, response.text
    blob = json.dumps(response.json())
    assert path_sandbox.OUTSIDE_SANDBOX in blob and BAD in blob

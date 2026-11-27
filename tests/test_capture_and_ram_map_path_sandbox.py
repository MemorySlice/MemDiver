"""Sandbox-ON: capture-folder and RAM-map path fields are read-confined.

Pins the fields registered in ``core.path_sandbox.READ_PATH_KEYS`` for the
capture-folder workspace and the RAM-map compare/finding routes: a path
outside the read roots is refused with ``path.outside_sandbox`` (HTTP 403).
"""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from memdiver.api.config import get_settings
from memdiver.core import path_sandbox

BAD = "/definitely/not/admitted/x.mdview"


@pytest.fixture()
def env(tmp_path, monkeypatch):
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


@pytest.fixture()
def client(env):
    from memdiver.api.main import create_app
    with TestClient(create_app()) as test_client:
        yield test_client


def _assert_denied(response) -> None:
    assert response.status_code == 403, response.text
    blob = json.dumps(response.json())
    assert path_sandbox.OUTSIDE_SANDBOX in blob and BAD in blob


@pytest.mark.parametrize("key", ["after_view_path", "before_view_path", "source_view_path",
                                 "captures", "profile_path", "extraction_path"])
def test_fields_are_read_path_keys(key):
    assert key in path_sandbox.READ_PATH_KEYS


@pytest.mark.parametrize("field", ["after_view_path", "before_view_path"])
def test_ram_map_compare_refuses_outside_view(client, env, field):
    body = {"view_path": str(env / "a.mdview"), "after_view_path": str(env / "b.mdview"),
            "mode": "virtual", "before_address": "0x1000", "after_address": "0x1000",
            "length": 16, "confirmed_alignment": True, field: BAD}
    _assert_denied(client.post("/api/image/ram-map/compare", json=body))


def test_ram_map_findings_refuses_outside_source_view(client, env):
    body = {"view_path": str(env / "a.mdview"), "source_view_path": BAD,
            "findings": [{"address": "0x1000", "length": 16}]}
    _assert_denied(client.post("/api/image/ram-map/findings", json=body))


def test_ram_map_finding_query_refuses_outside_source_view(client, env):
    params = {"view_path": str(env / "a.mdview"), "source_view_path": BAD,
              "address": "0x1000", "length": 16}
    _assert_denied(client.get("/api/image/ram-map/finding", params=params))


def test_extract_folder_refuses_outside_capture(client, env):
    body = {"path": str(env), "captures": [str(env / "a.lime"), BAD], "isf": str(env / "k.json"),
            "process_name": "sshd", "binary_path": "/usr/sbin/sshd"}
    _assert_denied(client.post("/api/image/extract-folder", json=body))


def _capture_folder(env, **over):
    entry = {"path": str(env / "a.lime"), "size": 0}
    entry.update(over.pop("entry", {}))
    folder = {"path": str(env), "kind": "memory-images", "captures": [entry]}
    folder.update(over)
    return {"session_name": "s1", "capture_folder": folder}


@pytest.mark.parametrize("over", [
    {"profile_path": BAD}, {"path": BAD},
    {"entry": {"path": BAD}}, {"entry": {"view_path": BAD}}, {"entry": {"extraction_path": BAD}},
])
def test_session_capture_folder_paths_refused(client, env, over):
    _assert_denied(client.post("/api/sessions/", json=_capture_folder(env, **over)))


def test_session_capture_folder_inside_roots_saved(client, env):
    payload = _capture_folder(env, profile_path=str(env / "k.json"),
                              executable_path="/usr/sbin/sshd",
                              entry={"extraction_path": str(env / "p.msl")})
    assert client.post("/api/sessions/", json=payload).status_code == 200

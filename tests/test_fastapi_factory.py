"""Check that every MemDiver FastAPI app runs with native telemetry turned off.

fastapi >= 0.142.0 ships OpenTelemetry request telemetry that is ON by default.
It would send dump paths and query strings to the host's telemetry pipeline,
and with fastapi 0.165.1 + opentelemetry-api 1.46.0 it crashes every request.
``api/fastapi_factory.new_fastapi`` turns it off; these tests hold that line on
any fastapi version and keep bare ``FastAPI(...)`` construction out of the repo.
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from memdiver.api import fastapi_factory
from memdiver.api.config import get_settings
from memdiver.api.fastapi_factory import new_fastapi
from memdiver.api.main import create_app

REPO_ROOT = Path(__file__).resolve().parents[1]

#: Directory names never scanned: generated, vendored, or virtualenv trees.
_SKIPPED_DIR_NAMES = frozenset(
    {"build", "env", "node_modules", "frontend", "dist", "__pycache__", "venv", ".venv"}
)

#: Files allowed to build FastAPI directly: the factory and this test.
_ALLOWED_FILES = frozenset({REPO_ROOT / "api" / "fastapi_factory.py", Path(__file__).resolve()})

_BARE_CONSTRUCTION = re.compile(r"\bFastAPI\(")


class _RecordingFastAPI:
    """Stand-in for ``FastAPI`` that records the keyword arguments it got."""

    def __init__(self, **kwargs: Any) -> None:
        self.kwargs = kwargs


@pytest.fixture
def recording_factory(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make ``new_fastapi`` build a ``_RecordingFastAPI`` instead of a real app."""
    monkeypatch.setattr(fastapi_factory, "FastAPI", _RecordingFastAPI)


def _pretend_native_telemetry(monkeypatch: pytest.MonkeyPatch, supported: bool) -> None:
    """Make the factory believe the installed FastAPI has (or lacks) telemetry."""
    monkeypatch.setattr(fastapi_factory, "_supports_native_telemetry", lambda: supported)


@pytest.fixture
def refuse_native_telemetry(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail any request that enters FastAPI's native telemetry middleware."""
    asgi = pytest.importorskip("fastapi.telemetry._asgi")

    async def _refuse(self: Any, *args: Any, **kwargs: Any) -> None:
        raise AssertionError("MemDiver requests must bypass FastAPI native telemetry")

    monkeypatch.setattr(asgi.NativeTelemetry, "__call__", _refuse)


@pytest.fixture
def isolated_settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Keep the app's task and oracle stores inside ``tmp_path``."""
    for name, sub in (("MEMDIVER_ORACLE_DIR", "oracles"), ("MEMDIVER_TASK_ROOT", "tasks")):
        (tmp_path / sub).mkdir()
        monkeypatch.setenv(name, str(tmp_path / sub))
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.mark.usefixtures("refuse_native_telemetry", "isolated_settings")
def test_requests_never_enter_native_telemetry() -> None:
    """The real app and a bare factory app both answer without telemetry."""
    with TestClient(create_app()) as client:
        assert client.get("/api/notebook/status").status_code == 200

    bare = new_fastapi()
    bare.add_api_route("/ping", lambda: {"ok": True})
    with TestClient(bare) as client:
        assert client.get("/ping").json() == {"ok": True}


@pytest.mark.usefixtures("recording_factory")
def test_new_fastapi_turns_every_signal_off_when_supported(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A telemetry-aware FastAPI gets a config with every signal off."""
    _pretend_native_telemetry(monkeypatch, supported=True)

    app = new_fastapi(title="MemDiver")

    assert app.kwargs["title"] == "MemDiver"
    assert app.kwargs["telemetry"] == {
        "tracing": False,
        "metrics": False,
        "logs": False,
        "auto_configure": False,
    }


@pytest.mark.usefixtures("recording_factory")
def test_new_fastapi_hands_out_a_copy_of_the_off_config(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Mutating one app's telemetry config never changes the next app's."""
    _pretend_native_telemetry(monkeypatch, supported=True)

    app = new_fastapi()
    app.kwargs["telemetry"]["tracing"] = True

    assert app.kwargs["telemetry"] is not fastapi_factory._TELEMETRY_OFF
    assert fastapi_factory._TELEMETRY_OFF["tracing"] is False
    assert new_fastapi().kwargs["telemetry"]["tracing"] is False


@pytest.mark.usefixtures("recording_factory")
def test_new_fastapi_keeps_a_caller_supplied_telemetry_config(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An explicit ``telemetry`` argument wins over the off default."""
    _pretend_native_telemetry(monkeypatch, supported=True)
    custom = {"tracing": True}

    app = new_fastapi(telemetry=custom)

    assert app.kwargs["telemetry"] is custom
    assert custom == {"tracing": True}


@pytest.mark.usefixtures("recording_factory")
def test_new_fastapi_passes_no_telemetry_kwarg_on_old_fastapi(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A FastAPI without native telemetry never sees a ``telemetry`` argument."""
    _pretend_native_telemetry(monkeypatch, supported=False)

    app = new_fastapi(title="MemDiver")

    assert app.kwargs == {"title": "MemDiver"}


def test_installed_fastapi_takes_the_factory_kwargs_as_parameters() -> None:
    """The probe matches the installed FastAPI.

    A FastAPI without ``**extra`` raises ``TypeError`` on an unknown argument.
    One with ``**extra`` silently stores it in ``app.extra`` instead.
    """
    app = new_fastapi(title="MemDiver")

    assert app.title == "MemDiver"
    assert "telemetry" not in getattr(app, "extra", {})


def _is_skipped_dir(parent: Path, name: str) -> bool:
    """Return True for directories the bare-construction scan never enters."""
    return (
        name in _SKIPPED_DIR_NAMES
        or name.startswith(".")
        or name.endswith(".egg-info")
        or (parent / name / "pyvenv.cfg").is_file()
    )


def _repo_python_files() -> Iterator[Path]:
    """Yield every ``.py`` file in the repo outside the skipped directories."""
    for dirpath, dirnames, filenames in os.walk(REPO_ROOT):
        parent = Path(dirpath)
        dirnames[:] = [name for name in dirnames if not _is_skipped_dir(parent, name)]
        yield from (parent / name for name in filenames if name.endswith(".py"))


def _bare_constructions(path: Path) -> list[str]:
    """Return ``path:line`` for each bare ``FastAPI(`` in *path*."""
    text = path.read_text(encoding="utf-8", errors="replace")
    relative = path.relative_to(REPO_ROOT)
    return [
        f"{relative}:{number}"
        for number, line in enumerate(text.splitlines(), start=1)
        if _BARE_CONSTRUCTION.search(line)
    ]


def test_no_bare_fastapi_construction_outside_the_factory() -> None:
    """Every FastAPI app must come from ``new_fastapi()`` (telemetry off)."""
    offenders = [
        hit
        for path in _repo_python_files()
        if path not in _ALLOWED_FILES
        for hit in _bare_constructions(path)
    ]

    assert not offenders, (
        "Build FastAPI apps with memdiver.api.fastapi_factory.new_fastapi(), "
        f"not FastAPI(...): {offenders}"
    )

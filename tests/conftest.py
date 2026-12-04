"""Pytest fixtures and hooks shared across the test suite.

- Ensures REPO_ROOT is importable so test files don't need their own
  `sys.path.insert(...)` hacks.
- Registers the `--dataset-root` pytest CLI option.
- Exposes `dataset_root` and `aes_sample_binary` session fixtures.
- Registers the `requires_dataset` marker for tests that need the
  private mempdumps directory.
- Registers the `requires_vol3` marker for tests that need a real Volatility3
  launcher, and reports which one resolved.
"""
from __future__ import annotations

import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest
from hypothesis import settings

# Hypothesis profile for the parser fuzz suite. deadline (ms) catches hangs;
# max_examples keeps the file-I/O-backed fuzz tests fast. derandomize=True gives
# a fixed per-test seed so the committed suite is DETERMINISTIC in CI — it locks
# in the currently-hardened parser boundaries as a regression guard rather than a
# flaky continuous fuzzer (which would intermittently re-discover any future
# un-hardened boundary and red the build). Registered/loaded at import time so it
# applies to the whole session.
settings.register_profile(
    "memdiver", max_examples=75, deadline=1500, derandomize=True
)
settings.load_profile("memdiver")

# Starlette's TestClient sends ``Host: testserver``. The always-on Host
# allow-list (api/security.HostAllowListMiddleware) would refuse it, so the
# suite admits that one name -- test-only, via the same env knob an operator
# uses. setdefault: a developer's own MEMDIVER_ALLOWED_HOSTS still wins.
import os as _os

_os.environ.setdefault("MEMDIVER_ALLOWED_HOSTS", "testserver")

_HERE = Path(__file__).resolve().parent
_REPO_ROOT = _HERE.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from tests._paths import REPO_ROOT, SKIP_REASON, dataset_source_summary
from tests._paths import dataset_root as _resolve_dataset_root
from tests._paths import _set_cli_override

# ---------------------------------------------------------------------------
# Live backend for end-to-end tests
# ---------------------------------------------------------------------------

_BACKEND_HOST = "127.0.0.1"
_BACKEND_PORT = 8080
_BACKEND_BASE_URL = f"http://{_BACKEND_HOST}:{_BACKEND_PORT}"
_BACKEND_HEALTH_URL = f"{_BACKEND_BASE_URL}/api/notebook/status"


def _backend_listening(host: str = _BACKEND_HOST, port: int = _BACKEND_PORT) -> bool:
    """Return True if something is already accepting connections on host:port."""
    try:
        with socket.create_connection((host, port), timeout=0.5):
            return True
    except OSError:
        return False


def _probe_backend(url: str) -> str | None:
    """Return None when ``url`` answers successfully, else a short reason.

    ``HTTPError`` subclasses ``URLError``, so it is caught first: a server that
    is up but answering 500 must report that status and its body, not read
    as "not started yet".
    """
    try:
        with urllib.request.urlopen(url, timeout=2):
            return None
    except urllib.error.HTTPError as exc:
        body = exc.read(500).decode(errors="replace")
        return f"HTTP {exc.code}: {body}"
    except (urllib.error.URLError, OSError) as exc:
        return str(exc)


def _log_tail(path: Path, lines: int = 40) -> str:
    """Return the last ``lines`` lines of the log at ``path`` ('' if unreadable)."""
    try:
        text = path.read_text(errors="replace")
    except OSError:
        return ""
    return "\n".join(text.splitlines()[-lines:])


def _wait_for_backend(proc: subprocess.Popen, log_path: Path) -> None:
    """Poll the health URL for ~15s; raise with the server log tail on failure."""
    last_probe = "no probe made"
    for _ in range(30):  # up to ~15s (30 * 0.5s)
        if proc.poll() is not None:
            raise RuntimeError(
                f"uvicorn exited early (code {proc.returncode}):\n"
                f"{_log_tail(log_path)}"
            )
        last_probe = _probe_backend(_BACKEND_HEALTH_URL)
        if last_probe is None:
            return
        time.sleep(0.5)
    proc.kill()
    proc.wait(timeout=5)
    raise RuntimeError(
        f"MemDiver backend not healthy within 15 seconds at {_BACKEND_BASE_URL}; "
        f"last probe: {last_probe}\n--- server log tail ---\n{_log_tail(log_path)}"
    )


def _stop_backend(proc: subprocess.Popen) -> None:
    """Terminate a backend this fixture started, escalating to kill."""
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)


@pytest.fixture(scope="session")
def live_backend(tmp_path_factory) -> str:
    """Guarantee a reachable MemDiver backend at 127.0.0.1:8080 for e2e tests.

    Behaviour:
    - If a backend is *already* listening (e.g. a developer started one
      manually), reuse it and leave it running on teardown.
    - Otherwise spawn uvicorn via the FastAPI app factory, poll
      ``/api/notebook/status`` until healthy (~15s), yield, then terminate
      the process we started. Its stdout+stderr go to a session temp log
      file (a never-drained PIPE can stall a chatty server); a failure to
      come up reports the last probe result and that log's tail.

    Session-scoped and only instantiated when an e2e test requests it, so
    non-e2e runs never bind port 8080.
    """
    if _backend_listening():
        # Externally managed server: reuse without owning its lifecycle.
        yield _BACKEND_BASE_URL
        return

    log_path = tmp_path_factory.mktemp("live_backend") / "uvicorn.log"
    log_file = log_path.open("wb")
    proc = subprocess.Popen(
        [
            sys.executable, "-m", "uvicorn",
            "memdiver.api.main:create_app", "--factory",
            "--host", _BACKEND_HOST, "--port", str(_BACKEND_PORT),
        ],
        cwd=str(REPO_ROOT),
        # Unbuffered so a killed server's last lines still reach the log.
        env={**os.environ, "PYTHONUNBUFFERED": "1"},
        stdout=log_file,
        stderr=subprocess.STDOUT,
    )
    try:
        _wait_for_backend(proc, log_path)
        yield _BACKEND_BASE_URL
    finally:
        # Only tear down a server this fixture itself started.
        _stop_backend(proc)
        log_file.close()


#: Named so the skip line tells the reader how to turn the proof ON, rather
#: than only that it was off.
VOL3_SKIP_REASON: str = (
    "No Volatility3 launcher found. Set MEMDIVER_VOL3_BIN=/path/to/vol.py "
    "(plus MEMDIVER_VOL3_PYTHON for a checkout with its own venv), or put "
    "vol/vol.py on PATH, or `pip install \"memdiver[vol]\"`."
)


def _vol3_launcher():
    """Resolve a Volatility3 launcher, or ``None``. Never raises."""
    try:
        from memdiver.engine.vol3_subproc import find_vol3_launcher

        return find_vol3_launcher()
    except Exception:  # pragma: no cover - defensive; collection must not break
        return None


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption(
        "--dataset-root",
        action="store",
        default=None,
        help="Override the private mempdumps dataset path for real-dump tests.",
    )


def pytest_report_header(config: pytest.Config) -> str:
    """Print, uncaptured and on every run, WHICH tree the suite resolved.

    ``dataset_file()`` silently prefers the real corpus over the synthetic
    fixtures, so two machines can run the same test ids against materially
    different bytes. This one line makes that visible in every local run and
    every CI log without anyone having to opt into ``-s``. It answers from
    ``dataset_root()`` only, so printing it never materialises the synthetic
    dataset.
    """
    return (
        f"memdiver dataset: {dataset_source_summary()}\n"
        f"memdiver vol3 launcher: {_vol3_launcher_summary()}"
    )


def _vol3_launcher_summary() -> str:
    """Name the Volatility launcher resolved for tests with the requires_vol3 marker."""
    try:
        from memdiver.engine.vol3_subproc import launcher_report

        return launcher_report()
    except Exception as exc:  # pragma: no cover - defensive; header must never fail
        return f"unavailable ({exc.__class__.__name__}: {exc})"


def pytest_configure(config: pytest.Config) -> None:
    _set_cli_override(config.getoption("--dataset-root"))
    config.addinivalue_line(
        "markers",
        "requires_dataset: mark test as requiring the private mempdumps dataset "
        "(resolved by tests/_paths.py::dataset_root, which now falls back to the "
        "local TLS corpus via tls_dumps_dir(); see `make test-corpus`)",
    )
    config.addinivalue_line(
        "markers",
        "requires_vol3: mark test as requiring a real Volatility3 launcher "
        "(MEMDIVER_VOL3_BIN, or vol/vol.py on PATH; a .py launcher also honours "
        "MEMDIVER_VOL3_PYTHON). A CONDITIONAL gate, not `slow` -- see the marker "
        "comment in pyproject.toml",
    )
    # Ensure the synthetic fixture dataset exists before collection.
    # generate_dataset() is idempotent — returns immediately if the
    # dataset dir is already populated. Keeps gitignored fixtures
    # re-materialisable on fresh clones and CI runners.
    from tests.fixtures.generate_fixtures import generate_dataset
    generate_dataset()


def pytest_collection_modifyitems(
    config: pytest.Config, items: list[pytest.Item]
) -> None:
    """Skip tests that require an unavailable dataset or Volatility launcher.

    The dataset gate uses the same resolver as the dataset fixture.
    """
    if _resolve_dataset_root() is None:
        skip_dataset = pytest.mark.skip(reason=SKIP_REASON)
        for item in items:
            if "requires_dataset" in item.keywords:
                item.add_marker(skip_dataset)

    if _vol3_launcher() is None:
        skip_vol3 = pytest.mark.skip(reason=VOL3_SKIP_REASON)
        for item in items:
            if "requires_vol3" in item.keywords:
                item.add_marker(skip_vol3)


@pytest.fixture(scope="session")
def dataset_root() -> Path:
    """Session fixture returning the resolved dataset root, or skipping."""
    resolved = _resolve_dataset_root()
    if resolved is None:
        pytest.skip(SKIP_REASON)
    return resolved


@pytest.fixture(scope="session")
def aes_sample_binary() -> Path:
    """Lazily build and return the compiled aes_sample binary.

    First use compiles via build_aes_sample.sh; subsequent uses reuse
    the cached binary (mtime-checked against aes_sample.c).
    Skips cleanly if no C compiler is available.
    """
    from tests.fixtures._aes_sample_builder import ensure_built

    path = ensure_built()
    if path is None:
        pytest.skip("C compiler (cc) not available to build aes_sample")
    return path


@pytest.fixture(autouse=True)
def _isolate_user_structures(tmp_path_factory, monkeypatch):
    """Give each test an empty user-structures directory.

    Reset the shared library around each test. A test can populate
    the temporary directory to exercise user structure loading.
    """
    from memdiver.core import structure_library, structure_loader

    empty = tmp_path_factory.mktemp("empty_user_structures")
    monkeypatch.setattr(structure_loader, "DEFAULT_USER_DIR", empty, raising=True)
    structure_library._library = None
    yield
    structure_library._library = None


@pytest.fixture(autouse=True)
def _fresh_method_probe_cache():
    """Start every test without memoized pipeline-method dump probes.

    A test may monkeypatch a probe's detector over a module-scoped fixture
    dump; a probe memoized by an earlier test would hide the patch.
    """
    from memdiver.app.pipeline_method import clear_probe_cache

    clear_probe_cache()
    yield


@pytest.fixture(autouse=True)
def _fresh_settings_cache():
    """Start and end every test with an empty ``get_settings()`` cache.

    ``api/config.get_settings`` is an ``lru_cache`` singleton. A test that sets
    ``MEMDIVER_ALLOWED_ROOTS`` and builds the app caches sandbox-ON settings;
    if it raises before its own ``cache_clear()``, monkeypatch restores the
    env var but not the cache, so every later test on that worker sees a
    stale read sandbox (``path.outside_sandbox`` errors far from the cause).
    """
    from memdiver.api.config import get_settings

    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture(autouse=True)
def _sandbox_without_implicit_temp_root(monkeypatch):
    """Keep the opt-in read sandbox's implicit system-temp root out of tests.

    With ``MEMDIVER_ALLOWED_ROOTS`` set the sandbox also admits the system temp
    dir; every test's ``tmp_path`` lives there, which would make a "path outside
    the sandbox" fixture inside ``tmp_path`` admitted. Tests of the temp-root
    behaviour itself restore ``path_sandbox.temp_roots`` (see
    tests/test_path_sandbox_and_messages.py).
    """
    from memdiver.core import path_sandbox

    monkeypatch.setattr(path_sandbox, "temp_roots", lambda: [])
    yield


@pytest.fixture(scope="session", autouse=True)
def require_configured_liboqs():
    expected = os.environ.get("MEMDIVER_TEST_LIBOQS_VERSION")
    if expected is None:
        return
    from memdiver.msl.crypto import kem_is_available, kem_unavailable_hint
    from memdiver.msl.enums import KeyEncap

    for mech in (KeyEncap.ML_KEM_768, KeyEncap.ML_KEM_1024, KeyEncap.X25519_ML_KEM_768):
        if not kem_is_available(mech):
            pytest.fail(f"{mech.name}: {kem_unavailable_hint(mech)}")
    import oqs
    assert oqs.oqs_version() == expected


@pytest.fixture
def mlkem_capture(tmp_path):
    """Build a real encrypted capture before replacing the provider in adapter tests."""
    from memdiver.msl import crypto
    from memdiver.msl.enums import KeyEncap
    from memdiver.msl.writer import MslEncryptionConfig, MslWriter

    mech = KeyEncap.ML_KEM_768
    if not crypto.kem_is_available(mech):
        pytest.skip("native ML-KEM-768 unavailable")
    public, private = crypto.kem_generate_keypair(mech)
    path = tmp_path / "mlkem.msl"
    writer = MslWriter(path, pid=7, encryption=MslEncryptionConfig(
        key_encap=mech, recipient_public=public))
    writer.add_memory_region(0x1000, b"\xab" * 4096)
    writer.add_end_of_capture()
    writer.write()
    key_path = tmp_path / "private.key"
    key_path.write_bytes(private)
    return path, key_path


@pytest.fixture
def disable_mlkem768(monkeypatch):
    from types import SimpleNamespace

    def disable():
        monkeypatch.setitem(sys.modules, "oqs", SimpleNamespace(
            oqs_version=lambda: "0.16.0",
            get_enabled_kem_mechanisms=lambda: ("ML-KEM-1024",),
        ))

    return disable

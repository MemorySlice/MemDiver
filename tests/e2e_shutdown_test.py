"""Check server cleanup after SIGINT and SIGKILL.

Start the real console entry point to exercise the CLI, server
lifespan, and worker teardown together. Check for semaphore leaks
after SIGINT and for an orphaned manager after SIGKILL. The tests
run with the ``e2e`` marker and need no browser.
"""

from __future__ import annotations

import os
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from tests._paths import REPO_ROOT
from tests._pymp import assert_no_new_pymp_dirs, pymp_dirs

pytestmark = pytest.mark.e2e

# Generous: a healthy shutdown is ~1s, and uvicorn's graceful window is 10s.
# Anything approaching this means the hang is back.
SHUTDOWN_DEADLINE_S = 40.0


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _start_server(tmp_path: Path, port: int) -> subprocess.Popen:
    """Launch the real ``memdiver web`` entry point and wait until it answers."""
    env = {
        **os.environ,
        "MEMDIVER_TASK_ROOT": str(tmp_path / "tasks"),
        "MEMDIVER_PORT": str(port),
        "PYTHONUNBUFFERED": "1",
    }
    proc = subprocess.Popen(
        [sys.executable, "-m", "memdiver.cli", "web", "--port", str(port)],
        cwd=str(REPO_ROOT), env=env,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    for _ in range(60):
        if proc.poll() is not None:
            raise RuntimeError(f"server exited early: {proc.communicate()[1]}")
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=2):
                return proc
        except (urllib.error.URLError, OSError):
            time.sleep(0.5)
    proc.kill()
    raise RuntimeError("server never became healthy")


def _kill_leftovers(proc: subprocess.Popen) -> None:
    if proc.poll() is None:
        proc.kill()
        proc.wait(timeout=10)


def test_sigint_shuts_down_without_leaking_semaphores(tmp_path: Path):
    """Check that SIGINT shuts down the server within the deadline.

    Check stderr for semaphore leak reports and verify that no new
    multiprocessing temporary directories remain.
    """
    before = pymp_dirs()
    proc = _start_server(tmp_path, _free_port())
    try:
        proc.send_signal(signal.SIGINT)
        started = time.monotonic()
        try:
            _, stderr = proc.communicate(timeout=SHUTDOWN_DEADLINE_S)
        except subprocess.TimeoutExpired:
            pytest.fail(
                "server did not exit within "
                f"{SHUTDOWN_DEADLINE_S}s of SIGINT -- the shutdown hang is back"
            )
        assert time.monotonic() - started < SHUTDOWN_DEADLINE_S
        assert "leaked semaphore" not in stderr, stderr[-3000:]
    finally:
        _kill_leftovers(proc)

    # The Manager process must be gone with its temp dir, not orphaned.
    assert_no_new_pymp_dirs(before)


def test_sigkill_leaves_no_orphaned_manager(tmp_path: Path):
    """Check that the manager exits after the server process receives SIGKILL.

    Exercise the parent-death watchdog through the server entry point.
    """
    before = pymp_dirs()
    proc = _start_server(tmp_path, _free_port())
    try:
        spawned = pymp_dirs() - before
        assert spawned, "expected the server to start a Manager with a temp dir"

        proc.kill()  # SIGKILL: no handler in the parent can run
        proc.wait(timeout=10)

        # An orphaned Manager surviving SIGKILL of its parent is the whole
        # point of the watchdog; it shows up here as a dir that never goes.
        assert_no_new_pymp_dirs(before)
    finally:
        _kill_leftovers(proc)

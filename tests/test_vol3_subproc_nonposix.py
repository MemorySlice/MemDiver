"""``run_cancellable`` on a host WITHOUT POSIX process groups (Windows).

The POSIX path starts every vol under a lifeline watchdog in its own session
(``pass_fds``, ``start_new_session``, ``os.killpg``, ``select`` on a pipe). None
of that exists on Windows: CPython refuses ``pass_fds`` there, so before the
plain path existed every vol3 verify/exec/synth -- and ``probe_version`` --
failed on a Windows host. These tests emulate such a host on macOS/Linux: the
``_has_process_groups`` seam answers ``False`` (as it does for ``os.name ==
"nt"``), ``os.killpg`` is gone, and ``Popen`` refuses the POSIX-only keywords
exactly as CPython's Windows ``_execute_child`` does. Real
``python -c`` children are run for success, timeout and cancel.
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from memdiver.engine import vol3_subproc
from memdiver.engine.progress import Cancelled

_REAL_POPEN = subprocess.Popen


class _WindowsLikePopen(_REAL_POPEN):  # type: ignore[misc, valid-type]
    def __init__(self, *args, **kwargs):
        assert not kwargs.get("pass_fds"), "pass_fds not supported on Windows."
        assert not kwargs.get("start_new_session"), "no sessions on Windows"
        super().__init__(*args, **kwargs)


@pytest.fixture
def windows_like(monkeypatch):
    # ``os.name`` itself is only patched inside the seam test: pytest's own
    # failure reporting breaks while it reads "nt" on a POSIX host.
    monkeypatch.setattr(vol3_subproc, "_has_process_groups", lambda: False)
    monkeypatch.delattr(os, "killpg")
    monkeypatch.setattr(subprocess, "Popen", _WindowsLikePopen)


def _gone(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    return False


def _wait_for_pid(path: Path) -> int:
    for _ in range(200):
        if path.exists() and path.read_text().strip():
            return int(path.read_text())
        time.sleep(0.05)
    raise AssertionError("child never wrote its pid")


def _sleeper(pid_file: Path):
    return (sys.executable, "-c",
            f"import os,time; open({str(pid_file)!r},'w').write(str(os.getpid())); time.sleep(60)")


def test_plain_path_is_chosen_only_without_process_groups(monkeypatch):
    with monkeypatch.context() as patch:
        patch.setattr(os, "name", "nt")
        on_windows = vol3_subproc._has_process_groups()
    with monkeypatch.context() as patch:
        patch.delattr(os, "killpg")
        without_killpg = vol3_subproc._has_process_groups()
    assert (on_windows, without_killpg) == (False, False)


def test_posix_host_keeps_the_group_path():
    assert vol3_subproc._has_process_groups() is (os.name == "posix")


def test_success_returns_the_completed_process(windows_like, tmp_path):
    done = vol3_subproc.run_cancellable(
        (sys.executable, "-c", "import sys; print('out'); sys.stderr.write('err'); sys.exit(3)"),
        tmp_path, timeout=30, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    assert (done.returncode, done.stdout.strip(), done.stderr) == (3, "out", "err")


def test_success_into_spool_files_as_run_vol_uses(windows_like, tmp_path):
    import tempfile
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        done = vol3_subproc.run_cancellable(
            (sys.executable, "-c", "print('[{\"a\": 1}]')"), tmp_path, timeout=30,
            stdout=out, stderr=err, env={**os.environ, "X": "1"})
        assert done.returncode == 0
        assert vol3_subproc.read_spooled(out, 1024, tail=False).strip() == '[{"a": 1}]'


def test_timeout_stops_the_child(windows_like, tmp_path):
    pid_file = tmp_path / "pid"
    with pytest.raises(subprocess.TimeoutExpired):
        vol3_subproc.run_cancellable(_sleeper(pid_file), tmp_path, timeout=1.5,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    assert _gone(_wait_for_pid(pid_file))


def test_cancel_stops_the_child_within_a_poll(windows_like, tmp_path):
    pid_file = tmp_path / "pid"
    started = time.monotonic()
    with pytest.raises(Cancelled):
        vol3_subproc.run_cancellable(
            _sleeper(pid_file), tmp_path, timeout=60,
            cancel=lambda: pid_file.exists() and bool(pid_file.read_text().strip()),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    assert time.monotonic() - started < 10
    assert _gone(_wait_for_pid(pid_file))


def test_kill_plain_escalates_when_terminate_is_ignored(tmp_path):
    proc = _REAL_POPEN((sys.executable, "-c",
                        "import signal,sys,time; signal.signal(signal.SIGTERM, signal.SIG_IGN);"
                        "sys.stdout.write('r'); sys.stdout.flush(); time.sleep(60)"),
                       stdout=subprocess.PIPE)
    assert proc.stdout.read(1) == b"r"  # the handler is installed
    vol3_subproc._kill_plain(proc)
    assert proc.returncode is not None and proc.returncode < 0
    proc.stdout.close()


def test_probe_version_works_on_the_plain_path(windows_like, tmp_path):
    pytest.importorskip("volatility3")
    launcher = vol3_subproc.Vol3Launcher(argv=(sys.executable, "vol.py"), cwd=tmp_path,
                                         python=sys.executable, source="t")
    version = vol3_subproc.probe_version(launcher)
    assert version is not None and version[0] == 2

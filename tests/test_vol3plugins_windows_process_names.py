"""Process-name normalisation for Windows exe paths (Windows block D, F2/F8).

``process_scope.exe_basename`` (the Process column of a ``.msl`` target) splits on ``/``
and ``\\``; ``ssh_engine.program_name`` additionally drops a ``.exe`` suffix in any case,
so ``role_of`` gives ``ssh.exe`` the client role. Linux names behave exactly as before.
"""
from types import SimpleNamespace

import pytest

pytest.importorskip("volatility3")

from memdiver.vol3plugins.memdiver import process_scope  # noqa: E402
from memdiver.vol3plugins.memdiver import ssh_engine as E  # noqa: E402

WIN_SSH = "C:\\Windows\\System32\\OpenSSH\\ssh.exe"


@pytest.mark.parametrize("path, base", [
    ("/usr/bin/ssh", "ssh"),
    ("/usr/sbin/sshd", "sshd"),
    ("ssh", "ssh"),
    ("", ""),
    (WIN_SSH, "ssh.exe"),
    ("C:/Program Files/OpenSSH/SSH.EXE", "SSH.EXE"),
])
def test_exe_basename(path, base):
    assert process_scope.exe_basename(path) == base


@pytest.mark.parametrize("name, program", [
    ("/usr/bin/ssh", "ssh"),
    ("/usr/sbin/sshd-session", "sshd-session"),
    ("dbclient", "dbclient"),
    ("SSH", "SSH"),                     # Linux names stay case-sensitive
    ("/opt/x/tool.exe.bak", "tool.exe.bak"),
    (WIN_SSH, "ssh"),
    ("SSH.EXE", "ssh"),
    ("ssh.exe", "ssh"),
    ("C:\\OpenSSH\\sshd.exe", "sshd"),
    (None, ""),
])
def test_program_name(name, program):
    assert E.program_name(name) == program


@pytest.mark.parametrize("name, role", [
    ("/usr/bin/ssh", "client"),
    ("/usr/sbin/sshd", "server"),
    ("sshd-session", "server"),
    ("dropbear", "server"),
    ("scp", "client"),
    ("SSH", None),
    ("bash", None),
    (None, None),
    (WIN_SSH, "client"),
    ("SSH.EXE", "client"),
    ("C:\\Program Files\\OpenSSH\\sshd.exe", "server"),
    ("C:\\Windows\\notepad.exe", None),
])
def test_role_of(name, role):
    assert E.role_of(name) == role


def test_resolve_role_gives_ssh_exe_the_client_role_without_a_structure():
    assert E.resolve_role("ssh.exe", None) == ("client", "process-name", "")


def test_msl_target_names_a_windows_exe_by_its_basename():
    layer = SimpleNamespace(region_map=lambda: [])
    context = SimpleNamespace(layers={"base": layer})
    target = process_scope.msl_target(context, "base", {"pid": 7, "msl_exe_path": WIN_SSH},
                                      [], False)
    assert (target.name, target.pid) == ("ssh.exe", 7)

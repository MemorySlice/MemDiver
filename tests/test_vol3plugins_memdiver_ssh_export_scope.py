"""``memdiver.ssh --export keylog|wireshark`` without ``--pid``/``--comm`` scans every process.

The processes that keep an SSH shared secret are often library clients/servers running under
their program's name (Paramiko under ``python3``, libssh under its own), outside the default
ssh/sshd/dropbear set, so a default-selection key export wrote no line. Pinned here:

* the selection rule: an export of keys (keylog, wireshark) with neither ``--pid`` nor ``--comm``
  selects every process; ``--comm``/``--pid`` stay as given; no export (and ``--export json``,
  the listing's mirror) keeps the default ssh/sshd/dropbear set; a ``.msl`` slice is its one
  process;
* the widened scan says so on the log and only analyses processes whose memory holds an SSH
  identification string or KEX name (the pre-filter);
* on the v2f traffic-demo image (optional, ``slow``) the default export writes the 10 lines.
"""
import logging
import os
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from memdiver.vol3plugins.memdiver import ssh_engine as E


@pytest.fixture
def ssh():
    pytest.importorskip("volatility3")
    from memdiver.vol3plugins.memdiver import ssh as module
    return module


# --------------------------------------------------------------------------- the rule


@pytest.mark.parametrize("export, pids, comms, expected", [
    ("wireshark", [], [], True),
    ("keylog", None, None, True),
    ("wireshark", [9929], [], False),
    ("wireshark", [], ["python3"], False),
    ("keylog", [1], ["sshd"], False),
    ("json", [], [], False),
    (None, [], [], False),
    ("", None, None, False),
])
def test_scans_every_process_only_for_a_key_export_without_a_selection(ssh, export, pids, comms,
                                                                        expected):
    assert ssh.scans_every_process(export, pids, comms) is expected


# --------------------------------------------------------------------------- _targets


def _bare(ssh, config, context=None):
    """An ``SSHKeys`` without vol's constructor (its ``config``/``context`` are properties)."""
    class Bare(ssh.SSHKeys):
        config = None
        context = None

    plugin = object.__new__(Bare)
    plugin.config, plugin.context = config, context
    return plugin


def _plugin(ssh, config, msl=False):
    return _bare(ssh, config, SimpleNamespace(layers={"base": SimpleNamespace(metadata={"msl": msl})}))


def _record_targets(monkeypatch, ssh, found):
    """Patch ``process_scope.targets``: record the ``wanted`` predicate, return *found*."""
    seen = []

    def targets(context, config, plugin_name, wanted):
        seen.append(wanted)
        return list(found)

    monkeypatch.setattr(ssh.process_scope, "base_layer", lambda context, config: "base")
    monkeypatch.setattr(ssh.process_scope, "targets", targets)
    return seen


def _names(wanted):
    return [name for name in ("sshd", "ssh", "dropbear", "python3", "libssh_client", "systemd")
            if wanted(name)]


def test_key_export_without_selection_takes_every_process_and_logs_it(ssh, monkeypatch, caplog):
    found = [SimpleNamespace(pid=pid) for pid in (1, 2, 3)]
    seen = _record_targets(monkeypatch, ssh, found)
    plugin = _plugin(ssh, {"export": "wireshark"})
    with caplog.at_level(logging.WARNING, logger=ssh.vollog.name):
        assert plugin._targets() == found
    (wanted,) = seen
    assert _names(wanted) == ["sshd", "ssh", "dropbear", "python3", "libssh_client", "systemd"]
    assert plugin._prefilter is True
    assert ("--export wireshark without --pid/--comm: scanning all 3 processes" in caplog.text
            and "use --comm to narrow" in caplog.text)


def test_no_export_keeps_the_default_names(ssh, monkeypatch, caplog):
    seen = _record_targets(monkeypatch, ssh, [])
    plugin = _plugin(ssh, {})
    with caplog.at_level(logging.WARNING, logger=ssh.vollog.name):
        plugin._targets()
    (wanted,) = seen
    assert _names(wanted) == ["sshd", "ssh", "dropbear"] and wanted is ssh.is_ssh_process
    assert plugin._prefilter is False and "scanning all" not in caplog.text


def test_json_export_keeps_the_default_names(ssh, monkeypatch):
    seen = _record_targets(monkeypatch, ssh, [])
    _plugin(ssh, {"export": "json"})._targets()
    assert seen == [ssh.is_ssh_process]


def test_key_export_with_pid_keeps_the_pid(ssh, monkeypatch):
    seen = _record_targets(monkeypatch, ssh, [])
    plugin = _plugin(ssh, {"export": "keylog", "pid": [9929]})
    plugin._targets()
    assert seen == [ssh.is_ssh_process] and plugin._prefilter is False


def test_key_export_with_comm_uses_the_names_as_given(ssh, monkeypatch):
    monkeypatch.setattr(ssh.process_scope, "base_layer", lambda context, config: "base")
    monkeypatch.setattr(ssh.process_scope, "is_windows_image", lambda context, config: False)
    monkeypatch.setattr(ssh.process_scope, "kernel_module", lambda context, config: object())
    monkeypatch.setattr(ssh.process_scope, "targets",
                        lambda *a, **k: pytest.fail("the default selection was used"))
    asked = []
    monkeypatch.setattr(ssh.process_scope, "selected_tasks",
                        lambda context, kernel, pids, comms: asked.append((pids, comms)) or [])
    plugin = _plugin(ssh, {"export": "wireshark", "comm": ["python3"], "kernel": "k"})
    assert plugin._targets() == [] and asked == [([], ["python3"])]
    assert plugin._prefilter is False


def test_msl_slice_stays_its_one_process(ssh, monkeypatch, caplog):
    seen = _record_targets(monkeypatch, ssh, [SimpleNamespace(pid=7)])
    plugin = _plugin(ssh, {"export": "wireshark"}, msl=True)
    with caplog.at_level(logging.WARNING, logger=ssh.vollog.name):
        assert len(plugin._targets()) == 1
    assert seen == [ssh.is_ssh_process] and plugin._prefilter is False
    assert "scanning all" not in caplog.text


# --------------------------------------------------------------------------- the pre-filter


@pytest.mark.parametrize("marker", [b"SSH-2.0-OpenSSH_9.6p1", b"SSH-1.99-x", b"curve25519-sha256",
                                    b"diffie-hellman-group14-sha256", b"ecdh-sha2-nistp256",
                                    b"sntrup761x25519-sha512", b"mlkem768x25519-sha256"])
def test_prefilter_keeps_a_process_with_an_ssh_marker(marker):
    memory = E.Memory([(0x1000, b"\0" * 64 + marker + b"\0" * 64)])
    assert E.holds_ssh_marker(memory)


def test_prefilter_drops_a_process_without_one():
    assert not E.holds_ssh_marker(E.Memory([(0x1000, os.urandom(4096) + b"SSH-1.5-old")]))
    assert not E.holds_ssh_marker(E.Memory([]))


def test_prefilter_finds_a_marker_across_contiguous_reads():
    """Reads are chunked; contiguous chunks are one segment, so a marker on the seam is found."""
    memory = E.Memory([(0x1000, b"\0" * 60 + b"SSH-"), (0x1040, b"2.0-dropbear")])
    assert E.holds_ssh_marker(memory)


def test_analyse_skips_markerless_processes_only_when_widened(ssh, monkeypatch, caplog):
    targets = [SimpleNamespace(pid=1, name="systemd"), SimpleNamespace(pid=2, name="python3")]
    memories = {1: [(0x1000, b"\0" * 256)], 2: [(0x1000, b"SSH-2.0-paramiko_3.4\r\n")]}
    analysed = []
    monkeypatch.setattr(ssh.process_scope, "target_segments",
                        lambda context, config, target: memories[target.pid])
    monkeypatch.setattr(ssh.ssh_engine, "analyze",
                        lambda memory, name, *a: analysed.append(name) or SimpleNamespace(
                            rows=[], stats={}))
    monkeypatch.setattr(ssh.ssh_engine, "bind_peers", lambda results, read: 0)
    for widened, expected in ((True, ["python3"]), (False, ["systemd", "python3"])):
        analysed.clear()
        plugin = _bare(ssh, {})
        plugin._wireshark = []
        plugin._prefilter = widened
        monkeypatch.setattr(plugin, "_targets", lambda: targets)
        with caplog.at_level(logging.INFO, logger=ssh.vollog.name):
            results = plugin._analyse()
        assert analysed == expected and [t.name for t, _a in results] == expected
    assert "1 of 2 process(es) hold no SSH identification string or KEX name" in caplog.text


# --------------------------------------------------------------------------- v2f (optional)

V2F_STEM = "ubuntu-24.04-secrets-x86-4level-v2f-traffic_6.8.0-136-generic"
V2F_LINES = 10


def _v2f_image():
    """The v2f traffic-demo LiME next to ``MEMDIVER_IMAGE_CORPUS`` (``acquired`` ->
    ``acquired_traffic_demo``), or ``MEMDIVER_V2F_TRAFFIC_DIR``; None when absent."""
    folder = os.environ.get("MEMDIVER_V2F_TRAFFIC_DIR")
    if not folder and os.environ.get("MEMDIVER_IMAGE_CORPUS"):
        folder = os.environ["MEMDIVER_IMAGE_CORPUS"].rstrip("/") + "_traffic_demo"
    lime = Path(folder or "/nonexistent") / (V2F_STEM + ".lime")
    return lime if lime.is_file() and lime.with_suffix(".isf.json").is_file() else None


@pytest.mark.slow
def test_v2f_default_wireshark_export_writes_every_proven_k(tmp_path):
    lime = _v2f_image()
    if lime is None:
        pytest.skip("v2f traffic-demo image not found (MEMDIVER_IMAGE_CORPUS / MEMDIVER_V2F_TRAFFIC_DIR)")
    vol = shutil.which("vol", path=str(Path(sys.executable).parent)) or shutil.which("vol")
    if vol is None:
        pytest.skip("no vol launcher")
    (tmp_path / "symbols" / "linux").mkdir(parents=True)
    (tmp_path / "cache").mkdir()          # vol does not create --cache-path
    (tmp_path / "symbols" / "linux" / (V2F_STEM + ".json")).symlink_to(lime.with_suffix(".isf.json"))
    plugins = Path(__file__).resolve().parents[1] / "vol3plugins"
    done = subprocess.run(
        [vol, "-q", "-p", str(plugins), "-s", str(tmp_path / "symbols"), "--offline",
         "--cache-path", str(tmp_path / "cache"), "-f", str(lime), "-o", str(tmp_path),
         "memdiver.ssh.SSHKeys", "--export", "wireshark"],
        capture_output=True, text=True, timeout=1800, cwd=str(tmp_path),
        env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
    assert done.returncode == 0, done.stderr[-2000:]
    assert "without --pid/--comm: scanning all" in done.stderr
    log = (tmp_path / "ssh_keys.wireshark.log").read_text().splitlines()
    data = [line for line in log if line and not line.startswith("#")]
    assert len(data) == V2F_LINES and all(" SHARED_SECRET " in line for line in data)

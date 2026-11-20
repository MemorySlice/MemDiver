"""vol3plugins/memdiver/ssh_hostkeys.py (``memdiver.ssh_hostkeys.SSHHostKeys``), unit level.

A fake vol context stands in for the ``.msl`` layer and the image's tasks; the memory is a
synthetic heap of shielded keys (``tests/_openssh_shield_fixtures.py``, ground truth from
``cryptography``). The real runs (v2b / v2c, both trees, a synthetic ``.msl``) are claim
C-SSH6 of ``tests/test_vol3plugins_corpus_gate.py``.
"""
import json
import os
import stat
from types import SimpleNamespace

import pytest

pytest.importorskip("volatility3")
pytest.importorskip("cryptography")

from cryptography.hazmat.primitives import serialization  # noqa: E402

from memdiver.vol3plugins.memdiver import process_scope  # noqa: E402
from memdiver.vol3plugins.memdiver import ssh_hostkeys as HK  # noqa: E402
from tests import _openssh_shield_fixtures as fx  # noqa: E402

COL = {name: index for index, (name, _type) in enumerate(HK.COLUMNS)}


class _Layer(object):
    def __init__(self, heap, metadata=None):
        self.heap, self.metadata = heap, metadata or {}

    def read(self, va, length, pad=False):
        from volatility3.framework import exceptions
        at = va - self.heap.base
        if at < 0 or at + length > len(self.heap.data):
            raise exceptions.InvalidAddressException("fake", va, "outside the fake heap")
        return bytes(self.heap.data[at:at + length])


class _Plugin(HK.SSHHostKeys):
    def __init__(self, config, context):  # noqa: D401 - no vol config tree
        self._cfg, self._ctx = config, context

    config = property(lambda self: self._cfg)
    context = property(lambda self: self._ctx)


def _task(pid, comm, mm=None):
    return SimpleNamespace(pid=pid, mm=mm or 0x1000 + pid,
                           comm=SimpleNamespace(cast=lambda *a, **k: comm),
                           add_process_layer=lambda: "layer%d" % pid)


@pytest.fixture(scope="module")
def keys():
    return [fx.ed25519_key(), fx.ecdsa_key("nistp256"), fx.rsa_key(2048)]


@pytest.fixture()
def env(monkeypatch, tmp_path, keys):
    host = fx.heap_with(keys)
    layers = {"msl": _Layer(host, {"msl": True, "pid": 77, "msl_exe_path": "/usr/sbin/sshd"}),
              "kl": _Layer(fx.heap_with([])),
              "layer10": _Layer(host), "layer11": _Layer(fx.heap_with(keys[:1], seed=9)),
              "layer20": _Layer(fx.heap_with([], seed=4)), "layer30": _Layer(fx.heap_with([], seed=5))}
    context = SimpleNamespace(layers=layers, modules={"kernel": SimpleNamespace(layer_name="kl")})
    tasks = [_task(10, "sshd"), _task(11, "ssh-agent"), _task(20, "cron"), _task(30, "bash"),
             _task(31, "bash", mm=0x1000 + 30)]

    def selected(ctx, kernel, pids=None, comms=None):
        if not pids and not comms:
            return list(tasks)
        return [t for t in tasks if t.pid in (pids or ()) or t.comm.cast() in (comms or ())]

    monkeypatch.setattr(process_scope, "selected_tasks", selected)
    monkeypatch.setattr(process_scope, "vma_sections", lambda task, all_regions: None)
    monkeypatch.setattr(process_scope, "target_segments", lambda ctx, cfg, target: [
        (layers[target.layer_name].heap.base, bytes(layers[target.layer_name].heap.data))])
    return SimpleNamespace(context=context, host=host, keys=keys, tmp=tmp_path)


def _rows(env, **config):
    grid = _Plugin(dict(config), env.context).run()
    rows = []
    grid.populate(lambda node, acc: rows.append(list(node.values)) or True, None)
    return rows


def _verdict(rows, verdict):
    return [row for row in rows if row[COL["Verdict"]] == verdict]


# --------------------------------------------------------------------------- contract


def test_requirements_and_columns_pinned():
    reqs = {r.name: r for r in HK.SSHHostKeys.get_requirements()}
    assert {"kernel", "primary", "pid", "comm", "all", "all_regions", "max_mb", "export_dir"} <= set(reqs)
    assert all(reqs[n].optional for n in ("pid", "comm", "all", "export_dir"))
    assert [c for c, _t in HK.COLUMNS] == ["PID", "Process", "ShieldVA", "KeyType", "Size",
                                           "Verdict", "Checks", "Fingerprint", "Detail"]
    assert HK.OPENSSH_PROCESSES == ("sshd", "sshd-session", "sshd-auth", "ssh-agent", "ssh")


# --------------------------------------------------------------------------- rows


def test_msl_slice_proves_every_key_with_fingerprints(env):
    rows = _rows(env, primary="msl")
    proven = _verdict(rows, "proven")
    assert [r[COL["Fingerprint"]] for r in proven] == [k.fingerprint for k in env.keys]
    assert [r[COL["KeyType"]] for r in proven] == ["ssh-ed25519", "ecdsa-sha2-nistp256", "ssh-rsa"]
    assert [r[COL["Size"]] for r in proven] == ["256", "nistp256", "2048"]
    assert {r[COL["PID"]] for r in proven} == {77} and {r[COL["Process"]] for r in proven} == {"sshd"}
    assert [int(r[COL["ShieldVA"]]) for r in proven] == [p.shield_va for p in env.host.planted]
    assert "struct-pk" in proven[0][COL["Checks"]] and "seed->pk" in proven[0][COL["Checks"]]
    (summary,) = _verdict(rows, "summary")
    assert "3 shield candidate(s), 3 key(s) (3 proven)" in summary[COL["Detail"]]


def test_rows_never_hold_private_key_bytes(env):
    text = repr(_rows(env, primary="msl"))
    for key in env.keys:
        assert key.private[-32:].hex() not in text and repr(key.private[-32:]) not in text


def test_default_scope_is_the_openssh_processes(env):
    rows = _rows(env, kernel="kernel")
    assert {r[COL["PID"]] for r in _verdict(rows, "summary")} == {10, 11}
    assert len(_verdict(rows, "proven")) == 4


def test_all_scans_every_address_space_once(env):
    rows = _rows(env, kernel="kernel", all=True)
    assert [r[COL["PID"]] for r in _verdict(rows, "summary")] == [10, 11, 20, 30]
    assert {r[COL["PID"]] for r in _verdict(rows, "proven")} == {10, 11}


def test_pid_and_comm_select_and_name_what_is_missing(env):
    rows = _rows(env, kernel="kernel", pid=[11, 99], comm=["cron", "nope"])
    assert {r[COL["PID"]] for r in _verdict(rows, "summary")} == {11, 20}
    details = [r[COL["Detail"]] for r in _verdict(rows, "refused")]
    assert any(d.startswith("pid_not_found:") for d in details)
    assert any(d.startswith("comm_not_found:") for d in details)


def test_no_openssh_process_is_one_none_row(env, monkeypatch):
    monkeypatch.setattr(process_scope, "selected_tasks", lambda *a, **k: [])
    rows = _rows(env, kernel="kernel")
    assert [r[COL["Verdict"]] for r in rows] == ["none"]
    assert rows[0][COL["Detail"]].startswith("no_openssh_process:")


def test_image_without_symbols_is_refused(env):
    env.context.modules.clear()
    rows = _rows(env, primary="kl")
    assert [r[COL["Detail"]].split(":")[0] for r in rows] == ["no_kernel"]


def test_one_bit_flip_in_the_blob_is_rejected_and_in_the_prekey_is_no_key(env):
    planted = env.host.planted[1]
    env.host.flip(planted.shielded_va + planted.shielded_len - 20)
    env.host.flip(env.host.planted[2].prekey_va + 7)
    rows = _rows(env, primary="msl")
    assert [r[COL["KeyType"]] for r in _verdict(rows, "proven")] == ["ssh-ed25519"]
    assert [r[COL["KeyType"]] for r in _verdict(rows, "rejected")] == ["ecdsa-sha2-nistp256"]
    assert "3 shield candidate(s), 2 key(s) (1 proven)" in _verdict(rows, "summary")[0][COL["Detail"]]


# --------------------------------------------------------------------------- --export-dir


def test_export_dir_writes_0600_key_files_and_fingerprints(env):
    out = env.tmp / "keys"
    rows = _rows(env, kernel="kernel", export_dir=str(out))
    (written,) = _verdict(rows, "written")
    assert "3 proven key(s)" in written[COL["Detail"]]
    assert stat.S_IMODE(os.stat(out).st_mode) == 0o700
    document = json.loads((out / HK.FINGERPRINTS_FILE).read_text())
    assert sorted(k["fingerprint"] for k in document["keys"]) == sorted(k.fingerprint for k in env.keys)
    ed = [k for k in document["keys"] if k["type"] == "ssh-ed25519"][0]
    assert sorted(h["pid"] for h in ed["holders"]) == [10, 11]       # one file per distinct key
    for entry in document["keys"]:
        path = out / entry["file"]
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
        loaded = serialization.load_ssh_private_key(path.read_bytes(), password=None)
        line = loaded.public_key().public_bytes(serialization.Encoding.OpenSSH,
                                                serialization.PublicFormat.OpenSSH).decode()
        assert line == entry["public_key"]
        assert (out / entry["file"].replace(".key", ".pub")).read_text().startswith(line)
    assert len(list(out.iterdir())) == 1 + 2 * 3
    text = (out / HK.FINGERPRINTS_FILE).read_text()
    assert all(k.private[-32:].hex() not in text for k in env.keys)


def test_export_never_overwrites(env):
    out = env.tmp / "keys"
    out.mkdir()
    (out / HK.FINGERPRINTS_FILE).write_text("mine")
    rows = _rows(env, primary="msl", export_dir=str(out))
    (refused,) = _verdict(rows, "refused")
    assert refused[COL["Detail"]].startswith("output_exists:")
    assert (out / HK.FINGERPRINTS_FILE).read_text() == "mine" and len(list(out.iterdir())) == 1

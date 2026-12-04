"""vol3plugins/memdiver/keyscan.py (``memdiver.keyscan.KeyScan``), unit level.

A fake vol context stands in for the ``.msl`` layer and the image's tasks; the memory is
synthetic (AES schedules from ``secrets.aes``, ChaCha20 states from ``secrets.chacha``) so
every row is known. The real runs (in-repo ``.msl`` samples, v2b processes) are recorded in
the K2 report; one sample run under the real ``vol`` is below (skipped without ``vol``).
"""
import gzip
import hashlib
import json
import random
import shutil
import struct
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

pytest.importorskip("volatility3")

from memdiver.vol3plugins.linux.secrets import aes  # noqa: E402
from memdiver.vol3plugins.linux.secrets import chacha  # noqa: E402
from memdiver.vol3plugins.linux.secrets import chacha_state_proof as csp  # noqa: E402
from memdiver.vol3plugins.memdiver import keyscan as KS  # noqa: E402
from memdiver.vol3plugins.memdiver import process_scope  # noqa: E402
from tests.test_vol3plugins_import_rules import (  # noqa: E402
    PLUGINS_DIR as RULES_DIR, import_violations, py38_violations)

PLUGIN_FILE = Path(KS.__file__).resolve()
PLUGINS_DIR = PLUGIN_FILE.parent.parent
SAMPLES = Path(__file__).resolve().parent.parent / "samples"
BASE = 0x7F3A_0000_0000
SIZE = 1 << 16
COL = {name: index for index, (name, _type) in enumerate(KS.COLUMNS)}


def key_of(label, length=32):
    return hashlib.sha512(label.encode()).digest()[:length]


def swapped(blob):
    return b"".join(blob[at:at + 4][::-1] for at in range(0, len(blob), 4))


def libtomcrypt_state(key, counter=7, nonce=(0x11, 0x22), cached=True):
    """``input[16] | kstream[64] | ksleft | ivlen | rounds``: Dropbear's ``chacha_state``."""
    block = csp.block_at(chacha, key, counter - 1, nonce) if cached else key_of("noise", 64)
    return (csp.SIGMA + key + struct.pack("<QII", counter, *nonce) + block
            + struct.pack("<QQi", 64, 8, 20) + bytes(4))


AES_LIVE = key_of("aes-live", 16)
AES_SWAPPED = key_of("aes-swapped", 32)
AES_TEST = bytes(range(16))
CHACHA_LIVE = key_of("chacha-live")
CHACHA_GONE = key_of("chacha-gone")
PLACED = (
    (0x1000, aes.expand_key(AES_LIVE)),
    (0x3000, swapped(aes.expand_key(AES_SWAPPED))),
    (0x5000, aes.expand_key(AES_TEST)),
    (0x7000, libtomcrypt_state(CHACHA_LIVE)),
    (0x9000, libtomcrypt_state(CHACHA_GONE, cached=False)),
    (0xB000, AES_LIVE),                                  # a second raw copy of AES_LIVE
)
SECRETS = (AES_LIVE, AES_SWAPPED, CHACHA_LIVE, CHACHA_GONE)


def heap(*placed, seed=3):
    data = bytearray(random.Random(seed).randbytes(SIZE))
    for offset, blob in placed:
        data[offset:offset + len(blob)] = blob
    return bytes(data)


class _Plugin(KS.KeyScan):
    def __init__(self, config, context):  # noqa: D401 - no vol config tree
        self._cfg, self._ctx = config, context

    config = property(lambda self: self._cfg)
    context = property(lambda self: self._ctx)


def _task(pid, comm, mm=None):
    return SimpleNamespace(pid=pid, mm=mm or 0x1000 + pid,
                           comm=SimpleNamespace(cast=lambda *a, **k: comm),
                           add_process_layer=lambda: "layer%d" % pid)


@pytest.fixture()
def env(monkeypatch, tmp_path):
    memories = {"msl": heap(*PLACED)}
    layers = {"msl": SimpleNamespace(metadata={"msl": True, "pid": 77,
                                               "msl_exe_path": "/usr/sbin/dropbear"}),
              "kl": SimpleNamespace(metadata={})}
    context = SimpleNamespace(layers=layers, modules={"kernel": SimpleNamespace(layer_name="kl")})
    tasks = [_task(10, "sshd"), _task(20, "cron"), _task(21, "cron", mm=0x1000 + 20)]
    memories.update({"layer10": heap(*PLACED[:1], seed=5), "layer20": heap(seed=6)})
    monkeypatch.setattr(process_scope, "selected_tasks", lambda ctx, k, pids=None, comms=None: [
        t for t in tasks if t.pid in (pids or ()) or t.comm.cast() in (comms or ())])
    monkeypatch.setattr(process_scope, "vma_sections", lambda task, all_regions: None)
    monkeypatch.setattr(process_scope, "target_segments",
                        lambda ctx, cfg, target: [(BASE, memories[target.layer_name][:SIZE // 2]),
                                                  (BASE + SIZE // 2,
                                                   memories[target.layer_name][SIZE // 2:])])
    return SimpleNamespace(context=context, layers=layers, tmp=tmp_path)


def _rows(env, **config):
    grid = _Plugin(dict(config), env.context).run()
    rows = []
    grid.populate(lambda node, acc: rows.append(list(node.values)) or True, None)
    return rows


def _msl_rows(env, **config):
    return _rows(env, primary="msl", **config)


def _by_status(rows, status):
    return [row for row in rows if row[COL["Status"]] == status]


def _fingerprint(key):
    return "%s/%d" % (key[:4].hex(), len(key))


# --------------------------------------------------------------------------- contract


def test_requirements_and_columns_pinned():
    reqs = {r.name: r for r in KS.KeyScan.get_requirements()}
    assert {"kernel", "primary", "pid", "comm", "all_regions", "max_mb", "max_seconds",
            "export", "export_file", "export_unverified"} <= set(reqs)
    assert all(reqs[n].optional for n in ("pid", "comm", "max_seconds", "export", "export_file"))
    assert reqs["max_seconds"].default == KS.DEFAULT_MAX_SECONDS == 120
    assert reqs["export_file"].default == "keyscan.json"
    assert [c for c, _t in KS.COLUMNS] == ["PID", "Process", "VA", "Algorithm", "Bits",
                                           "Encoding", "Fingerprint", "Status", "Proof",
                                           "Copies", "Scope", "Detail"]


def test_import_rules_and_python38():
    source = PLUGIN_FILE.read_text(encoding="utf-8")
    path = RULES_DIR / "memdiver" / "keyscan.py"           # where the module lives in the repo
    assert import_violations(source, path) == []
    assert py38_violations(source) == []
    assert "import memdiver" not in source and "from memdiver" not in source


# --------------------------------------------------------------------------- .msl rows


def test_msl_rows_prove_every_live_key_with_role_unknown(env):
    rows = _msl_rows(env)
    proven = {row[COL["Fingerprint"]]: row for row in _by_status(rows, "proven")}
    assert set(proven) == {_fingerprint(k) for k in (AES_LIVE, AES_SWAPPED, CHACHA_LIVE)}
    for row in proven.values():
        assert row[COL["Proof"]] == "live key, role unknown"
        assert row[COL["Detail"]].startswith("proof class D: live key, role unknown (")
        assert row[COL["PID"]] == 77 and row[COL["Process"]] == "dropbear"
        assert row[COL["Scope"]] == "msl:77"
    live = proven[_fingerprint(AES_LIVE)]
    assert (live[COL["VA"]], live[COL["Algorithm"]], live[COL["Bits"]],
            live[COL["Encoding"]]) == (BASE + 0x1000, "aes", 128, "natural")
    assert live[COL["Copies"]] == 2                      # the schedule's head + the raw copy
    swap = proven[_fingerprint(AES_SWAPPED)]
    assert (swap[COL["Bits"]], swap[COL["Encoding"]], swap[COL["Copies"]]) == (256, "swapped", 1)
    cha = proven[_fingerprint(CHACHA_LIVE)]
    assert (cha[COL["VA"]], cha[COL["Algorithm"]], cha[COL["Bits"]]) == (
        BASE + 0x7010, "chacha20", 256)
    assert "libtomcrypt" in cha[COL["Detail"]]


def test_test_vector_keys_are_labelled_never_live(env):
    (row,) = _by_status(_msl_rows(env), "test-vector")
    assert row[COL["Fingerprint"]] == "00010203/16"
    assert row[COL["Proof"]] == "test-vector key, not a live key"
    assert "live key, role unknown" not in row[COL["Detail"]]


def test_cipher_state_without_block_is_unverified_candidate(env):
    (row,) = _by_status(_msl_rows(env), "unverified")
    assert row[COL["Fingerprint"]] == _fingerprint(CHACHA_GONE)
    assert row[COL["Proof"]] == "candidate key, role unknown"


def test_rows_never_hold_key_bytes(env):
    text = json.dumps([[str(cell) for cell in row] for row in _msl_rows(env)])
    for key in SECRETS + (AES_TEST,):
        for form in (key, swapped(key)):
            assert form[:5].hex() not in text and form[-8:].hex() not in text


def test_summary_row_per_process(env):
    (row,) = _by_status(_msl_rows(env), "summary")
    assert row[COL["Scope"]] == "msl:77"
    assert "proven 3, unverified 1, test-vector 1" in row[COL["Detail"]]


def test_deadline_gives_an_incomplete_row(env, monkeypatch):
    monkeypatch.setattr(_Plugin, "_deadline", lambda self: float("-inf"))
    rows = _msl_rows(env)
    assert not _by_status(rows, "proven")
    (row,) = _by_status(rows, "incomplete")
    assert row[COL["Detail"]].startswith("deadline: stopped after 0.0 of")


def test_max_seconds_zero_means_no_deadline(env):
    assert _Plugin({"max_seconds": 0}, env.context)._deadline() is None
    assert _Plugin({"max_seconds": 5}, env.context)._deadline() is not None


# --------------------------------------------------------------------------- image selection


def test_image_without_symbols_is_refused(env):
    (row,) = _rows(env, primary="kl")
    assert row[COL["Status"]] == "refused" and row[COL["Detail"]].startswith("no_kernel: ")


def test_image_needs_a_selection(env):
    (row,) = _rows(env, kernel="kernel")
    assert row[COL["Status"]] == "refused" and row[COL["Detail"]].startswith("no_selection: ")


def test_pid_and_comm_select_a_union_and_name_misses(env):
    rows = _rows(env, kernel="kernel", pid=[10, 999], comm=["cron", "nginx"])
    summaries = _by_status(rows, "summary")
    assert [(r[COL["PID"]], r[COL["Process"]], r[COL["Scope"]]) for r in summaries] == [
        (10, "sshd", "process:10"), (20, "cron", "process:20")]  # 21 shares 20's mm
    refused = [r[COL["Detail"]].split(":")[0] for r in _by_status(rows, "refused")]
    assert refused == ["pid_not_found", "comm_not_found"]
    (live,) = _by_status(rows, "proven")
    assert (live[COL["PID"]], live[COL["Fingerprint"]]) == (10, _fingerprint(AES_LIVE))


def test_process_without_crypto_has_no_key_rows(env):
    rows = _rows(env, kernel="kernel", pid=[20])
    assert [r[COL["Status"]] for r in rows] == ["summary"]
    assert "proven 0, unverified 0, test-vector 0" in rows[0][COL["Detail"]]


# --------------------------------------------------------------------------- --export json


def test_export_json_holds_proven_keys_and_flags_test_vectors(env):
    out = env.tmp / "keys.json"
    rows = _msl_rows(env, export="json", export_file=str(out))
    (row,) = _by_status(rows, "written")
    assert row[COL["Scope"]] == str(out) and "4 key(s) of 1 process(es)" in row[COL["Detail"]]
    document = json.loads(out.read_text())
    (process,) = document["processes"]
    keys = {k["key_hex"]: k for k in process["keys"]}
    assert set(keys) == {k.hex() for k in (AES_LIVE, AES_SWAPPED, CHACHA_LIVE, AES_TEST)}
    assert keys[AES_TEST.hex()]["test_vector"] and keys[AES_TEST.hex()]["status"] == "test-vector"
    assert keys[AES_LIVE.hex()]["proof"] == "live key, role unknown"
    assert keys[AES_LIVE.hex()]["proof_class"] == "D"
    assert "role unknown" in document["statement"]


def test_export_unverified_adds_candidates(env):
    out = env.tmp / "all.json"
    _msl_rows(env, export="json", export_file=str(out), export_unverified=True)
    statuses = [k["status"] for k in json.loads(out.read_text())["processes"][0]["keys"]]
    assert statuses.count("unverified") == 1


def test_export_never_overwrites(env):
    out = env.tmp / "keys.json"
    out.write_text("keep")
    rows = _msl_rows(env, export="json", export_file=str(out))
    (row,) = _by_status(rows, "refused")
    assert row[COL["Detail"]].startswith("output_exists: ") and row[COL["Scope"]] == str(out)
    assert out.read_text() == "keep"
    assert _by_status(rows, "proven")                    # the scan rows still come out


def test_export_write_error_is_a_row(env):
    rows = _msl_rows(env, export="json", export_file=str(env.tmp / "no" / "such" / "k.json"))
    (row,) = _by_status(rows, "refused")
    assert row[COL["Detail"]].startswith("export_failed: ")


def test_export_never_follows_a_dangling_symlink(env):
    out, aim = env.tmp / "link.json", env.tmp / "elsewhere.json"
    out.symlink_to(aim)
    (row,) = _by_status(_msl_rows(env, export="json", export_file=str(out)), "refused")
    assert row[COL["Detail"]].startswith("output_exists: ") and not aim.exists()


# --------------------------------------------------------------------------- real vol


@pytest.mark.skipif(shutil.which("vol") is None, reason="`vol` (volatility3) is not on PATH")
def test_vol_on_the_libssh_sample_proves_five_live_aes_keys(tmp_path):
    sample = tmp_path / "ssh_libssh_client.msl"
    with gzip.open(str(SAMPLES / "ssh_libssh_client.msl.gz"), "rb") as source:
        sample.write_bytes(source.read())
    cache = tmp_path / "cache"
    cache.mkdir()
    proc = subprocess.run([shutil.which("vol"), "-q", "--cache-path", str(cache), "-p",
                           str(PLUGINS_DIR), "-f", str(sample), "memdiver.keyscan"],
                          capture_output=True, text=True, timeout=300, cwd=str(tmp_path))
    assert proc.returncode == 0, proc.stderr[-2000:]
    lines = proc.stdout.splitlines()
    assert lines.count("Scope msl:15   PID 15   Status proven") == 5
    assert lines.count("Proof live key, role unknown") == 5
    assert lines.count("Scope msl:15   PID 15   Status test-vector") == 1
    assert "Scope msl:15   PID 15   Status summary" in lines
    assert "Bits 0" not in proc.stdout
    assert "VA 0x0" not in proc.stdout

    proc = subprocess.run([shutil.which("vol"), "-q", "--cache-path", str(cache), "-p",
                           str(PLUGINS_DIR), "-f", str(sample), "-r", "json", "memdiver.keyscan"],
                          capture_output=True, text=True, timeout=300, cwd=str(tmp_path))
    assert proc.returncode == 0, proc.stderr[-2000:]
    rows = json.loads(proc.stdout)
    assert sum(row["Status"] == "proven" for row in rows) == 5
    assert sum(row["Status"] == "test-vector" for row in rows) == 1

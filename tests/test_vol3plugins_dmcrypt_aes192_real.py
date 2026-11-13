"""``linux.dmcrypt`` on REAL AES-192-XTS volumes (capture v2d, 4-level paging, kernel 6.8.0-136).

Corpus-gated: ``MEMDIVER_SECRETS_CORPUS`` = absolute directory of the acquired-secrets captures
holding ``<stem>.{lime,isf.json,secrets.json}`` of capture v2d. Unset or a file missing -> skipped;
with ``MEMDIVER_CORPUS_REQUIRED=1`` (``make validate CORPUS_FETCH=1``) -> failed instead.

The sidecar's ``dmcrypt[]`` holds two AES-192-XTS volumes (48-byte XTS key: two AES-192 halves)
next to the three older ones:

* ``gt_luks2_x192``: LUKS2, 4096-byte sectors -> proven by the LUKS2 digest (O2) and the
  page-cache pair (O3): ``O1+O2+O3:luks-digest+pagecache-pair``;
* ``gt_plain_x192``: plain dm-crypt (no header), sector 4096 + ``iv_large_sectors`` -> only the
  page-cache pair can prove it: ``O1+O3:pagecache-pair``.

Runs once per volatility3 tree present: the stock ``vol`` (``MEMDIVER_VOL3_VOL``, else ``vol``
beside this interpreter, else PATH) and ``MEMDIVER_VOL3_ALT_VOL_PY`` (a second ``vol.py``).
The symbol-backed run must prove all five volumes with their ground-truth keys; the
``--nosymbols`` run must prove the LUKS2-192 key through its header digest alone.
"""

import json
import os
import re
import shutil
import subprocess  # nosec B404 - runs vol on a corpus image
import sys
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
_CORPUS = os.environ.get("MEMDIVER_SECRETS_CORPUS", "")
CAPTURE_DIR = Path(_CORPUS) if _CORPUS else Path("/nonexistent")
STEM = "ubuntu-24.04-secrets-x86-4level-v2d_6.8.0-136-generic"
CORPUS_REQUIRED_ENV = "MEMDIVER_CORPUS_REQUIRED"
SCRUBBED_ENV = ("PYTHONPATH", "MEMDIVER_TEST_HIDE_OFFSET_TABLE")
VOL_TIMEOUT_S = 1800
XTS192_KEY_BYTES = 48
#: Exact oracle chain per AES-192-XTS volume (symbol-backed run).
X192_ORACLES = {"gt_luks2_x192": "O1+O2+O3:luks-digest+pagecache-pair",
                "gt_plain_x192": "O1+O3:pagecache-pair"}
#: The ``--nosymbols`` row name of a LUKS2 volume: ``luks2-`` + the first group of its UUID.
NOSYMBOLS_ROW_NAME = "luks2-%s"


def _strict() -> bool:
    return os.environ.get(CORPUS_REQUIRED_ENV, "") == "1"


def _unavailable(reason: str):
    """Skip, or fail under ``MEMDIVER_CORPUS_REQUIRED=1``."""
    if _strict():
        pytest.fail("%s=1: %s" % (CORPUS_REQUIRED_ENV, reason), pytrace=False)
    pytest.skip(reason)


def _launcher(path: str) -> list:
    return [sys.executable, path] if path.endswith(".py") else [path]


def _stock_vol():
    configured = os.environ.get("MEMDIVER_VOL3_VOL") or os.environ.get("MEMDIVER_VOL3_BIN")
    beside = Path(sys.executable).with_name("vol")
    found = configured or (str(beside) if beside.is_file() else shutil.which("vol"))
    return _launcher(found) if found and Path(found).is_file() else None


def _alt_vol():
    alt = os.environ.get("MEMDIVER_VOL3_ALT_VOL_PY", "")
    return _launcher(alt) if alt and Path(alt).is_file() else None


TREES = {"stock": _stock_vol, "alt": _alt_vol}
MODES = {"symbols": ["linux.dmcrypt", "--verbose"],
         "nosymbols": ["linux.dmcrypt", "--nosymbols", "--verbose"]}


@pytest.fixture(scope="module")
def capture():
    """``{"files": {ext: Path}, "truth": sidecar}`` of capture v2d."""
    if not _CORPUS:
        _unavailable("set MEMDIVER_SECRETS_CORPUS to the directory of capture %s" % STEM)
    files = {ext: CAPTURE_DIR / (STEM + ext) for ext in (".lime", ".isf.json", ".secrets.json")}
    missing = [p.name for p in files.values() if not p.is_file()]
    if missing:
        _unavailable("capture %s incomplete (missing %s)" % (STEM, ", ".join(missing)))
    return {"files": files, "truth": json.loads(files[".secrets.json"].read_text())}


@pytest.fixture(scope="module")
def devices(capture):
    return {d["name"]: d for d in capture["truth"]["dmcrypt"]}


def _vol_env() -> dict:
    return {k: v for k, v in os.environ.items() if k not in SCRUBBED_ENV}


def _command(argv: list, scratch: Path, tree: str, mode: str, image: Path) -> list:
    cache = scratch / ("cache_%s_%s" % (tree, mode))
    cache.mkdir()
    return argv + ["-q", "-r", "json", "--cache-path", str(cache), "-s", str(scratch / "symbols"),
                   "--offline", "-p", str(REPO / "vol3plugins"), "-f", str(image), *MODES[mode]]


@pytest.fixture(scope="module")
def runs(capture, tmp_path_factory):
    """``{(tree, mode): rows}``: every (tree, mode) vol run started at once, timings printed."""
    trees = {name: find() for name, find in TREES.items()}
    trees = {name: argv for name, argv in trees.items() if argv}
    if "stock" not in trees:
        _unavailable("no stock vol (set MEMDIVER_VOL3_VOL)")
    scratch = tmp_path_factory.mktemp("dmcrypt_aes192")
    (scratch / "symbols" / "linux").mkdir(parents=True)
    (scratch / "symbols" / "linux" / (STEM + ".json")).symlink_to(capture["files"][".isf.json"])
    started, running = time.monotonic(), {}
    for tree, argv in trees.items():
        for mode in MODES:
            running[(tree, mode)] = subprocess.Popen(  # nosec B603 - fixed argv, no shell
                _command(argv, scratch, tree, mode, capture["files"][".lime"]),
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=_vol_env())
    out = {}
    for key, proc in running.items():
        stdout, stderr = proc.communicate(timeout=VOL_TIMEOUT_S)
        assert proc.returncode == 0, (key, stderr[-3000:])
        out[key] = json.loads(stdout[stdout.index("["):])
        print("vol %s/%s: %.1fs (wall, runs in parallel)" % (key[0], key[1], time.monotonic() - started))
    return out


@pytest.fixture(params=sorted(TREES))
def tree(request, runs):
    if (request.param, "symbols") not in runs:
        pytest.skip("vol tree %r not present (MEMDIVER_VOL3_ALT_VOL_PY)" % request.param)
    return request.param


def _luks_uuid_head(device: dict) -> str:
    """First UUID group of a LUKS volume, from its keyring reference (``...cryptsetup:<uuid>-d0``)."""
    return device["keyring_ref"].split("cryptsetup:", 1)[1].split("-", 1)[0]


def _by_name(rows: list) -> dict:
    return {r["Name"]: r for r in rows}


def test_sidecar_records_both_aes192_xts_volumes(devices):
    for name in X192_ORACLES:
        device = devices[name]
        assert device["cipher"] == "aes-xts-plain64" and device["key_bytes"] == XTS192_KEY_BYTES
        assert len(bytes.fromhex(device["volume_key_hex"])) == XTS192_KEY_BYTES
    assert devices["gt_luks2_x192"]["type"] == "luks2" and devices["gt_plain_x192"]["type"] == "plain"
    assert len(devices) == 5


def test_aes192_xts_volumes_proven_with_exact_oracles(tree, runs, devices):
    rows = _by_name(runs[(tree, "symbols")])
    for name, oracle in X192_ORACLES.items():
        row = rows[name]
        assert int(row["KeySize"]) == XTS192_KEY_BYTES, (name, row)
        assert row["Key"] == devices[name]["volume_key_hex"], name
        assert row["Status"] == "proven" and row["Oracle"] == oracle, (name, row["Status"], row["Oracle"])
        assert "O3" in row["Oracle"]
    assert "O2" in rows["gt_luks2_x192"]["Oracle"] and "O2" not in rows["gt_plain_x192"]["Oracle"]


def test_no_other_volume_regressed(tree, runs, devices):
    rows = _by_name(runs[(tree, "symbols")])
    assert set(rows) == set(devices)
    for name, device in devices.items():
        row = rows[name]
        assert row["Key"] == device["volume_key_hex"], name
        assert int(row["KeySize"]) == device["key_bytes"], (name, row["KeySize"])
        assert row["Status"] == "proven", (name, row["Status"], row["Oracle"])


def test_nosymbols_proves_the_luks2_aes192_key_by_its_digest(tree, runs, devices):
    rows = runs[(tree, "nosymbols")]
    assert rows[0]["Name"] == "mode: nosymbols"
    truth = devices["gt_luks2_x192"]["volume_key_hex"]
    matching = [r for r in rows if r["Name"] == NOSYMBOLS_ROW_NAME % _luks_uuid_head(devices["gt_luks2_x192"])]
    assert len(matching) == 1, [r["Name"] for r in rows]
    row = matching[0]
    assert row["Key"] == truth and int(row["KeySize"]) == XTS192_KEY_BYTES
    assert row["Status"] == "proven" and re.fullmatch(r"O1(:key_enc)?\+O2:luks-digest", row["Oracle"]), row

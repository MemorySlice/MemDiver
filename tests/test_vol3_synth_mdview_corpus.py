"""R4 real-data gate: held-out synthesis inside ONE memory image (capture v2b, gocryptfs).

``MEMDIVER_SECRETS_CORPUS`` = absolute path of the acquired-secrets capture dir (unset ->
skipped); stock ``vol`` must be installed. The three gocryptfs sibling daemons
(11970, 12011, 12056) each mount their own vault with their own master key.

Per rotation, the plugin is LEARNED from the ``.mdview`` process views of two
daemons with their ground-truth master keys (sidecar ``siblings[].gocryptfs
.master_key_hex``) and their vaults, then PROVEN with ``--pid`` on the third
daemon in the full LiME image. The held-out daemon's oracle sample is its own
vault, recovered from the image's page cache (``linux.pagecache.Files`` ->
``InodePages --dump``, run through ``engine.vol3_subproc`` with a private
cache and ``-p vol3plugins``): no ground truth of the held-out daemon is used.

Expected: the learned views are proven through the full-image path (never a
FileLayer over the descriptor) with ``held_out`` False, and the held-out daemon
is proven with ``held_out`` True and ``pid_scope`` ``process``.
"""

from __future__ import annotations

import json
import os
import shutil
import sys
import time
from pathlib import Path

import pytest

from memdiver.core.image.view_descriptor import ProfileRef, ViewDescriptor, ViewKind
from memdiver.app.image_vault_sample import make_vol_runner, vault_sample_from_image
from memdiver.oracles.formats import gocryptfs_gcm
from memdiver.services import synthesize_vol3_plugin

_CORPUS = os.environ.get("MEMDIVER_SECRETS_CORPUS", "")
CAPTURE_DIR = Path(_CORPUS) if _CORPUS else Path("/nonexistent")
STEM = "ubuntu-24.04-secrets-x86-4level-v2b_6.8.0-136-generic"
IMAGE, ISF = CAPTURE_DIR / f"{STEM}.lime", CAPTURE_DIR / f"{STEM}.isf.json"
KIND = "gocryptfs-gcm"
DAEMONS = (11970, 12011, 12056)


def _stock_vol() -> str:
    return shutil.which("vol") or str(Path(sys.executable).with_name("vol"))


pytestmark = pytest.mark.skipif(
    not (all((CAPTURE_DIR / f"{STEM}{ext}").is_file()
             for ext in (".lime", ".isf.json", ".secrets.json", ".meta.json"))
         and Path(_stock_vol()).is_file()),
    reason="set MEMDIVER_SECRETS_CORPUS to the capture v2b directory (and install stock vol)")


@pytest.fixture(scope="module")
def truth():
    rows = json.loads((CAPTURE_DIR / f"{STEM}.secrets.json").read_text())["siblings"]
    return {r["pid"]: r["gocryptfs"] for r in rows if r["group"] == "gocryptfs"}


@pytest.fixture(scope="module")
def work(tmp_path_factory):
    """A private vol cache and a ``-s`` dir holding the capture's ISF under ``linux/``."""
    root = tmp_path_factory.mktemp("r4")
    (root / "sym" / "linux").mkdir(parents=True)
    (root / "sym" / "linux" / f"{STEM}.json").symlink_to(ISF)
    (root / "cache").mkdir()
    return root


def _image_listings_memoised(run):
    """Memoise the image-wide listings (``Files`` takes minutes); per-inode dumps still run."""
    memo = {}

    def cached(plugin, args, out):
        if plugin in ("linux.pagecache.Files", "linux.psaux", "linux.mountinfo"):
            if plugin not in memo:
                memo[plugin] = run(plugin, args, out)
            return memo[plugin]
        return run(plugin, args, out)

    cached.framework = None
    return cached


@pytest.fixture(scope="module")
def vaults(work, truth):
    """Each daemon's vault, recovered from the image's page cache only (the product helper)."""
    run = _image_listings_memoised(make_vol_runner(
        IMAGE, ISF, work, work / "cache", vol_bin=_stock_vol()))
    out = {}
    for pid in truth:
        sample, meta = vault_sample_from_image(
            IMAGE, ISF, pid, "gocryptfs", out_dir=work / "vaults", cache_path=work / "cache",
            runner=run)
        assert sample is not None, meta
        out[pid] = sample
    return out


@pytest.fixture(scope="module")
def views(work):
    """One ``.mdview`` process view per daemon (image sha256 from the capture's meta.json)."""
    meta = json.loads((CAPTURE_DIR / f"{STEM}.meta.json").read_text())
    profile = ProfileRef(str(ISF), sha256=meta.get("isf_sha256"), origin="explicit")
    return {pid: ViewDescriptor(str(IMAGE), meta["dump_sha256"], ViewKind.PROCESS, pid=pid,
                                profile=profile).write(work / f"{pid}.mdview")
            for pid in DAEMONS}


def test_page_cache_vaults_prove_only_their_own_key(vaults, truth):
    pytest.importorskip("cryptography")
    keys = {pid: bytes.fromhex(r["master_key_hex"]) for pid, r in truth.items()}
    for pid, vault in vaults.items():
        oracle = gocryptfs_gcm.build_oracle({}, gocryptfs_gcm.sample_from_vault(str(vault)))
        assert oracle.verify(keys[pid])["status"] == "proven", pid
        assert all(oracle.verify(k)["status"] == "rejected" for p, k in keys.items() if p != pid)


@pytest.mark.parametrize("held", DAEMONS)
def test_held_out_daemon_is_proven_in_the_full_image(tmp_path, held, views, vaults, truth):
    pytest.importorskip("cryptography")
    learned = [pid for pid in DAEMONS if pid != held]
    (tmp_path / "case").mkdir()
    started = time.monotonic()
    result = synthesize_vol3_plugin(
        dump_paths=[str(views[pid]) for pid in learned], name=f"memdiver_gocryptfs_r4_{held}",
        key_hex=[truth[pid]["master_key_hex"] for pid in learned], oracle_kind=KIND,
        oracle_sample_path=[str(vaults[pid]) for pid in learned],
        case_dir=str(tmp_path / "case"), vol_bin=_stock_vol(),
        prove_pids=[held], full_image_sample=str(vaults[held]))
    seconds = round(time.monotonic() - started, 1)
    verdicts = result["verdicts"]
    print(f"R4 held-out {held} (learned {learned}) in {seconds}s:", json.dumps(
        [{k: v.get(k) for k in ("target", "pid", "status", "held_out", "pid_scope",
                                "proven_by_image_sample", "rows", "error")} for v in verdicts]))

    routed, held_out = verdicts[:2], verdicts[2:]
    assert [v.get("view_path") for v in routed] == [str(views[pid]) for pid in learned]
    for verdict, pid in zip(routed, learned):
        assert verdict["target"] == "full_image" and verdict["dump_path"] == str(IMAGE.resolve())
        assert verdict["proven"] is True, verdict
        assert (verdict["pid"], verdict["held_out"], verdict["pid_scope"]) == (pid, False, "process")
        assert " --pid " in f" {verdict['vol_command']} " and "-s " in verdict["vol_command"]
    (verdict,) = held_out
    assert verdict["proven"] is True, verdict
    assert (verdict["pid"], verdict["held_out"], verdict["pid_scope"]) == (held, True, "process")
    assert verdict["proven_by_image_sample"] is True
    assert result["proven"] is True and result["held_out_proven"] is True

    dumps = result["recipe"]["provenance"]["dumps"]
    assert [d["capture"]["pid"] for d in dumps] == learned
    assert {d["capture"]["image_sha256"] for d in dumps} == {verdict["capture_identity"][1]}
    assert not any(truth[pid]["master_key_hex"] in json.dumps(result, default=str)
                   for pid in DAEMONS)

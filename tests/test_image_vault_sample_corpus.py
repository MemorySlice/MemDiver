"""R4c real-data gate: the oracle sample comes from the image's OWN page cache.

``MEMDIVER_SECRETS_CORPUS`` = the acquired-secrets capture dir (unset -> skipped); stock ``vol``
must be installed. For every gocryptfs daemon of capture v2b (4-level) and v2c (LA57)
``app.image_vault_sample.vault_sample_from_image`` must yield a vault sample with no sidecar;
the daemon's ground-truth master key proves on it and another daemon's key is rejected.
Then held-out synthesis (learn on 2 daemons, prove ``--pid`` on the 3rd) runs on v2c, and
cross-image (learn on v2b daemons, prove on a v2c daemon).
"""

from __future__ import annotations

import json
import os
import shutil
import sys
import time
from pathlib import Path

import pytest

from memdiver.app.image_vault_sample import make_vol_runner, vault_sample_from_image
from memdiver.core.image.view_descriptor import ProfileRef, ViewDescriptor, ViewKind
from memdiver.oracles.formats import gocryptfs_gcm
from memdiver.services import synthesize_vol3_plugin

_CORPUS = os.environ.get("MEMDIVER_SECRETS_CORPUS", "")
CAPTURE_DIR = Path(_CORPUS) if _CORPUS else Path("/nonexistent")
STEMS = {"v2b": "ubuntu-24.04-secrets-x86-4level-v2b_6.8.0-136-generic",
         "v2c": "ubuntu-24.04-secrets-x86-la57-v2c_6.8.0-136-generic"}
DAEMONS = {"v2b": (11970, 12011, 12056), "v2c": (11989, 12032, 12075)}
KIND = "gocryptfs-gcm"


def _stock_vol() -> str:
    return shutil.which("vol") or str(Path(sys.executable).with_name("vol"))


pytestmark = pytest.mark.skipif(
    not (all((CAPTURE_DIR / f"{stem}{ext}").is_file() for stem in STEMS.values()
             for ext in (".lime", ".isf.json", ".secrets.json", ".meta.json"))
         and Path(_stock_vol()).is_file()),
    reason="set MEMDIVER_SECRETS_CORPUS to the v2b + v2c capture directory (and install stock vol)")


def _path(tag: str, ext: str) -> Path:
    return CAPTURE_DIR / f"{STEMS[tag]}{ext}"


@pytest.fixture(scope="module")
def truth():
    out = {}
    for tag in STEMS:
        rows = json.loads(_path(tag, ".secrets.json").read_text())["siblings"]
        out[tag] = {r["pid"]: r["gocryptfs"] for r in rows if r["group"] == "gocryptfs"}
    return out


@pytest.fixture(scope="module")
def work(tmp_path_factory):
    return tmp_path_factory.mktemp("r4c")


def _listing_cached(run):
    """Memoise the image-wide listings (a ``Files`` run is minutes): per-pid dumps still run."""
    memo = {}

    def cached(plugin, args, out):
        if plugin not in ("linux.pagecache.Files", "linux.psaux", "linux.mountinfo"):
            return run(plugin, args, out)
        if plugin not in memo:
            memo[plugin] = run(plugin, args, out)
        return memo[plugin]

    cached.framework = None
    return cached


@pytest.fixture(scope="module")
def samples(work):
    """``{(tag, pid): (sample_dir, meta)}`` straight from the product helper."""
    out = {}
    for tag, pids in DAEMONS.items():
        run = _listing_cached(make_vol_runner(
            _path(tag, ".lime"), _path(tag, ".isf.json"), work / tag, work / "cache" / tag,
            vol_bin=_stock_vol()))
        for pid in pids:
            started = time.monotonic()
            sample, meta = vault_sample_from_image(
                _path(tag, ".lime"), _path(tag, ".isf.json"), pid, "gocryptfs",
                out_dir=work / tag, cache_path=work / "cache" / tag, runner=run)
            meta["seconds"] = round(time.monotonic() - started, 1)
            out[(tag, pid)] = (sample, meta)
    return out


@pytest.fixture(scope="module")
def views(work):
    out = {}
    for tag, pids in DAEMONS.items():
        meta = json.loads(_path(tag, ".meta.json").read_text())
        profile = ProfileRef(str(_path(tag, ".isf.json")), sha256=meta.get("isf_sha256"), origin="explicit")
        for pid in pids:
            out[(tag, pid)] = ViewDescriptor(
                str(_path(tag, ".lime")), meta["dump_sha256"], ViewKind.PROCESS, pid=pid,
                profile=profile).write(work / f"{tag}_{pid}.mdview")
    return out


def _sym_dir(work: Path, tag: str) -> Path:
    (work / "sym" / tag / "linux").mkdir(parents=True, exist_ok=True)
    link = work / "sym" / tag / "linux" / f"{STEMS[tag]}.json"
    if not link.exists():
        link.symlink_to(_path(tag, ".isf.json"))
    return work / "sym" / tag


@pytest.mark.parametrize("tag", sorted(STEMS))
def test_every_daemon_yields_a_sample_that_proves_only_its_own_key(tag, samples, truth, capsys):
    pytest.importorskip("cryptography")
    keys = {pid: bytes.fromhex(r["master_key_hex"]) for pid, r in truth[tag].items()}
    for pid in DAEMONS[tag]:
        sample, meta = samples[(tag, pid)]
        print("R4c sample", tag, pid, {k: meta.get(k) for k in (
            "ok", "file", "inode", "resident_pages", "cipher_dir_source", "reason", "seconds")})
        assert sample is not None, meta
        assert meta["ok"] and meta["resident_pages"] >= 1 and meta["cipher_dir_source"] in ("mountinfo", "argv")
        oracle = gocryptfs_gcm.build_oracle({}, gocryptfs_gcm.sample_from_vault(str(sample)))
        assert oracle.verify(keys[pid])["status"] == "proven", pid
        assert all(oracle.verify(k)["status"] == "rejected" for p, k in keys.items() if p != pid)


def _synthesize(tmp_path, name, learned, held, held_tag, samples, views, truth_by_view, work,
                learned_tag):
    (tmp_path / "case").mkdir(exist_ok=True)
    started = time.monotonic()
    result = synthesize_vol3_plugin(
        dump_paths=[str(views[(learned_tag, p)]) for p in learned], name=name,
        key_hex=[truth_by_view[learned_tag][p]["master_key_hex"] for p in learned],
        oracle_kind=KIND, oracle_sample_path=[str(samples[(learned_tag, p)][0]) for p in learned],
        case_dir=str(tmp_path / "case"), vol_bin=_stock_vol(), prove_pids=[held],
        full_image=str(_path(held_tag, ".lime")), symbol_dirs=[str(_sym_dir(work, held_tag))],
        full_image_sample=str(samples[(held_tag, held)][0]))
    print(f"R4c {name} learned={learned} held={held_tag}/{held} in {round(time.monotonic() - started, 1)}s:",
          json.dumps([{k: v.get(k) for k in ("pid", "status", "proven", "held_out", "pid_scope",
                                             "proven_by_image_sample", "error")}
                      for v in result["verdicts"]], default=str))
    return result


def _assert_held_out_proven(result, held, truth_by_view):
    verdict = result["verdicts"][-1]
    assert verdict["proven"] is True, verdict
    assert (verdict["pid"], verdict["held_out"], verdict["pid_scope"]) == (held, True, "process")
    assert verdict["proven_by_image_sample"] is True
    assert result["proven"] is True and result["held_out_proven"] is True
    text = json.dumps(result, default=str)
    assert not any(r["master_key_hex"] in text for by in truth_by_view.values() for r in by.values())


@pytest.mark.parametrize("held", DAEMONS["v2c"])
def test_v2c_held_out_rotation_is_proven_in_the_la57_image(tmp_path, held, samples, views, truth, work):
    pytest.importorskip("cryptography")
    learned = [p for p in DAEMONS["v2c"] if p != held]
    result = _synthesize(tmp_path, f"memdiver_gocryptfs_r4c_{held}", learned, held, "v2c",
                         samples, views, truth, work, "v2c")
    _assert_held_out_proven(result, held, truth)


def test_cross_image_plugin_learned_on_v2b_is_proven_on_v2c(tmp_path, samples, views, truth, work):
    pytest.importorskip("cryptography")
    learned, held = list(DAEMONS["v2b"][:2]), DAEMONS["v2c"][0]
    result = _synthesize(tmp_path, "memdiver_gocryptfs_r4c_cross", learned, held, "v2c",
                         samples, views, truth, work, "v2b")
    _assert_held_out_proven(result, held, truth)

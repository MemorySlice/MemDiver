"""R4b real-data gate: the ``pointer_path`` locator on sibling SSH sessions (captures v2b/v2c).

``MEMDIVER_SECRETS_CORPUS`` = absolute path of the acquired-secrets capture dir (unset ->
skipped); stock ``vol`` must be installed. The byte-pattern anchor cannot be learned from
the OpenSSH sessions (two heap-layout families; an AES key is followed by its varying
schedule), and the memory-only ``derived-state`` oracle proves ANY live AES key of sshd
(six are live), so the key's ROLE must come from structure: the pointer path

    sshd+0xe1f90 -> +0x0 -> +0x158 (c2s) / +0x160 (s2c) -> +0x20 (enc) / +0x40 (mac) -> key

* **OpenSSH held-out:** learned from 11794, 11892, 11848 (both layout families) with the
  ground-truth key of one kind, proven with ``--pid 11948`` in the full v2b image by
  ``derived-state`` (``aes`` / ``hmac-sha256``); the ground-truth key only filters rows.
  Every proven row carries the kind's label.
* **Cross-image:** the same plugin, run on v2c (LA57, other ASLR, other keys), proves each
  of the four OpenSSH sessions' own key under the right label.
* **dropbear:** learned on 3 sessions, run on the 4th; MAC keys have no resident derived
  state, so the row is ``unverified`` and checked against ground truth (GT-checked).
"""

from __future__ import annotations

import dataclasses
import json
import os
import shutil
import sys
from pathlib import Path

import pytest

from memdiver.core.image.view_descriptor import ProfileRef, ViewDescriptor, ViewKind
from memdiver.engine import vol3_subproc
from memdiver.services import synthesize_vol3_plugin, vol3_plugin_dir

_CORPUS = os.environ.get("MEMDIVER_SECRETS_CORPUS", "")
CAPTURE_DIR = Path(_CORPUS) if _CORPUS else Path("/nonexistent")
V2B = "ubuntu-24.04-secrets-x86-4level-v2b_6.8.0-136-generic"
V2C = "ubuntu-24.04-secrets-x86-la57-v2c_6.8.0-136-generic"
OPENSSH_LEARN, OPENSSH_HELD = (11794, 11892, 11848), 11948
OPENSSH_V2C = (11827, 11917, 11869, 11967)
DROPBEAR_LEARN, DROPBEAR_HELD = (11642, 11653, 11664), 11675
SSH_KINDS = ("enc_c2s", "enc_s2c", "mac_c2s", "mac_s2c")
CHAIN = {"enc": "aes", "mac": "hmac-sha256"}
#: The path R0c measured (identical in all four v2b sessions).
EXPECTED = {"enc_c2s": "sshd+0xe1f90 -> +0x0 -> +0x158 -> +0x20 -> key+0x0",
            "enc_s2c": "sshd+0xe1f90 -> +0x0 -> +0x160 -> +0x20 -> key+0x0",
            "mac_c2s": "sshd+0xe1f90 -> +0x0 -> +0x158 -> +0x40 -> key+0x0",
            "mac_s2c": "sshd+0xe1f90 -> +0x0 -> +0x160 -> +0x40 -> key+0x0"}
VOL_TIMEOUT_S = 3600


def _stock_vol() -> str:
    return shutil.which("vol") or str(Path(sys.executable).with_name("vol"))


def _have(stem: str) -> bool:
    return all((CAPTURE_DIR / f"{stem}{ext}").is_file()
               for ext in (".lime", ".isf.json", ".secrets.json", ".meta.json"))


pytestmark = pytest.mark.skipif(
    not (_have(V2B) and Path(_stock_vol()).is_file()),
    reason="set MEMDIVER_SECRETS_CORPUS to the acquired-secrets directory (and install stock vol)")


def _sidecar(stem: str) -> dict:
    rows = json.loads((CAPTURE_DIR / f"{stem}.secrets.json").read_text())["siblings"]
    return {r["pid"]: r for r in rows}


def _key(stem: str, pid: int, kind: str) -> str:
    what, direction = kind.split("_")
    return _sidecar(stem)[pid]["ssh"]["session_keys"][direction][f"{what}_key_hex"]


def _gt_vas(stem: str, pid: int, kind: str) -> set:
    return {int(f["va"], 16) for f in _sidecar(stem)[pid]["frames"] if f["secret"] == kind}


def _label(detail: str):
    return detail.split("; path ", 1)[1].split(";", 1)[0] if "; path " in detail else None


@pytest.fixture(scope="module")
def work(tmp_path_factory):
    """A private vol cache and per-image ``-s`` dirs holding the ISF under ``linux/``."""
    root = tmp_path_factory.mktemp("r4b")
    for stem in (V2B, V2C):
        (root / stem / "linux").mkdir(parents=True)
        (root / stem / "linux" / f"{stem}.json").symlink_to(CAPTURE_DIR / f"{stem}.isf.json")
    (root / "cache").mkdir()
    return root


def _views(work: Path, pids) -> list:
    meta = json.loads((CAPTURE_DIR / f"{V2B}.meta.json").read_text())
    profile = ProfileRef(str(CAPTURE_DIR / f"{V2B}.isf.json"), sha256=meta.get("isf_sha256"),
                         origin="explicit")
    return [str(ViewDescriptor(str(CAPTURE_DIR / f"{V2B}.lime"), meta["dump_sha256"],
                               ViewKind.PROCESS, pid=pid, profile=profile)
                .write(work / f"{pid}.mdview")) for pid in pids]


def _synth(work: Path, name: str, kind: str, learn, **extra) -> dict:
    case = work / f"case_{name}"
    case.mkdir(exist_ok=True)
    return synthesize_vol3_plugin(
        dump_paths=_views(work, learn), name=name, key_hex=[_key(V2B, p, kind) for p in learn],
        oracle_kind="derived-state", oracle_params={"chain": CHAIN[kind.split("_")[0]]},
        case_dir=str(case), vol_bin=_stock_vol(), verify_on=(), symbol_dirs=[str(work / V2B)],
        locator="pointer_path", key_label=kind, **extra)


def _rows(work: Path, stem: str, result: dict, pids, *args: str) -> list:
    target = f"{result['recipe']['name']}.{result['recipe']['class_name']}"
    launcher = vol3_subproc.resolve_launcher(vol_bin=_stock_vol())
    spec = dataclasses.replace(vol3_subproc.named_plugin_spec(
        target, CAPTURE_DIR / f"{stem}.lime",
        plugin_dirs=[Path(vol3_plugin_dir()["path"]), Path(result["plugin_dir"])],
        symbol_dirs=[work / stem], plugin_args=["--pid", *map(str, pids), *args]),
        cache_path=str(work / "cache"))
    return vol3_subproc.run_vol(launcher, spec, timeout=VOL_TIMEOUT_S).raise_for_status().rows


@pytest.fixture(scope="module")
def openssh(work):
    """One held-out synthesis per OpenSSH key kind (shared by the cross-image test)."""
    return {kind: _synth(work, f"memdiver_r4b_{kind}", kind, OPENSSH_LEARN,
                         prove_pids=[OPENSSH_HELD], full_image_key_hex=_key(V2B, OPENSSH_HELD, kind))
            for kind in SSH_KINDS}


@pytest.mark.parametrize("kind", SSH_KINDS)
def test_openssh_held_out_session_is_proven_under_its_role(openssh, work, kind):
    result = openssh[kind]
    assert result["recipe"]["locators"][0]["kind"] == "pointer_path"
    assert EXPECTED[kind] in result["recipe"]["provenance"]["pointer_paths"]
    (verdict,) = [v for v in result["verdicts"] if v.get("pid") == OPENSSH_HELD]
    assert verdict["proven"] and verdict["held_out"] and verdict["pid_scope"] == "process"
    assert {h["label"] for h in verdict["proven_hits"]} == {kind}
    assert {h["key_offset"] for h in verdict["proven_hits"]} <= _gt_vas(V2B, OPENSSH_HELD, kind)
    # Without the ground-truth filter: every proven row is that key, under that label.
    proven = [r for r in _rows(work, V2B, result, [OPENSSH_HELD])
              if r["Proven"].startswith("oracle:")]
    assert proven and all(r["KeyHex"] == _key(V2B, OPENSSH_HELD, kind) for r in proven)
    assert {_label(r["Detail"]) for r in proven} == {kind}


@pytest.mark.skipif(not _have(V2C), reason="capture v2c (LA57) is not in the corpus")
@pytest.mark.parametrize("kind", SSH_KINDS)
def test_the_v2b_plugin_proves_every_v2c_session_under_its_role(openssh, work, kind):
    rows = _rows(work, V2C, openssh[kind], OPENSSH_V2C, "--oracle-budget", "120")
    for pid in OPENSSH_V2C:
        proven = [r for r in rows if r["Scope"] == f"process:{pid}"
                  and r["Proven"].startswith("oracle:")]
        assert proven, (kind, pid)
        assert all(r["KeyHex"] == _key(V2C, pid, kind) for r in proven), (kind, pid)
        assert {_label(r["Detail"]) for r in proven} == {kind}, (kind, pid)


@pytest.mark.parametrize("kind", ("mac_c2s", "mac_s2c"))
def test_dropbear_mac_key_is_reached_by_its_path_gt_checked(work, kind):
    result = _synth(work, f"memdiver_r4b_dropbear_{kind}", kind, DROPBEAR_LEARN)
    rows = _rows(work, V2B, result, [DROPBEAR_HELD], "--show-unverified", "--oracle-budget", "5")
    mine = [r for r in rows if _label(r["Detail"]) == kind]
    assert mine and all(r["KeyHex"] == _key(V2B, DROPBEAR_HELD, kind) for r in mine)

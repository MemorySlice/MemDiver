"""C-REF1: the referee on the REAL acquired-secrets corpus (skips without it).

Needs ``MEMDIVER_SECRETS_CORPUS`` (captures + ``.secrets.json`` sidecars) and a stock ``vol``
(``MEMDIVER_VOL3_VOL`` / ``MEMDIVER_VOL3_BIN`` / the one beside this interpreter);
``MEMDIVER_VOL3_ALT_VOL_PY`` adds the second tree, and every check then holds on both.

* **The referee agrees with the gate.** Our ``linux.dmcrypt``, scored through the referee on
  capture v4level, reaches recall 1.0 with 0 false rows against the sidecar's three volume
  keys: what ``test_C_DM1_dmcrypt_keys_byte_exact`` asserts.
* **A deliberately wrong plugin scores 0, and does not crash.** The synthesized gocryptfs
  sample plugin, given the capture's own vault as its oracle sample, proves the master key
  (positive control, recall 1.0). The same file with its key offset shifted by 8 bytes is
  scored recall 0 with ``exit ok`` and no exception: the referee separates a right plugin
  from a wrong one on the same data, which a "did it run" check cannot.
"""

from __future__ import annotations

import os
import shutil
import tarfile
from pathlib import Path

import pytest

from memdiver.engine.vol3_referee import claim_check
from memdiver.engine.vol3_referee_specs import BUILTIN_SPECS

REPO = Path(__file__).resolve().parents[1]
CORPUS = Path(os.environ.get("MEMDIVER_SECRETS_CORPUS", "") or "/nonexistent")
STEM_4LEVEL = "ubuntu-24.04-secrets-x86-4level_6.8.0-136-generic"
STEM_V2B = "ubuntu-24.04-secrets-x86-4level-v2b_6.8.0-136-generic"
SAMPLE_PLUGIN = REPO / "samples" / "plugins" / "memdiver_gocryptfs.py"
SAMPLE_NAME = "memdiver_gocryptfs.MemDiverSynthGocryptfs"
VAULT = "gocryptfs_cipher"
SHIFTED_KEY_OFFSET = ("\"key_offset\": 64", "\"key_offset\": 72")


def _need(stem: str) -> None:
    missing = [s for s in (".lime", ".secrets.json", ".isf.json") if not (CORPUS / (stem + s)).is_file()]
    if missing:
        pytest.skip(f"MEMDIVER_SECRETS_CORPUS capture {stem} not present (needs {missing})")


def _referee(*args, **kwargs):
    from memdiver.app.tools_vol3_referee import referee_result
    from memdiver.core.service_errors import CapabilityError
    try:
        return referee_result(*args, **kwargs).payload
    except CapabilityError as exc:
        if exc.code == "vol3.referee.no_launcher":
            pytest.skip("no stock vol launcher (MEMDIVER_VOL3_VOL / vol beside this interpreter)")
        raise


def _print(payload) -> None:
    print("\n" + payload["table"])


@pytest.fixture(scope="module")
def dmcrypt_payload():
    _need(STEM_4LEVEL)
    payload = _referee("linux.dmcrypt", str(CORPUS), capture_filter=[STEM_4LEVEL])
    _print(payload)
    return payload


def test_C_REF1_dmcrypt_scores_what_the_gate_asserts(dmcrypt_payload):
    import json
    truth = json.loads((CORPUS / (STEM_4LEVEL + ".secrets.json")).read_text())
    assert len(truth["dmcrypt"]) >= 3
    assert claim_check(dmcrypt_payload) == []
    for record in dmcrypt_payload["captures"]:
        assert (record["expected"], record["true_positives"], record["false_rows"]) == (
            len(truth["dmcrypt"]), len(truth["dmcrypt"]), 0), record["tree"]
        assert record["recall"] == 1.0 and record["exit_status"] == "ok"
    assert {r["tree"] for r in dmcrypt_payload["captures"]} >= {"stock"}


@pytest.fixture(scope="module")
def vault(tmp_path_factory):
    """Only the gocryptfs vault of the v2b ``containers.tar``: the plugin's oracle sample."""
    _need(STEM_V2B)
    tar_path = CORPUS / (STEM_V2B + ".containers.tar")
    if not tar_path.is_file():
        pytest.skip(f"{tar_path.name} not present")
    dest = tmp_path_factory.mktemp("referee-vault")
    with tarfile.open(tar_path) as archive:
        members = [m for m in archive.getmembers() if m.name == VAULT or m.name.startswith(VAULT + "/")]
        archive.extractall(dest, members=members, filter="data")
    return dest / VAULT


def _mount_daemon_pid() -> int:
    for line in (CORPUS / (STEM_V2B + ".ps_at_dump.txt")).read_text().splitlines():
        parts = line.split(None, 7)
        if len(parts) == 8 and parts[1].isdigit() and parts[7].startswith("/usr/bin/gocryptfs"):
            return int(parts[1])
    pytest.skip("no gocryptfs daemon in ps_at_dump")


def _gocryptfs_spec(vault_dir: Path) -> dict:
    spec = dict(BUILTIN_SPECS[SAMPLE_NAME])
    spec["plugin_args"] = ["--pid", str(_mount_daemon_pid()), "--oracle-sample", str(vault_dir)]
    return spec


def test_C_REF1_right_gocryptfs_plugin_scores_one_and_a_shifted_copy_scores_zero(vault, tmp_path):
    spec = _gocryptfs_spec(vault)
    right = _referee(SAMPLE_NAME, str(CORPUS), spec, capture_filter=[STEM_V2B])
    _print(right)
    assert claim_check(right) == []  # recall 1.0, no false row, every run ok

    wrong_dir = tmp_path / "wrong"
    wrong_dir.mkdir()
    source = SAMPLE_PLUGIN.read_text()
    assert source.count(SHIFTED_KEY_OFFSET[0]) == 1
    (wrong_dir / "wrong_gocryptfs.py").write_text(source.replace(*SHIFTED_KEY_OFFSET))
    wrong = _referee(str(wrong_dir / "wrong_gocryptfs.py"), str(CORPUS), spec, capture_filter=[STEM_V2B],
                     allow_plugin_files=True)
    _print(wrong)
    for record in wrong["captures"]:
        assert record["exit_status"] == "ok", record["stderr_tail"]  # a wrong plugin runs; it just finds nothing
        assert record["expected"] == 1 and record["recall"] == 0.0 and record["false_rows"] >= 0
    problems = claim_check(wrong)
    assert problems and all("recall 0.0" in p for p in problems)

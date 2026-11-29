"""gocryptfs oracle, derived-key modes: content key (+ AES-256 schedules), EME name key, both.

Vaults are generated here with the fixtures' INDEPENDENT sealers (cryptography AEADs and the
reference EME in ``tests/_oracle_gocryptfs_fixtures.py``), never with the oracle or the
``gocryptfs_vault`` primitive under test.
"""

from __future__ import annotations

import base64
import json
import os
import struct
import subprocess
import sys
from pathlib import Path

import pytest

from memdiver.oracles import get_format
from memdiver.oracles.embed import BUNDLE_SOURCES_NAME, inline_source, render_bundle, required_primitives
from memdiver.vol3plugins.linux.secrets import aes
from tests._oracle_gocryptfs_fixtures import (
    EME_INFO,
    FEATURE_FLAGS,
    NONCE_LEN,
    conf_json,
    content_key_ref,
    encrypt_name_ref,
    hkdf_ref,
    seal_block,
)

pytest.importorskip("cryptography")

g = get_format("gocryptfs-gcm")  # binds the primitives (aes, chacha, gocryptfs_vault)
MASTER = bytes(range(7, 39))
NAMES = ("secret.txt", "notes.md", "b")
SCHEDULES = {
    "enc-natural": aes.expand_key,
    "enc-swapped": lambda k: aes.swap_words(aes.expand_key(k)),
    "dec-natural": lambda k: aes.kernel_key_dec(k, "little"),
    "dec-swapped": lambda k: aes.kernel_key_dec(k, "big"),
}
POISON_ALL = (
    "import sys\n"
    'for _blocked in ("memdiver", "cryptography", "Crypto"):\n'
    "    sys.modules[_blocked] = None\n"
)


def _flip(key: bytes) -> bytes:
    return bytes([key[0] ^ 1]) + key[1:]


def _eme_key(master: bytes = MASTER) -> bytes:
    return hkdf_ref(master, EME_INFO, 32)


def write_vault(root: Path, cipher: str = "aes-gcm", master: bytes = MASTER, names=NAMES) -> Path:
    """A gocryptfs vault: conf, diriv, and one content file per (EME-encrypted) name."""
    root.mkdir(parents=True, exist_ok=True)
    (root / "gocryptfs.conf").write_bytes(conf_json(FEATURE_FLAGS[cipher]))
    diriv = os.urandom(16)
    (root / "gocryptfs.diriv").write_bytes(diriv)
    content_key = content_key_ref(master, cipher)
    for i, name in enumerate(names):
        file_id, nonce = os.urandom(16), os.urandom(NONCE_LEN[cipher])
        plaintext = f"file {name}\n".encode() * (i + 1)
        data = struct.pack(">H", 2) + file_id + seal_block(
            cipher, content_key, nonce, plaintext, struct.pack(">Q", 0) + file_id)
        (root / encrypt_name_ref(_eme_key(master), diriv, name)).write_bytes(data)
    return root


@pytest.fixture(params=["aes-gcm", "xchacha"])
def vault(request, tmp_path):
    return request.param, write_vault(tmp_path / "cipher", request.param)


def _oracle(vault_dir: Path, candidate_is: str, names: bool = True):
    return g.build_oracle({"candidate_is": candidate_is}, g.sample_from_vault(str(vault_dir), names=names))


# -- unchanged paths -------------------------------------------------------------------------

def test_master_path_unchanged_and_sample_byte_identical(vault):
    cipher, root = vault
    plain_sample = g.sample_from_vault(str(root))
    assert b'"names"' not in plain_sample
    oracle = g.build_oracle({}, plain_sample)
    proven = oracle.verify(MASTER, {})
    assert proven["status"] == "proven" and "undecided" not in proven
    assert set(proven["derived"]) == {"cipher", "candidate_is", "hkdf", "backend", "content_key_hex",
                                      "file_id_hex", "block_no", "plaintext_len", "plaintext_sha256"}
    assert oracle.verify(_flip(MASTER), {}) == {
        "status": "rejected", "kind": g.KIND, "detail": f"{cipher} tag mismatch on block 0", "derived": {}}
    assert oracle.candidate_lengths == (32,) and oracle.unique is True


def test_content_key_32_bytes_unchanged(vault):
    cipher, root = vault
    oracle = _oracle(root, "content", names=False)
    key = content_key_ref(MASTER, cipher)
    verdict = oracle.verify(key, {})
    assert verdict["status"] == "proven" and "schedule_encoding" not in verdict["derived"]
    assert "role" not in verdict["derived"]
    assert oracle.verify(_flip(key), {})["status"] == "rejected"


# -- content key schedules ---------------------------------------------------------------------

@pytest.mark.parametrize("encoding", sorted(SCHEDULES))
def test_aes_gcm_content_schedule_proven(tmp_path, encoding):
    root = write_vault(tmp_path / "cipher", "aes-gcm")
    oracle = _oracle(root, "content", names=False)
    assert oracle.candidate_lengths == (32, 240)
    key = content_key_ref(MASTER, "aes-gcm")
    verdict = oracle.verify(SCHEDULES[encoding](key), {})
    assert verdict["status"] == "proven", verdict
    assert verdict["derived"]["schedule_encoding"] == encoding
    assert verdict["derived"]["content_key_hex"] == key.hex()
    assert oracle.verify(SCHEDULES[encoding](_flip(key)), {})["status"] == "rejected"
    broken = bytearray(SCHEDULES[encoding](key))
    broken[200] ^= 4
    assert oracle.verify(bytes(broken), {})["status"] == "rejected"


def test_xchacha_content_lengths_have_no_schedule(tmp_path):
    oracle = _oracle(write_vault(tmp_path / "c", "xchacha"), "content", names=False)
    assert oracle.candidate_lengths == (32,)
    assert oracle.verify(bytes(240), {})["status"] == "rejected"


# -- EME name key -------------------------------------------------------------------------------

@pytest.mark.parametrize("encoding", ["key"] + sorted(SCHEDULES))
def test_eme_key_and_schedules_proven(vault, encoding):
    _, root = vault
    oracle = _oracle(root, "eme")
    assert oracle.candidate_lengths == (32, 240)
    key = _eme_key()
    candidate = key if encoding == "key" else SCHEDULES[encoding](key)
    verdict = oracle.verify(candidate, {})
    assert verdict["status"] == "proven", verdict
    derived = verdict["derived"]
    assert derived["role"] == "eme-names" and derived["key_encoding"] == encoding
    assert sorted(derived["names"]) == sorted(NAMES) and derived["evidence_bits"] >= 40


@pytest.mark.parametrize("wrong", ["master", "content", "flipped", "zero"])
def test_eme_wrong_keys_rejected(vault, wrong):
    cipher, root = vault
    candidate = {"master": MASTER, "content": content_key_ref(MASTER, cipher),
                 "flipped": _flip(_eme_key()), "zero": bytes(32)}[wrong]
    verdict = _oracle(root, "eme").verify(candidate, {})
    assert verdict["status"] == "rejected" and "does not decrypt" in verdict["detail"]


def test_eme_without_names_is_undecided_error(vault):
    _, root = vault
    verdict = _oracle(root, "eme", names=False).verify(_eme_key(), {})
    assert verdict["status"] == "error" and verdict["undecided"] is True


def test_eme_weak_evidence_is_undecided(tmp_path):
    root = write_vault(tmp_path / "c", names=("0123456789abcde",))  # 29.7 bits
    verdict = _oracle(root, "eme").verify(_eme_key(), {})
    assert verdict["status"] == "error" and verdict["undecided"] is True


def test_eme_needs_emenames_and_diriv_flags(tmp_path):
    root = write_vault(tmp_path / "c")
    conf = json.loads((root / "gocryptfs.conf").read_text())
    conf["FeatureFlags"].remove("EMENames")
    (root / "gocryptfs.conf").write_text(json.dumps(conf))
    verdict = _oracle(root, "eme").verify(_eme_key(), {})
    assert verdict["status"] == "error" and "undecided" not in verdict


def test_sample_names_meta_is_validated():
    file_bytes = struct.pack(">H", 2) + bytes(16) + os.urandom(60)
    with pytest.raises(ValueError):
        g.make_sample(file_bytes, conf_json(FEATURE_FLAGS["aes-gcm"]), names={"diriv": b"short", "names": []})
    sample = g.make_sample(file_bytes, conf_json(FEATURE_FLAGS["aes-gcm"]),
                           names={"diriv": bytes(16), "names": ["abc"]})
    assert g.parse_sample(sample)["meta"]["names"] == {"diriv": "00" * 16, "names": ["abc"], "raw64": True}
    bad = sample.replace(b'"raw64":true', b'"raw64":"tr"')  # same length, wrong type
    with pytest.raises(ValueError):
        g.parse_sample(bad)


# -- derived mode ---------------------------------------------------------------------------

def test_derived_labels_the_role(vault):
    cipher, root = vault
    oracle = _oracle(root, "derived")
    assert oracle.unique is False
    content = oracle.verify(content_key_ref(MASTER, cipher), {})
    assert content["status"] == "proven" and content["derived"]["role"] == "content"
    eme = oracle.verify(_eme_key(), {})
    assert eme["status"] == "proven" and eme["derived"]["role"] == "eme-names"
    assert oracle.verify(aes.kernel_key_dec(_eme_key()), {})["derived"]["role"] == "eme-names"
    rejected = oracle.verify(bytes(32), {})
    assert rejected["status"] == "rejected" and "content:" in rejected["detail"]


def test_derived_without_names_content_still_proves(vault):
    cipher, root = vault
    oracle = _oracle(root, "derived", names=False)
    assert oracle.verify(content_key_ref(MASTER, cipher), {})["derived"]["role"] == "content"
    other = oracle.verify(_eme_key(), {})
    assert other["status"] == "error" and other["undecided"] is True


# -- backends, primitives, inlining -----------------------------------------------------------

def test_pure_python_backend_gives_the_same_verdicts(vault, monkeypatch):
    cipher, root = vault
    keys = [MASTER, _eme_key(), aes.expand_key(_eme_key()), content_key_ref(MASTER, cipher), bytes(32)]
    fast = [(_oracle(root, "derived").verify(k, {})["status"]) for k in keys]
    monkeypatch.setenv("MEMDIVER_PUREPY_CRYPTO", "1")
    oracle = _oracle(root, "derived")
    assert [oracle.verify(k, {})["status"] for k in keys] == fast
    assert oracle.verify(_eme_key(), {})["derived"]["backend"] == "pure-python"
    assert g.select_block_backend()[0] == "pure-python"


def test_required_primitives_hook():
    assert required_primitives(g, [({}, (32,))]) == ("aes", "chacha")
    assert required_primitives(g, [({"candidate_is": "content"}, (32,))]) == ("aes", "chacha")
    full = ("aes", "chacha", "gocryptfs_vault")
    assert required_primitives(g, [({"candidate_is": "content"}, (32, 240))]) == full
    assert required_primitives(g, [({"candidate_is": "eme"}, (32,))]) == full
    assert required_primitives(g, [({"candidate_is": "derived"}, (32,))]) == full
    assert required_primitives(g, [(None, (32,))]) == full  # a sampled spec: unknown params


def test_missing_vault_primitive_is_an_error_verdict(vault, monkeypatch):
    cipher, root = vault
    oracle = _oracle(root, "derived")
    monkeypatch.delitem(vars(g), "gocryptfs_vault")
    assert oracle.verify(MASTER[:31] + b"\x00", {})["status"] in ("rejected", "error")
    verdict = oracle.verify(_eme_key(), {})
    assert verdict["status"] in ("error", "rejected") and "gocryptfs_vault" in verdict["detail"]
    assert _oracle(root, "master", names=False).verify(MASTER, {})["status"] == "proven"


def _run_isolated(tmp_path: Path, text: str) -> str:
    script = tmp_path / "plugin_like.py"
    script.write_text(text, encoding="utf-8")
    result = subprocess.run([sys.executable, "-I", script.name], cwd=tmp_path,
                            capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr
    return result.stdout


def test_inlined_bundle_proves_derived_keys_stdlib_only(tmp_path):
    root = write_vault(tmp_path / "cipher", "aes-gcm")
    sample = g.sample_from_vault(str(root), names=True)
    assert [p.name for p in inline_source(
        "gocryptfs-gcm", uses=[({"candidate_is": "derived"}, (32, 240))]).primitives] == [
        "aes", "chacha", "gocryptfs_vault"]
    keys = [content_key_ref(MASTER, "aes-gcm"), aes.kernel_key_dec(_eme_key()), bytes(32)]
    driver = (
        "import base64\n"
        f'fmt = load_inlined("gocryptfs-gcm", {BUNDLE_SOURCES_NAME})\n'
        f'oracle = fmt.build_oracle({{"candidate_is": "derived"}}, '
        f'base64.b64decode("{base64.b64encode(sample).decode()}"))\n'
        f"for hexkey in {[k.hex() for k in keys]!r}:\n"
        "    v = oracle.verify(bytes.fromhex(hexkey), {})\n"
        '    print(v["status"], v["derived"].get("role"), v["derived"].get("backend"))\n'
    )
    out = _run_isolated(tmp_path, POISON_ALL + render_bundle(["gocryptfs-gcm"]) + driver)
    assert out.splitlines() == [
        "proven content pure-python", "proven eme-names pure-python", "rejected None None"]

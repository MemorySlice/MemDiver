"""The stdlib ``gocryptfs_vault`` primitive: EME, gocryptfs names, AES-256 schedules, vault IO.

EME is cross-checked against an INDEPENDENT implementation written here (the rfjakob/eme
reference over ``cryptography`` ECB), so a bug shared by builder and checker cannot hide.
The real-corpus known answer runs only when the gocryptfs dataset is present; no key
bytes are ever printed.
"""

from __future__ import annotations

import hmac
import json
import os
import struct
from pathlib import Path

import pytest

from memdiver.vol3plugins.linux.secrets import aes
from memdiver.vol3plugins.linux.secrets import gocryptfs_vault as gv
from tests._oracle_gocryptfs_fixtures import eme_ref

pytest.importorskip("cryptography")

KEY = bytes(range(0x20, 0x40))
TWEAK = bytes(range(0xA0, 0xB0))
SPEC = Path.home() / ".cache/memdiver-gate/floors_2026-11-28/specs/gocryptfs_n20.json"


# -- helpers ---------------------------------------------------------------------------

def _pure_pair(key=KEY):
    return gv.aes_block_pair(aes, key, pure=True)


def _hkdf(ikm, info, length=32):
    prk = hmac.digest(bytes(32), ikm, "sha256")
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.digest(prk, block + info + bytes((counter,)), "sha256")
        out, counter = out + block, counter + 1
    return out[:length]


# -- EME -------------------------------------------------------------------------------

@pytest.mark.parametrize("blocks", [1, 2, 5])
def test_eme_matches_the_independent_reference(blocks):
    data = bytes((7 * i + 3) & 0xFF for i in range(16 * blocks))
    enc, dec = _pure_pair()
    sealed = gv.eme_encrypt(enc, dec, TWEAK, data)
    assert sealed == eme_ref(KEY, TWEAK, data, decrypt=False)
    assert gv.eme_decrypt(enc, dec, TWEAK, sealed) == data
    assert eme_ref(KEY, TWEAK, sealed, decrypt=True) == data


def test_eme_round_trip_with_library_and_pure_pairs_agree():
    data = os.urandom(16 * 7)
    fast, pure = gv.aes_block_pair(aes, KEY), _pure_pair()
    assert gv.eme_encrypt(*fast, TWEAK, data) == gv.eme_encrypt(*pure, TWEAK, data)
    assert gv.eme_decrypt(*pure, TWEAK, gv.eme_encrypt(*fast, TWEAK, data)) == data


@pytest.mark.parametrize(("tweak", "size"), [(TWEAK, 0), (TWEAK, 15), (TWEAK, 16 * 129), (b"x", 16)])
def test_eme_refuses_bad_shapes(tweak, size):
    with pytest.raises(ValueError):
        gv.eme_encrypt(*_pure_pair(), tweak, bytes(size))


# -- names -----------------------------------------------------------------------------

def test_pad16_and_unpad16():
    assert gv.pad16(b"abc") == b"abc" + bytes([13]) * 13
    assert gv.pad16(bytes(16)) == bytes(16) + bytes([16]) * 16
    assert gv.unpad16(gv.pad16(b"secret.txt")) == (b"secret.txt", 6)
    assert gv.unpad16(b"a" * 15 + b"\x02") is None  # pad bytes disagree
    assert gv.unpad16(b"a" * 15 + b"\x00") is None
    assert gv.unpad16(b"a" * 15 + b"\x11") is None
    assert gv.unpad16(b"abc") is None


def test_evidence_bits():
    assert gv.name_evidence_bits(gv.pad16(b"secret.txt")) == pytest.approx(48 + 10 * gv.PRINTABLE_BYTE_BITS)
    assert gv.name_evidence_bits(gv.pad16(b"secret.txt")) == pytest.approx(62.45, abs=0.01)
    assert gv.name_evidence_bits(gv.pad16("été".encode())) == pytest.approx(8 * 11 + 1 * gv.PRINTABLE_BYTE_BITS)
    assert gv.name_evidence_bits(b"a" * 15 + b"\x02") == 0.0


@pytest.mark.parametrize("name", [b".", b"..", b"a/b", b"a\x00b", b"\xff\xfe", b""])
def test_invalid_plain_names(name):
    assert not gv.is_valid_plain_name(name)


@pytest.mark.parametrize("raw64", [True, False])
def test_encode_decrypt_name_round_trip(raw64):
    pair = _pure_pair()
    encrypted = gv.encode_name(*pair, TWEAK, "notes.txt", raw64)
    assert encrypted.endswith("==") is (not raw64)
    plain, bits = gv.decrypt_name(*pair, TWEAK, encrypted, raw64)
    assert plain == b"notes.txt" and bits > 40
    assert gv.decrypt_name(*pair, TWEAK, encrypted, not raw64) == (None, 0.0)  # not canonical


def test_check_names_proven_rejected_undecided():
    pair = _pure_pair()
    names = [gv.encode_name(*pair, TWEAK, n) for n in ("secret.txt", "b")]
    assert gv.check_names(*pair, TWEAK, names)["status"] == "proven"
    proven = gv.check_names(*pair, TWEAK, names)
    assert proven["checked"] == 2 and sorted(proven["names"]) == ["b", "secret.txt"]
    wrong = gv.aes_block_pair(aes, bytes(32), pure=True)
    rejected = gv.check_names(*wrong, TWEAK, names)
    assert rejected["status"] == "rejected" and rejected["failed"] == names[0]
    # Name "0123456789abcde" pads with one 0x01 byte: 8 + 15 * 1.44 = 29.7 bits < 40.
    weak = [gv.encode_name(*pair, TWEAK, "0123456789abcde")]
    assert gv.check_names(*pair, TWEAK, weak)["status"] == "undecided"
    assert gv.check_names(*pair, TWEAK, [])["status"] == "undecided"
    assert gv.check_names(*pair, TWEAK, weak, threshold=20)["status"] == "proven"


def test_random_keys_almost_never_accept_a_name():
    pair = _pure_pair()
    names = [gv.encode_name(*pair, TWEAK, "secret.txt")]
    accepted = sum(
        gv.check_names(*gv.aes_block_pair(aes, os.urandom(32)), TWEAK, names)["status"] != "rejected"
        for _ in range(200))
    assert accepted <= 5  # ~1/256 accept a pad; none reach 40 bits


# -- AES-256 schedules -------------------------------------------------------------------

@pytest.mark.parametrize(("encode", "encoding"), [
    (lambda k: k, "key"),
    (aes.expand_key, "enc-natural"),
    (lambda k: aes.swap_words(aes.expand_key(k)), "enc-swapped"),
    (lambda k: aes.kernel_key_dec(k, "little"), "dec-natural"),
    (lambda k: aes.kernel_key_dec(k, "big"), "dec-swapped"),
])
def test_schedule_to_key_all_encodings(encode, encoding):
    for key in (KEY, os.urandom(32)):
        assert gv.aes_key_from_schedule(aes, encode(key)) == (key, encoding)


@pytest.mark.parametrize("encode", [
    aes.expand_key, lambda k: aes.swap_words(aes.expand_key(k)),
    lambda k: aes.kernel_key_dec(k, "little"), lambda k: aes.kernel_key_dec(k, "big"),
])
@pytest.mark.parametrize("bit", [0, 300, 1000, 1919])
def test_flipped_schedule_bit_is_none(encode, bit):
    blob = bytearray(encode(KEY))
    blob[bit // 8] ^= 1 << (bit % 8)
    assert gv.aes_key_from_schedule(aes, bytes(blob)) is None


def test_schedule_other_lengths_are_none():
    assert gv.aes_key_from_schedule(aes, aes.expand_key(KEY[:16])) is None
    assert gv.aes_key_from_schedule(aes, bytes(240)) is None


# -- vault IO ----------------------------------------------------------------------------

def _write_vault(root: Path, names=("secret.txt", "a.txt"), raw64=True):
    flags = ["HKDF", "GCMIV128", "DirIV", "EMENames", "LongNames"] + (["Raw64"] if raw64 else [])
    root.mkdir(parents=True, exist_ok=True)
    (root / "gocryptfs.conf").write_text(json.dumps({"FeatureFlags": flags}))
    diriv = os.urandom(16)
    (root / "gocryptfs.diriv").write_bytes(diriv)
    pair = _pure_pair()
    encrypted = [gv.encode_name(*pair, diriv, n, raw64) for n in names]
    for i, name in enumerate(encrypted):
        (root / name).write_bytes(struct.pack(">H", 2) + os.urandom(16) + os.urandom(40 + 10 * i))
    (root / "gocryptfs.longname.abc").write_bytes(b"x")
    (root / ".DS_Store").write_bytes(b"junk")
    return diriv, encrypted


@pytest.mark.parametrize("raw64", [True, False])
def test_read_vault_dir(tmp_path, raw64):
    diriv, encrypted = _write_vault(tmp_path / "cipher", raw64=raw64)
    vault = gv.read_vault_dir(str(tmp_path / "cipher"))
    assert vault["raw64"] is raw64 and vault["diriv"] == diriv
    assert vault["names"] == sorted(encrypted)
    assert vault["content_file"] == str(tmp_path / "cipher" / encrypted[0])  # smallest
    assert gv.check_names(*_pure_pair(), diriv, vault["names"], raw64)["status"] == "proven"
    assert gv.read_vault_dir(str(tmp_path / "cipher"), max_names=1)["names"] == sorted(encrypted)[:1]


def test_read_vault_dir_without_conf_or_diriv(tmp_path):
    (tmp_path / "v").mkdir()
    vault = gv.read_vault_dir(str(tmp_path / "v"))
    assert vault == {"flags": None, "raw64": True, "diriv": None, "names": [], "content_file": None}


def test_content_block0_and_prove_content_key():
    from cryptography.hazmat.primitives.ciphers import aead

    key, file_id, nonce = os.urandom(32), os.urandom(16), os.urandom(16)
    aad = struct.pack(">Q", 0) + file_id
    data = struct.pack(">H", 2) + file_id + nonce + aead.AESGCM(key).encrypt(nonce, b"hello", aad)
    block0 = gv.content_block0(data, gv.nonce_len_of("aes-gcm", ["GCMIV128"]))
    assert block0[0] == file_id and block0[1] == nonce and block0[3] == aad
    assert gv.prove_content_key(aes.gcm_decrypt, block0, key) == b"hello"
    assert gv.prove_content_key(aes.gcm_decrypt, block0, bytes(32)) is None
    with pytest.raises(ValueError):
        gv.content_block0(b"\x00\x01" + data[2:], 16)


def test_cipher_and_nonce_of_flags():
    assert gv.cipher_of_flags(["XChaCha20Poly1305"]) == "xchacha"
    assert gv.cipher_of_flags(["AESSIV", "GCMIV128"]) == "aes-siv"
    assert gv.cipher_of_flags(None) == "aes-gcm"
    assert gv.nonce_len_of("xchacha", []) == 24
    assert gv.nonce_len_of("aes-gcm", ["GCMIV128"]) == 16
    assert gv.nonce_len_of("aes-gcm", []) == 12


# -- real corpus known answer --------------------------------------------------------------

def _corpus_run():
    if not SPEC.is_file():
        return None
    path = json.loads(SPEC.read_text())["paths"][0]
    run = Path(path).parent
    return run if (run / "cipher" / "gocryptfs.conf").is_file() and (run / "meta.json").is_file() else None


@pytest.mark.skipif(_corpus_run() is None, reason="gocryptfs corpus not present")
def test_real_vault_name_decrypts_under_the_hkdf_eme_key():
    run = _corpus_run()
    master = bytes.fromhex(json.loads((run / "meta.json").read_text())["master_key_hex"])
    eme_key = _hkdf(master, gv.EME_HKDF_INFO)
    vault = gv.read_vault_dir(str(run / "cipher"))
    result = gv.check_names(*gv.aes_block_pair(aes, eme_key, pure=True), vault["diriv"],
                            vault["names"], vault["raw64"])
    assert result["status"] == "proven" and result["names"] == ["secret.txt"]
    assert result["bits"] == pytest.approx(62.45, abs=0.01)
    wrong = gv.check_names(*gv.aes_block_pair(aes, master), vault["diriv"], vault["names"])
    assert wrong["status"] == "rejected"

"""vol3plugins/linux/secrets/openssh_shield.py: find, unshield and prove OpenSSH shielded keys.

Ground truth comes from ``cryptography`` (key pairs, public blobs, AES-256-CTR) through
``tests/_openssh_shield_fixtures.py``, never from the module under test.
"""
import base64
import shutil
import struct
import subprocess

import pytest

pytest.importorskip("cryptography")

from cryptography.hazmat.primitives import serialization  # noqa: E402

from memdiver.vol3plugins.linux.secrets import aes, ed25519, nist_ec  # noqa: E402
from memdiver.vol3plugins.linux.secrets import openssh_shield as shield  # noqa: E402
from tests import _openssh_shield_fixtures as fx  # noqa: E402

SEED = bytes(range(32))


@pytest.fixture(scope="module")
def keys():
    return {"ed25519": fx.ed25519_key(SEED), "p256": fx.ecdsa_key("nistp256"),
            "p384": fx.ecdsa_key("nistp384"), "p521": fx.ecdsa_key("nistp521"),
            "rsa": fx.rsa_key(2048)}


def _prove(private: bytes) -> dict:
    return shield.prove(fx.padded(private), ed25519=ed25519, nist_ec=nist_ec)


def _reader(heap):
    def read(va, length):
        at = va - heap.base
        return bytes(heap.data[at:at + length]) if 0 <= at and at + length <= len(heap.data) else None
    return read


# --------------------------------------------------------------------------- prove


@pytest.mark.parametrize("name", ["ed25519", "p256", "p384", "p521", "rsa"])
def test_every_supported_type_is_proven_with_its_public_blob(keys, name):
    key = keys[name]
    found = _prove(key.private)
    assert found["verdict"] == shield.PROVEN and found["type"] == key.type
    assert found["public_blob"] == key.public_blob and found["fingerprint"] == key.fingerprint
    assert all(ok for _n, ok in found["checks"]) and ("padding", True) in found["checks"]
    assert found["private"] == key.private


def test_sizes_are_bits_or_curve_names(keys):
    assert _prove(keys["ed25519"].private)["size"] == "256"
    assert _prove(keys["p384"].private)["size"] == "nistp384"
    assert _prove(keys["rsa"].private)["size"] == "2048"


def test_flipped_private_scalar_is_rejected_not_proven(keys):
    for name in ("ed25519", "p256", "rsa"):
        private = bytearray(keys[name].private)
        private[-3] ^= 0x01                     # inside the last private field
        found = _prove(bytes(private))
        assert found["verdict"] == shield.REJECTED and found["private"] == b"", name
        assert "failed" in found["detail"]


def test_bad_padding_is_rejected(keys):
    private = keys["ed25519"].private
    data = fx.padded(private)
    tampered = data[:len(private)] + bytes([2]) + data[len(private) + 1:]
    found = shield.prove(tampered, ed25519=ed25519, nist_ec=nist_ec)
    assert found["verdict"] == shield.REJECTED and ("padding", False) in found["checks"]


def test_garbage_is_not_a_key():
    for blob in (bytes(64), b"\x00\x00\x00\x0bssh-ed2551X" + bytes(53), b"\xff" * 32):
        with pytest.raises(ValueError):
            shield.prove(blob, ed25519=ed25519, nist_ec=nist_ec)


def test_unverified_types_are_named_never_proven():
    dss = fx.sshstr(b"ssh-dss") + b"".join(fx.mpint(v) for v in (23, 11, 4, 8, 3))
    sk = (fx.sshstr(b"sk-ssh-ed25519@openssh.com") + fx.sshstr(bytes(32)) + fx.sshstr(b"ssh:")
          + b"\x01" + fx.sshstr(b"handle") + fx.sshstr(b""))
    cert = fx.sshstr(b"ssh-ed25519-cert-v01@openssh.com") + fx.sshstr(b"certificate-blob") + bytes(40)
    for private, words in ((dss, "DSA"), (sk, "security key"), (cert, "certificate")):
        found = shield.prove(fx.padded(private), ed25519=ed25519, nist_ec=nist_ec)
        assert found["verdict"] == shield.UNVERIFIED and words in found["detail"]
        assert found["private"] == b"" and found["fingerprint"].startswith("SHA256:")
    assert shield.prove(fx.padded(sk), ed25519=ed25519, nist_ec=nist_ec)["public_blob"] == (
        fx.sshstr(b"sk-ssh-ed25519@openssh.com") + fx.sshstr(bytes(32)) + fx.sshstr(b"ssh:"))


def test_ecdsa_curve_mismatch_is_rejected(keys):
    private = keys["p256"].private.replace(b"\x00\x00\x00\x08nistp256", b"\x00\x00\x00\x08nistp384", 1)
    assert _prove(private)["verdict"] == shield.REJECTED


# --------------------------------------------------------------------------- unshield + candidates


def test_unshield_inverts_the_cryptography_shield(keys):
    prekey = bytes(range(256)) * 64
    blob = fx.shield(keys["rsa"].private, prekey)
    assert shield.unshield(aes, prekey, blob) == fx.padded(keys["rsa"].private)
    assert shield.leads_with_key_type(shield.unshield(aes, prekey, blob[:16]))
    flipped = bytes([prekey[0] ^ 1]) + prekey[1:]
    assert not shield.leads_with_key_type(shield.unshield(aes, flipped, blob[:16]))
    with pytest.raises(ValueError):
        shield.unshield(aes, prekey[:-1], blob)


def test_candidates_find_each_planted_struct_and_nothing_in_noise(keys):
    heap = fx.heap_with([keys["ed25519"], keys["p256"], keys["rsa"]])
    found = shield.candidates(heap.data, heap.base)
    assert [c["va"] for c in found] == [p.shield_va for p in heap.planted]
    assert [(c["prekey_va"], c["shielded_va"], c["shielded_len"]) for c in found] == [
        (p.prekey_va, p.shielded_va, p.shielded_len) for p in heap.planted]
    assert shield.candidates(fx.heap_with([]).data, 0x1000) == []


def test_candidates_need_aligned_plausible_members():
    good = struct.pack("<QQQQ", 0x5550_0000_1000, 64, 0x5550_0000_2000, 16384)
    assert len(shield.candidates(bytes(8) + good, 0)) == 1
    assert shield.candidates(bytes(4) + good, 0) == []                       # unaligned
    for bad in ((0x5550_0000_1008, 64), (0x5550_0000_1000, 63), (0, 64), (1 << 60, 64)):
        assert shield.candidates(bytes(8) + struct.pack("<QQQQ", bad[0], bad[1], 0x5550_0000_2000,
                                                         16384), 0) == []


@pytest.mark.parametrize("bit_target", ["prekey", "blob"])
def test_examine_proves_and_a_one_bit_flip_does_not(keys, bit_target):
    heap = fx.heap_with([keys["ed25519"]])
    planted = heap.planted[0]
    (candidate,) = shield.candidates(heap.data, heap.base)
    key = shield.examine(_reader(heap), candidate, aes, ed25519, nist_ec)
    assert key["verdict"] == shield.PROVEN and (shield.STRUCT_PK, True) in key["checks"]
    assert key["va"] == planted.shield_va
    heap.flip(planted.prekey_va + 100 if bit_target == "prekey" else planted.shielded_va + planted.shielded_len - 40)
    key = shield.examine(_reader(heap), candidate, aes, ed25519, nist_ec)
    assert key is None if bit_target == "prekey" else key["verdict"] == shield.REJECTED


def test_struct_public_member_mismatch_rejects_the_key(keys):
    heap = fx.heap_with([keys["ed25519"]])
    planted = heap.planted[0]
    pointer = struct.unpack_from("<Q", heap.data, planted.struct_va + fx.ED25519_PK_AT - heap.base)[0]
    heap.flip(pointer + 5)
    (candidate,) = shield.candidates(heap.data, heap.base)
    key = shield.examine(_reader(heap), candidate, aes, ed25519, nist_ec)
    assert key["verdict"] == shield.REJECTED and (shield.STRUCT_PK, False) in key["checks"]


def test_unreadable_prekey_is_not_a_key(keys):
    heap = fx.heap_with([keys["p256"]])
    (candidate,) = shield.candidates(heap.data, heap.base)
    assert shield.examine(lambda va, n: None, candidate, aes, ed25519, nist_ec) is None


# --------------------------------------------------------------------------- output forms


def test_fingerprint_and_public_line_match_cryptography(keys):
    for key in keys.values():
        line = key.obj.public_key().public_bytes(serialization.Encoding.OpenSSH,
                                                 serialization.PublicFormat.OpenSSH).decode()
        assert shield.public_key_line(key.public_blob) == line
        assert shield.fingerprint(key.public_blob) == key.fingerprint


@pytest.mark.parametrize("name", ["ed25519", "p256", "p521", "rsa"])
def test_exported_private_key_file_loads_with_cryptography(keys, name):
    key = keys[name]
    text = shield.openssh_private_key_file(_prove(key.private)["private"], key.public_blob, "c")
    loaded = serialization.load_ssh_private_key(text.encode(), password=None)
    assert loaded.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption()) == key.obj.private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    assert text == shield.openssh_private_key_file(key.private, key.public_blob, "c")   # deterministic
    assert all(len(line) <= 70 for line in text.splitlines())


@pytest.mark.skipif(shutil.which("ssh-keygen") is None, reason="ssh-keygen not installed")
def test_exported_private_key_file_is_read_by_ssh_keygen(keys, tmp_path):
    key = keys["ed25519"]
    path = tmp_path / "k"
    path.write_text(shield.openssh_private_key_file(key.private, key.public_blob, "c"))
    path.chmod(0o600)
    out = subprocess.run(["ssh-keygen", "-l", "-f", str(path)], capture_output=True, text=True,
                         timeout=30)
    assert out.returncode == 0 and key.fingerprint in out.stdout, out.stderr
    public = subprocess.run(["ssh-keygen", "-y", "-f", str(path)], capture_output=True, text=True,
                            timeout=30).stdout.split()
    assert base64.b64decode(public[1]) == key.public_blob


def test_checks_text_marks_failures():
    assert shield.checks_text([("a", True), ("b", False)]) == "a,!b"
    assert shield.backend() == "pure-python"

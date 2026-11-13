"""aes.py's dm-crypt helpers against ciphertext written by a REAL Linux 6.12 dm-crypt.

``tests/fixtures/dmcrypt_kernel_vectors/vectors.json`` (generator ``make_vectors.py`` next to
it) holds 48 vectors: aes-xts-{plain64,plain,plain64be,essiv:sha256} x 32/48/64-byte keys x
three sector geometries, aes-cbc-{plain64,plain64be,essiv:sha256} x 16/24/32-byte keys, and
equal-half XTS keys.  Every vector must decrypt exactly with ``dm_decrypt_unit`` on BOTH aes.py
backends and with ``dm_decrypt_block`` block by block.
"""

import base64
import hashlib
import json
from pathlib import Path

import pytest

from memdiver.vol3plugins.linux.secrets import aes

PUREPY_ENV = "MEMDIVER_PUREPY_CRYPTO"
FIXTURE = Path(__file__).resolve().parent / "fixtures" / "dmcrypt_kernel_vectors" / "vectors.json"
DOC = json.loads(FIXTURE.read_text(encoding="utf-8"))
VECTORS = DOC["vectors"]


def _stream(label, length):
    """The generator's plaintext stream: SHA-256(seed || label || BE64 counter)."""
    seed, out, counter = DOC["seed"].encode(), bytearray(), 0
    while len(out) < length:
        out += hashlib.sha256(seed + label.encode() + counter.to_bytes(8, "big")).digest()
        counter += 1
    return bytes(out[:length])


def _units(vector):
    """``[(iv_sector, ciphertext unit, expected plaintext unit)]`` for one vector."""
    size = vector["sector_size"]
    ciphertext = base64.b64decode(vector["ciphertext_b64"])
    plaintext = _stream("plain/" + vector["id"], DOC["device_bytes"])
    out = []
    for index in range(len(ciphertext) // size):
        unit = vector["first_unit"] + index
        iv_sector = aes.dm_iv_sector(unit * size // 512, vector["iv_offset"], size,
                                     vector["iv_large_sectors"])
        out.append((iv_sector, ciphertext[index * size:(index + 1) * size],
                    plaintext[unit * size:(unit + 1) * size]))
    return out


@pytest.fixture(params=("cryptography", "pure-python"))
def crypto_backend(request, monkeypatch):
    if request.param == "pure-python":
        monkeypatch.setenv(PUREPY_ENV, "1")
    else:
        pytest.importorskip("cryptography")
        monkeypatch.delenv(PUREPY_ENV, raising=False)
    assert aes.backend() == request.param
    return request.param


def test_fixture_covers_every_spec_and_key_size():
    assert DOC["format"] == "memdiver-dmcrypt-kernel-vectors/1" and DOC["vectors"] and len(VECTORS) == 48
    assert not any(v.get("kernel_rejected") for v in VECTORS)
    xts_specs = {v["spec"] for v in VECTORS if v["spec"].startswith("aes-xts-")}
    assert xts_specs == {"aes-xts-plain64", "aes-xts-plain", "aes-xts-plain64be", "aes-xts-essiv:sha256"}
    for spec in xts_specs:
        assert {v["key_bytes"] for v in VECTORS if v["spec"] == spec} == {32, 48, 64}, spec
    assert {v["key_bytes"] for v in VECTORS if v.get("equal_halves")} == {32, 48, 64}


@pytest.mark.parametrize("vector", VECTORS, ids=[v["id"] for v in VECTORS])
def test_dm_decrypt_unit_matches_the_kernel(crypto_backend, vector):
    key = bytes.fromhex(vector["key"])
    assert len(key) == vector["key_bytes"]
    for iv_sector, unit, plaintext in _units(vector):
        assert aes.dm_decrypt_unit(key, vector["spec"], iv_sector, unit) == plaintext


@pytest.mark.parametrize("vector", VECTORS, ids=[v["id"] for v in VECTORS])
def test_dm_decrypt_block_matches_the_kernel(vector):
    key = bytes.fromhex(vector["key"])
    for iv_sector, unit, plaintext in _units(vector):
        blocks = [aes.dm_decrypt_block(key, vector["spec"], iv_sector, unit, j)
                  for j in range(len(unit) // 16)]
        assert b"".join(blocks) == plaintext


@pytest.mark.parametrize("vector", VECTORS, ids=[v["id"] for v in VECTORS])
def test_a_one_byte_wrong_key_does_not_decrypt(vector):
    key = bytearray.fromhex(vector["key"])
    key[len(key) // 2 - 1] ^= 0x01  # last byte of the data key (key1 for XTS)
    iv_sector, unit, plaintext = _units(vector)[0]
    assert aes.dm_decrypt_unit(bytes(key), vector["spec"], iv_sector, unit) != plaintext

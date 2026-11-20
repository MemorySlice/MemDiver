"""Tests for ``aes.ctr_crypt`` (vol3plugins/linux/secrets/aes.py): AES-CTR with a 128-bit counter.

Every known-answer test runs on three routes -- ``pure=True``, the default (``cryptography``)
and the default with ``MEMDIVER_PUREPY_CRYPTO=1`` -- and a spy on ``_aes_fast`` proves which
route really ran.  The known answers are NIST SP 800-38A F.5.1 and F.5.5 (typed from the
publication); the wrap and carry tests pin the FULL 128-bit counter increment that OpenSSL and
OpenSSH use, against ``cryptography`` and against ECB of explicit counter blocks.
"""

import functools
import hashlib
import os
import random
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from memdiver.vol3plugins.linux.secrets import aes
from tests.test_vol3plugins_secrets_aes import STANDALONE_PRELUDE

PUREPY_ENV = "MEMDIVER_PUREPY_CRYPTO"
SECRETS_DIR = Path(aes.__file__).resolve().parent
RNG = random.Random(0xC7A)

SP800_38A_COUNTER = "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"
SP800_38A_PLAINTEXT = (
    "6bc1bee22e409f96e93d7e117393172a"
    "ae2d8a571e03ac9c9eb76fac45af8e51"
    "30c81c46a35ce411e5fbc1191a0a52ef"
    "f69f2445df4f9b17ad2b417be66c3710"
)
CTR_VECTORS = [  # NIST SP 800-38A appendix F.5: (section, key, ciphertext of the 4 blocks)
    ("F.5.1 CTR-AES128.Encrypt",
     "2b7e151628aed2a6abf7158809cf4f3c",
     "874d6191b620e3261bef6864990db6ce"
     "9806f66b7970fdff8617187bb9fffdff"
     "5ae4df3edbd5d35e5b4f09020db03eab"
     "1e031dda2fbe03d1792170a0f3009cee"),
    ("F.5.5 CTR-AES256.Encrypt",
     "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
     "601ec313775789a5b7a7f504bbf3d228"
     "f443e3ca4d62b59aca84e990cacaf5c5"
     "2b0930daa23de94ce87017ba2d84988d"
     "dfc9c58db67aada613c2dd08457941a6"),
]
VECTOR_IDS = [section.split()[0] for section, _, _ in CTR_VECTORS]
ROUTES = ("pure-keyword", "cryptography", "env-forced-pure")


def _rand(size):
    return bytes(RNG.getrandbits(8) for _ in range(size))


@pytest.fixture(params=ROUTES)
def ctr(request, monkeypatch):
    """``ctr_crypt`` bound to one route; afterwards, assert the fast CTR ran only on its route."""
    fast_ctr_calls = []
    real_fast = aes._aes_fast

    def spy(*args):
        if type(args[2]).__name__ == "CTR":  # ignore the ECB of the references
            fast_ctr_calls.append(args)
        return real_fast(*args)

    monkeypatch.setattr(aes, "_aes_fast", spy)
    if request.param == "env-forced-pure":
        monkeypatch.setenv(PUREPY_ENV, "1")
        function = aes.ctr_crypt
    else:
        if request.param == "cryptography":
            pytest.importorskip("cryptography")
        monkeypatch.delenv(PUREPY_ENV, raising=False)
        pure = request.param == "pure-keyword"
        function = functools.partial(aes.ctr_crypt, pure=pure)
    yield function
    assert bool(fast_ctr_calls) == (request.param == "cryptography")


def _cryptography_ctr(key, counter_block, data):
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    encryptor = Cipher(algorithms.AES(key), modes.CTR(counter_block)).encryptor()
    return encryptor.update(data) + encryptor.finalize()


def _ecb_ctr(key, counter, data):
    """Independent reference: ECB of the explicit counter blocks, XORed in by hand."""
    blocks = -(-len(data) // 16)
    counters = b"".join(((counter + i) % 2 ** 128).to_bytes(16, "big") for i in range(blocks))
    keystream = aes.ecb_encrypt(key, counters)
    return bytes(a ^ b for a, b in zip(data, keystream))


# --------------------------------------------------------------------------- known answers


@pytest.mark.parametrize("section, key_hex, ciphertext_hex", CTR_VECTORS, ids=VECTOR_IDS)
def test_sp800_38a_f5_encrypt_and_decrypt(ctr, section, key_hex, ciphertext_hex):
    key, counter = bytes.fromhex(key_hex), bytes.fromhex(SP800_38A_COUNTER)
    plaintext, ciphertext = bytes.fromhex(SP800_38A_PLAINTEXT), bytes.fromhex(ciphertext_hex)
    assert ctr(key, counter, plaintext) == ciphertext
    assert ctr(key, counter, ciphertext) == plaintext


@pytest.mark.parametrize("section, key_hex, ciphertext_hex", CTR_VECTORS, ids=VECTOR_IDS)
def test_partial_last_block_is_the_prefix_of_the_full_output(ctr, section, key_hex, ciphertext_hex):
    key, counter = bytes.fromhex(key_hex), bytes.fromhex(SP800_38A_COUNTER)
    plaintext, ciphertext = bytes.fromhex(SP800_38A_PLAINTEXT), bytes.fromhex(ciphertext_hex)
    for size in (0, 1, 15, 17, 31, 33, 50, 63):
        assert ctr(key, counter, plaintext[:size]) == ciphertext[:size], size


def test_accepts_bytes_like_arguments(ctr):
    section, key_hex, ciphertext_hex = CTR_VECTORS[0]
    out = ctr(bytearray.fromhex(key_hex), memoryview(bytes.fromhex(SP800_38A_COUNTER)),
              bytearray.fromhex(SP800_38A_PLAINTEXT))
    assert out == bytes.fromhex(ciphertext_hex)


# --------------------------------------------------------------------------- 128-bit counter


@pytest.mark.parametrize("key_size", [16, 24, 32])
def test_counter_wraps_all_ones_to_zero_like_cryptography(ctr, key_size):
    key, data = _rand(key_size), _rand(4 * 16 + 5)
    all_ones = b"\xff" * 16
    out = ctr(key, all_ones, data)
    assert out == _cryptography_ctr(key, all_ones, data)
    assert out == _ecb_ctr(key, 2 ** 128 - 1, data)
    second_keystream = bytes(a ^ b for a, b in zip(out[16:32], data[16:32]))
    assert second_keystream == aes.encrypt_block(key, bytes(16))  # ff..ff + 1 == 00..00


@pytest.mark.parametrize("boundary_bits", [8, 32, 64, 96])
def test_carry_crosses_32_64_and_96_bit_boundaries(ctr, boundary_bits):
    """Not GCM's inc32 or a 64-bit counter: the carry runs through all 16 bytes."""
    key, data = _rand(32), _rand(3 * 16)
    counter = (RNG.getrandbits(128 - boundary_bits) << boundary_bits) | (2 ** boundary_bits - 1)
    counter_block = counter.to_bytes(16, "big")
    out = ctr(key, counter_block, data)
    assert out == _ecb_ctr(key, counter, data)
    assert out == _cryptography_ctr(key, counter_block, data)


def test_random_inputs_identical_on_every_route_and_cryptography(monkeypatch):
    pytest.importorskip("cryptography")
    monkeypatch.delenv(PUREPY_ENV, raising=False)
    for _ in range(24):
        key, counter = _rand(RNG.choice((16, 24, 32))), _rand(16)
        data = _rand(RNG.randrange(0, 200))
        reference = _cryptography_ctr(key, counter, data)
        assert aes.ctr_crypt(key, counter, data) == reference
        assert aes.ctr_crypt(key, counter, data, pure=True) == reference


def test_openssh_shielded_key_style_round_trip(ctr):
    """``sshkey_unshield_private()``: key||iv = SHA-512(prekey)[:48], aes256-ctr, any length."""
    keyiv = hashlib.sha512(_rand(16384)).digest()
    secret = _rand(701)
    sealed = ctr(keyiv[:32], keyiv[32:48], secret)
    assert sealed != secret
    assert ctr(keyiv[:32], keyiv[32:48], sealed) == secret


# --------------------------------------------------------------------------- bad shapes


@pytest.mark.parametrize("route", [True, False], ids=["pure", "default"])
def test_bad_key_or_counter_length_raises(route):
    for key in (b"", bytes(15), bytes(20), bytes(33), bytes(64)):
        with pytest.raises(ValueError):
            aes.ctr_crypt(key, bytes(16), b"data", pure=route)
    for counter in (b"", bytes(12), bytes(15), bytes(17), bytes(32)):
        with pytest.raises(ValueError):
            aes.ctr_crypt(bytes(16), counter, b"data", pure=route)


# --------------------------------------------------------------------------- standalone


STANDALONE_DRIVER = (
    'print(module.ctr_crypt(bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c"), '
    'bytes.fromhex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"), '
    'bytes.fromhex("6bc1bee22e409f96e93d7e117393172aae2d8a57")).hex())\n'
)
STANDALONE_EXPECTED = ["874d6191b620e3261bef6864990db6ce9806f66b"]


def test_aes_runs_ctr_alone_without_cryptography_or_memdiver(tmp_path):
    """A lone copy of aes.py in a fresh ``-I`` interpreter that cannot import cryptography."""
    solo = tmp_path / "solo"
    solo.mkdir()
    copied = solo / "copied_aes.py"
    shutil.copy(SECRETS_DIR / "aes.py", copied)
    env = {key: value for key, value in os.environ.items() if key != PUREPY_ENV}
    result = subprocess.run(
        [sys.executable, "-I", "-c", STANDALONE_PRELUDE + STANDALONE_DRIVER, str(copied)],
        capture_output=True, text=True, cwd=str(solo), env=env, timeout=60,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.split() == ["pure-python"] + STANDALONE_EXPECTED

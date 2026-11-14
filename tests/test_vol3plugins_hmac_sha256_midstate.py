"""Tests for the SHA-256 / HMAC-SHA256 midstate half of vol3plugins/linux/secrets/hkdf_midstate.py.

A candidate HMAC-SHA256 key is proven by finding its inner/outer SHA-256 chaining states
(OpenSSH/OpenSSL keep them as eight little-endian 32-bit words) in process memory.  Every
result is checked against an independent implementation (``hashlib``/``hmac``), against the
FIPS 180-4 "abc" vector, against RFC 4231 HMAC-SHA256 cases 1-2, and the constants against a
from-scratch derivation from the first 64 primes.
"""

import hashlib
import hmac
import math
import random
import struct

import pytest

from memdiver.vol3plugins.linux.secrets import hkdf_midstate as hm

RNG = random.Random(0x256)
KEY_LENGTHS = (0, 16, 32, 64, 100)  # empty, short, one-sided, exactly one block, hashed first
MESSAGE_LENGTHS = (0, 1, 55, 56, 63, 64, 65, 200)  # both sides of every padding boundary
SHA256_IV_WORDS = (
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
)


def _rand(size):
    return bytes(RNG.getrandbits(8) for _ in range(size))


def _first_primes(count):
    primes, candidate = [], 2
    while len(primes) < count:
        if all(candidate % p for p in primes if p * p <= candidate):
            primes.append(candidate)
        candidate += 1
    return primes


def _integer_cube_root(n):
    low, high = 0, 1 << (n.bit_length() // 3 + 1)
    while low < high:
        mid = (low + high + 1) // 2
        low, high = (mid, high) if mid ** 3 <= n else (low, mid - 1)
    return low


def _finish(state, absorbed, tail):
    """Digest of a message whose first ``absorbed`` bytes (whole blocks) are already in ``state``."""
    total_bits = (absorbed + len(tail)) * 8
    padded = tail + b"\x80" + bytes((55 - len(tail)) % 64) + total_bits.to_bytes(8, "big")
    for offset in range(0, len(padded), 64):
        state = hm.sha256_compress(state, padded[offset: offset + 64])
    return struct.pack(">8I", *state)


def _hmac_from_midstates(inner, outer, message):
    return _finish(outer, 64, _finish(inner, 64, message))


def _pad_block(key, pad_byte):
    if len(key) > 64:
        key = hashlib.sha256(key).digest()
    return bytes(byte ^ pad_byte for byte in key.ljust(64, b"\0"))


# --------------------------------------------------------------------------- constants


def test_sha256_constants_match_integer_roots_of_the_first_primes():
    primes = _first_primes(64)
    k = tuple(_integer_cube_root(p << 96) & 0xFFFFFFFF for p in primes)
    iv = tuple(math.isqrt(p << 64) & 0xFFFFFFFF for p in primes[:8])
    assert k == hm._SHA256_K
    assert iv == hm._SHA256_IV == SHA256_IV_WORDS


def test_sha256_constants_have_the_standard_shape():
    assert len(hm._SHA256_K) == 64
    assert (hm._SHA256_K[0], hm._SHA256_K[63]) == (0x428A2F98, 0xC67178F2)


# --------------------------------------------------------------------------- compression


def test_sha256_compress_fips180_abc():
    block = b"abc" + b"\x80" + bytes(52) + (24).to_bytes(8, "big")
    state = hm.sha256_compress(SHA256_IV_WORDS, block)
    assert struct.pack(">8I", *state).hex() == (
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    )


def test_sha256_compress_returns_eight_word_tuple():
    state = hm.sha256_compress(SHA256_IV_WORDS, bytes(64))
    assert isinstance(state, tuple) and len(state) == 8
    assert all(0 <= word <= 0xFFFFFFFF for word in state)


def test_sha256_compress_chains_like_hashlib():
    for size in (0, 1, 55, 56, 63, 64, 65, 119, 120, 1000):
        message = _rand(size)
        assert _finish(SHA256_IV_WORDS, 0, message) == hashlib.sha256(message).digest()


def test_sha256_compress_rejects_bad_shapes():
    with pytest.raises(ValueError):
        hm.sha256_compress(SHA256_IV_WORDS[:7], bytes(64))
    with pytest.raises(ValueError):
        hm.sha256_compress(SHA256_IV_WORDS, bytes(63))
    with pytest.raises(ValueError):
        hm.sha256_compress(SHA256_IV_WORDS, bytes(128))


# --------------------------------------------------------------------------- HMAC midstates


@pytest.mark.parametrize("key_length", KEY_LENGTHS)
def test_midstates_resume_to_hashlib_sha256_over_each_pad_block(key_length):
    key = _rand(key_length)
    inner, outer = hm.hmac_sha256_midstates(key)
    message = _rand(77)
    assert _finish(inner, 64, message) == hashlib.sha256(_pad_block(key, 0x36) + message).digest()
    assert _finish(outer, 64, message) == hashlib.sha256(_pad_block(key, 0x5C) + message).digest()


@pytest.mark.parametrize("key_length", KEY_LENGTHS)
def test_midstates_resume_to_stdlib_hmac(key_length):
    key = _rand(key_length)
    inner, outer = hm.hmac_sha256_midstates(key)
    for size in MESSAGE_LENGTHS:
        message = _rand(size)
        expected = hmac.new(key, message, hashlib.sha256).digest()
        assert _hmac_from_midstates(inner, outer, message) == expected


@pytest.mark.parametrize(
    "key, data, expected",
    [
        pytest.param(
            bytes.fromhex("0b" * 20), b"Hi There",
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7", id="rfc4231-case1",
        ),
        pytest.param(
            b"Jefe", b"what do ya want for nothing?",
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843", id="rfc4231-case2",
        ),
    ],
)
def test_midstates_reproduce_rfc4231_vectors(key, data, expected):
    inner, outer = hm.hmac_sha256_midstates(key)
    assert _hmac_from_midstates(inner, outer, data).hex() == expected


def test_midstates_have_the_expected_shape():
    inner, outer = hm.hmac_sha256_midstates(_rand(32))
    for state in (inner, outer):
        assert isinstance(state, tuple) and len(state) == 8
        assert all(0 <= word <= 0xFFFFFFFF for word in state)
    assert inner != outer


def test_key_over_one_block_is_hashed_first_per_rfc2104():
    long_key = _rand(100)
    assert hm.hmac_sha256_midstates(long_key) == hm.hmac_sha256_midstates(hashlib.sha256(long_key).digest())
    assert hm.hmac_sha256_midstates(long_key) != hm.hmac_sha256_midstates(long_key[:64])


def test_key_of_exactly_one_block_is_used_as_is():
    key = _rand(64)
    assert hm.hmac_sha256_midstates(key) != hm.hmac_sha256_midstates(hashlib.sha256(key).digest())


def test_midstates_accept_any_bytes_like_key():
    key = _rand(32)
    expected = hm.hmac_sha256_midstates(key)
    assert hm.hmac_sha256_midstates(bytearray(key)) == expected
    assert hm.hmac_sha256_midstates(memoryview(key)) == expected


# --------------------------------------------------------------------------- pack_state


def test_pack_state_little_endian_is_the_default_and_matches_openssl_layout():
    words = (0x01020304, 0x05060708, 0x090A0B0C, 0x0D0E0F10, 0, 1, 0xFFFFFFFF, 0xDEADBEEF)
    packed = hm.pack_state(words)
    assert packed == hm.pack_state(words, "little", 4) == struct.pack("<8I", *words)
    assert packed[:4] == bytes((0x04, 0x03, 0x02, 0x01))


def test_pack_state_big_endian_is_digest_byte_order():
    words = (0x01020304, 0x05060708, 0x090A0B0C, 0x0D0E0F10, 0, 1, 0xFFFFFFFF, 0xDEADBEEF)
    packed = hm.pack_state(words, order="big")
    assert packed == struct.pack(">8I", *words)
    assert packed[:4] == bytes((0x01, 0x02, 0x03, 0x04))
    final = hm.sha256_compress(SHA256_IV_WORDS, b"abc" + b"\x80" + bytes(52) + (24).to_bytes(8, "big"))
    assert hm.pack_state(final, "big") == hashlib.sha256(b"abc").digest()


def test_pack_state_le_and_be_are_byte_reversals_per_word():
    inner, _ = hm.hmac_sha256_midstates(_rand(32))
    little, big = hm.pack_state(inner, "little"), hm.pack_state(inner, "big")
    assert len(little) == len(big) == 32
    for offset in range(0, 32, 4):
        assert little[offset: offset + 4] == big[offset: offset + 4][::-1]


def test_pack_state_supports_64_bit_words():
    words = (0x0102030405060708, 0xFFFFFFFFFFFFFFFF, 0, 1, 2, 3, 4, 5)
    assert hm.pack_state(words, "little", 8) == struct.pack("<8Q", *words)
    assert hm.pack_state(words, "big", 8) == struct.pack(">8Q", *words)
    ipad, _ = hm.midstates_from_key(b"key")
    assert hm.pack_state(ipad, "big", 8) == struct.pack(">8Q", *ipad)


def test_pack_state_rejects_bad_arguments():
    with pytest.raises(ValueError):
        hm.pack_state((1,) * 8, order="middle")
    with pytest.raises(ValueError):
        hm.pack_state((1 << 32,) + (0,) * 7)
    with pytest.raises(ValueError):
        hm.pack_state((-1,) + (0,) * 7)
    assert hm.pack_state(()) == b""


def test_packed_midstate_is_findable_in_a_memory_blob():
    key = _rand(32)
    inner, outer = hm.hmac_sha256_midstates(key)
    ctx = hm.pack_state(inner, "little") + hm.pack_state(outer, "little")
    blob = _rand(500) + ctx + _rand(500)
    assert blob.find(hm.pack_state(inner)) == 500
    assert blob.find(hm.pack_state(outer)) == 500 + 32
    wrong_inner, _ = hm.hmac_sha256_midstates(_rand(32))
    assert blob.find(hm.pack_state(wrong_inner)) == -1


# --------------------------------------------------------------------------- SHA-512 side is untouched


@pytest.mark.parametrize("key_length", (0, 20, 64, 128, 131, 200))
def test_sha512_midstates_still_match_stdlib_hmac(key_length):
    key = _rand(key_length)
    ipad_h, opad_h = hm.midstates_from_key(key)
    message = _rand(90)
    assert hm.hmac_sha512_from_midstates(ipad_h, opad_h, message) == hmac.new(key, message, hashlib.sha512).digest()

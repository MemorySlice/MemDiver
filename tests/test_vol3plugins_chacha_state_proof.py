"""``chacha_state_proof``: a ChaCha20 key proven by the cached key-stream block beside it.

Contexts are synthesized in the two real layouts (OpenSSL 3 ``PROV_CHACHA20_CTX``,
libtomcrypt ``chacha_state``) with an INDEPENDENT ChaCha20 (``cryptography``; its 16-byte
nonce is state words 12..15, i.e. counter LE64 || nonce), and checked with the repo's
pure-Python ``chacha`` primitive.
"""

from __future__ import annotations

import hashlib
import os
import struct
from pathlib import Path

import pytest

from memdiver.vol3plugins.linux.secrets import chacha
from memdiver.vol3plugins.linux.secrets import chacha_state_proof as csp
from tests.test_vol3plugins_import_rules import py38_violations

algorithms = pytest.importorskip("cryptography.hazmat.primitives.ciphers.algorithms")
from cryptography.hazmat.primitives.ciphers import Cipher  # noqa: E402

KEY64 = hashlib.sha512(b"chacha state proof ssh key").digest()
K2, K1 = KEY64[:32], KEY64[32:]
NONCE8 = struct.pack(">Q", 15)  # OpenSSH: the sequence number, big-endian
MEMORY_SIZE = 1 << 16


def ref_block(key: bytes, counter: int, nonce8: bytes = NONCE8) -> bytes:
    """Independent ChaCha20 block (OpenSSL via ``cryptography``)."""
    nonce16 = struct.pack("<Q", counter) + nonce8
    return Cipher(algorithms.ChaCha20(key, nonce16), mode=None).encryptor().update(bytes(64))


def openssl_ctx(key: bytes, counter: int, buf: bytes, partial: int = 8) -> bytes:
    """``... key.d[8] | counter[4] | buf[64] | partial_len`` (16 bytes of base before)."""
    return (os.urandom(16) + key + struct.pack("<Q", counter) + NONCE8 + buf
            + struct.pack("<I", partial) + bytes(12))


def libtomcrypt_ctx(key: bytes, counter: int, ksleft: int, ivlen: int = 8,
                    tail_from=None) -> bytes:
    """``input[16] | kstream[64] | ksleft | ivlen | rounds``; kstream's head is stale."""
    if ivlen == 8:
        words = struct.pack("<Q", counter) + NONCE8
        block = ref_block(tail_from or key, counter - 1)
    else:  # 32-bit counter, 12-byte nonce
        nonce12 = b"\x07\0\0\0" + NONCE8
        words = struct.pack("<I", counter) + nonce12
        nonce16 = struct.pack("<I", counter - 1) + nonce12
        block = Cipher(algorithms.ChaCha20(tail_from or key, nonce16),
                       mode=None).encryptor().update(bytes(64))
    kstream = os.urandom(64 - ksleft) + block[64 - ksleft:]
    return (csp.SIGMA + key + words + kstream + struct.pack("<QQi", ksleft, ivlen, 20)
            + bytes(4))


def memory(*placed):
    data = bytearray(os.urandom(MEMORY_SIZE))
    for offset, blob in placed:
        data[offset:offset + len(blob)] = blob
    return bytes(data)


def finder(data: bytes):
    def find(needle):
        hits, pos = [], data.find(needle)
        while pos != -1:
            hits.append(pos)
            pos = data.find(needle, pos + 1)
        return hits
    return find


def reader(data: bytes):
    return csp.reader_from_runs([(0, data)])


def hits_of(data: bytes, key: bytes):
    return csp.half_hits(chacha, finder(data), reader(data), key)


def flip(key: bytes, bit: int = 0) -> bytes:
    out = bytearray(key)
    out[bit // 8] ^= 1 << (bit % 8)
    return bytes(out)


# -- the independent reference and the repo primitive agree ---------------------------------

def test_block_at_matches_the_independent_chacha20():
    for counter in (0, 1, 7, (1 << 32) + 3):
        assert csp.block_at(chacha, K2, counter, struct.unpack("<2I", NONCE8)) == \
            ref_block(K2, counter)


# -- OpenSSL PROV_CHACHA20_CTX --------------------------------------------------------------

@pytest.mark.parametrize("counter, cached", [(1, 1), (3, 3), (2, 0), (5, 4)],
                         ids=["last-block", "last-block-later", "poly-key-block", "previous"])
def test_openssl_layout_is_proven_for_every_cached_block(counter, cached):
    ctx = openssl_ctx(K2, counter, ref_block(K2, cached))
    data = memory((0x1000, ctx))
    hits = hits_of(data, K2)
    assert hits == [{"layout": csp.LAYOUT_OPENSSL, "counter": cached, "compared": 64,
                     "offset": 0x1010}]


def test_openssl_wrong_counter_is_not_proven():
    ctx = openssl_ctx(K2, 3, ref_block(K2, 7))
    assert hits_of(memory((0x1000, ctx)), K2) == []


def test_openssl_wrong_nonce_is_not_proven():
    ctx = openssl_ctx(K2, 1, ref_block(K2, 1, struct.pack(">Q", 16)))
    assert hits_of(memory((0x1000, ctx)), K2) == []


def test_openssl_one_byte_of_the_block_off_is_not_proven():
    ctx = openssl_ctx(K2, 1, flip(ref_block(K2, 1), 511))
    assert hits_of(memory((0x1000, ctx)), K2) == []


# -- libtomcrypt chacha_state ---------------------------------------------------------------

@pytest.mark.parametrize("ksleft", [16, 32, 60, 64])
def test_libtomcrypt_layout_compares_the_tail_only(ksleft):
    data = memory((0x2000, libtomcrypt_ctx(K1, 12, ksleft)))
    assert hits_of(data, K1) == [{"layout": csp.LAYOUT_LIBTOMCRYPT, "counter": 11,
                                  "compared": ksleft, "offset": 0x2010}]


def test_libtomcrypt_12_byte_iv_layout():
    data = memory((0x2000, libtomcrypt_ctx(K1, 4, 40, ivlen=12)))
    hits = hits_of(data, K1)
    assert [h["layout"] for h in hits] == [csp.LAYOUT_LIBTOMCRYPT]


@pytest.mark.parametrize("ksleft", [0, 8, csp.MIN_TAIL_BYTES - 1, 65])
def test_libtomcrypt_too_short_or_bogus_tail_is_not_proof(ksleft):
    ctx = bytearray(libtomcrypt_ctx(K1, 12, 32))
    ctx[16 + 32 + 16 + 64:16 + 32 + 16 + 64 + 8] = struct.pack("<Q", ksleft)
    assert hits_of(memory((0x2000, bytes(ctx))), K1) == []


def test_libtomcrypt_tail_one_bit_off_is_not_proven():
    ctx = bytearray(libtomcrypt_ctx(K1, 12, 32))
    ctx[16 + 32 + 16 + 63] ^= 0x80  # the last kstream byte
    assert hits_of(memory((0x2000, bytes(ctx))), K1) == []


def test_libtomcrypt_wrong_counter_is_not_proven():
    ctx = bytearray(libtomcrypt_ctx(K1, 12, 32))
    ctx[16 + 32:16 + 32 + 8] = struct.pack("<Q", 13)
    assert hits_of(memory((0x2000, bytes(ctx))), K1) == []


def test_libtomcrypt_needs_the_constant_before_the_key():
    ctx = bytearray(libtomcrypt_ctx(K1, 12, 32))
    ctx[0] ^= 1
    assert hits_of(memory((0x2000, bytes(ctx))), K1) == []


# -- keys that are not the context's ------------------------------------------------------

def test_a_one_bit_off_key_is_not_proven():
    data = memory((0x1000, openssl_ctx(K2, 1, ref_block(K2, 1))))
    assert hits_of(data, flip(K2)) == []
    # the off key sitting in a context whose block is the real key's: still nothing
    data = memory((0x1000, openssl_ctx(flip(K2), 1, ref_block(K2, 1))),
                  (0x3000, libtomcrypt_ctx(flip(K1), 12, 32, tail_from=K1)))
    assert hits_of(data, flip(K2)) == [] and hits_of(data, flip(K1)) == []


def test_absent_key_and_bare_key_without_context():
    assert hits_of(memory(), K2) == []
    assert hits_of(memory((0x1000, K2)), K2) == []


def test_key_at_the_very_start_or_end_of_memory_is_skipped_safely():
    data = K2 + os.urandom(64) + K2
    assert hits_of(data, K2) == []


# -- 64-byte SSH keys: per half -------------------------------------------------------------

def _ssh_memory(k2_ctx=True, k1_ctx=True):
    placed = []
    if k2_ctx:
        placed.append((0x1000, openssl_ctx(K2, 1, ref_block(K2, 1))))
    if k1_ctx:
        placed.append((0x4000, libtomcrypt_ctx(K1, 12, 60)))
    return memory(*placed)


def test_ssh_key_is_proven_when_both_halves_are():
    data = _ssh_memory()
    result = csp.prove_key(chacha, finder(data), reader(data), KEY64)
    assert result["proven"] is True
    assert [name for name, _hits in result["halves"]] == ["K2", "K1"]
    assert csp.layouts(result) == [csp.LAYOUT_LIBTOMCRYPT, csp.LAYOUT_OPENSSL]
    assert csp.detail(result) == "derived-state:chacha20-keystream:libtomcrypt+openssl-prov"


@pytest.mark.parametrize("k2_ctx, k1_ctx", [(True, False), (False, True), (False, False)])
def test_ssh_key_with_a_half_missing_is_not_proven(k2_ctx, k1_ctx):
    data = _ssh_memory(k2_ctx, k1_ctx)
    result = csp.prove_key(chacha, finder(data), reader(data), KEY64)
    assert result["proven"] is False
    assert [bool(hits) for _name, hits in result["halves"]] == [k2_ctx, k1_ctx]


def test_a_32_byte_key_is_one_half():
    data = _ssh_memory()
    result = csp.prove_key(chacha, finder(data), reader(data), K2)
    assert result["proven"] and [n for n, _h in result["halves"]] == ["key"]
    assert csp.detail(result) == "derived-state:chacha20-keystream:openssl-prov"


@pytest.mark.parametrize("length", [0, 16, 31, 48, 65])
def test_other_lengths_raise(length):
    with pytest.raises(ValueError):
        csp.prove_key(chacha, finder(b""), reader(b""), bytes(length))


# -- helpers --------------------------------------------------------------------------------

def test_reader_from_runs_reads_inside_one_run_only():
    read = csp.reader_from_runs([(0x9000, b"xyz"), (0x1000, b"abcdef")])
    assert read(0x1002, 3) == b"cde"
    assert read(0x9000, 3) == b"xyz"
    assert read(0x1004, 4) is None and read(0x10, 1) is None


def test_hit_limit_caps_the_occurrences_examined():
    ctx = openssl_ctx(K2, 1, ref_block(K2, 1))
    data = memory((0x1000, ctx), (0x3000, ctx))
    assert len(csp.half_hits(chacha, finder(data), reader(data), K2)) == 2
    assert len(csp.half_hits(chacha, finder(data), reader(data), K2, limit=1)) == 1


def test_module_is_python38_clean():
    assert py38_violations(Path(csp.__file__).read_text(encoding="utf-8")) == []

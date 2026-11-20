"""``chacha_state`` key finder: synthetic OpenSSL-provider / libtomcrypt states."""
from __future__ import annotations

import os
import random
import struct

from memdiver.algorithms.base import AnalysisContext
from memdiver.algorithms.keyfinders.aes_schedule import find_aes_schedules
from memdiver.algorithms.keyfinders.aes_tables import expand_key
from memdiver.algorithms.keyfinders.chacha_state import ChachaStateAlgorithm, find_chacha_states
from memdiver.algorithms.registry import get_registry
from memdiver.vol3plugins.linux.secrets import chacha
from memdiver.vol3plugins.linux.secrets import chacha_state_proof as csp

KEY = random.Random(1).randbytes(32)
KEY2 = random.Random(2).randbytes(32)
NONCE = (0x11, 0x22)
NONCE8 = struct.pack("<II", *NONCE)
SIZE = 1 << 14


def _noise(seed: int = 9) -> bytearray:
    return bytearray(random.Random(seed).randbytes(SIZE))


def _plant(buf: bytearray, offset: int, blob: bytes) -> bytearray:
    buf[offset:offset + len(blob)] = blob
    return buf


def libtomcrypt_state(key: bytes, counter: int = 7, cached: bool = True) -> bytes:
    block = csp.block_at(chacha, key, counter - 1, NONCE) if cached else os.urandom(64)
    return (csp.SIGMA + key + struct.pack("<Q", counter) + NONCE8 + block
            + struct.pack("<QQi", 64, 8, 20) + bytes(4))


def openssl_provider(key: bytes, counter: int = 3) -> bytes:
    block = csp.block_at(chacha, key, counter, NONCE)
    return (key + struct.pack("<Q", counter) + NONCE8 + block + struct.pack("<I", 8)
            + bytes(12))


def test_openssl_provider_block_is_proven():
    data = _plant(_noise(), 0x400, openssl_provider(KEY))
    hits = find_chacha_states(bytes(data))
    assert len(hits) == 1
    m = hits[0]
    assert m.metadata["key_hex"] == KEY.hex() and m.metadata["key_offset"] == 0x400
    assert m.metadata["proof"] == "proven" and m.metadata["proof_class"] == "D"
    assert m.metadata["proof_detail"] == "live key, role unknown"
    assert m.metadata["family"] == "chacha-openssl-prov" and m.confidence == 1.0


def test_libtomcrypt_state_is_proven_with_key_inside_state():
    data = _plant(_noise(), 0x800, libtomcrypt_state(KEY))
    (m,) = find_chacha_states(bytes(data))
    assert m.offset == 0x800 and m.metadata["key_offset"] == 0x810
    assert m.metadata["proof"] == "proven" and m.metadata["family"] == "chacha-sigma"
    assert m.data[16:48] == KEY


def test_constant_led_state_without_block_is_unverified_when_structured():
    data = _plant(_noise(), 0x800, libtomcrypt_state(KEY, cached=False))
    (m,) = find_chacha_states(bytes(data))
    assert m.metadata["proof"] == "unverified"
    assert m.metadata["proof_detail"] == "candidate key, role unknown"


def test_bare_constant_before_random_bytes_is_not_reported():
    data = _plant(_noise(), 0x800, csp.SIGMA + KEY)
    assert find_chacha_states(bytes(data)) == []


def test_random_memory_has_no_hits():
    assert find_chacha_states(bytes(_noise(4))) == []


def test_test_vector_key_is_dropped():
    data = _plant(_noise(), 0x800, libtomcrypt_state(bytes(range(32))))
    assert find_chacha_states(bytes(data)) == []


def test_two_keys_sorted_by_offset():
    data = _plant(_plant(_noise(), 0x2000, libtomcrypt_state(KEY2)), 0x400,
                  openssl_provider(KEY))
    assert [m.metadata["key_hex"] for m in find_chacha_states(bytes(data))] == [
        KEY.hex(), KEY2.hex()]


def test_registered_and_runs_through_the_algorithm_interface():
    registry = get_registry()
    algorithm = registry.get("chacha_state")
    assert isinstance(algorithm, ChachaStateAlgorithm)
    data = bytes(_plant(_noise(), 0x400, openssl_provider(KEY)))
    result = algorithm.run(data, AnalysisContext("", "", "", extra={}))
    assert result.metadata == {"states": 1, "proven": 1}


def test_hit_schema_matches_aes_schedule():
    chacha_hit = find_chacha_states(bytes(_plant(_noise(), 0x400, openssl_provider(KEY))))[0]
    aes_data = bytes(_plant(_noise(), 0x400, expand_key(bytes(range(16, 32)))))
    aes_hit = find_aes_schedules(aes_data)[0]
    shared = {"key_hex", "key_bits", "proof", "proof_class", "proof_detail"}
    assert shared <= set(chacha_hit.metadata) and shared <= set(aes_hit.metadata)
    assert aes_hit.metadata["proof"] == "proven"
    assert isinstance(chacha_hit.metadata["key_offset"], int)
    assert (chacha_hit.offset, chacha_hit.length) and chacha_hit.label == "chacha20_state"

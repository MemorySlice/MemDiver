"""``openssh_shielded_key`` key finder: synthetic shielded ``struct sshkey`` heaps."""
from __future__ import annotations

import pytest

pytest.importorskip("cryptography")

from memdiver.algorithms.base import AnalysisContext  # noqa: E402
from memdiver.algorithms.keyfinders.openssh_shielded_key import (  # noqa: E402
    OpensshShieldedKeyAlgorithm, find_shielded_keys)
from memdiver.algorithms.registry import get_registry  # noqa: E402
from tests import _openssh_shield_fixtures as fx  # noqa: E402


@pytest.fixture(scope="module")
def keys():
    return [fx.ed25519_key(), fx.ecdsa_key("nistp256"), fx.rsa_key(2048)]


def test_every_planted_key_is_found_and_proven_with_its_fingerprint(keys):
    heap = fx.heap_with(keys)
    matches = find_shielded_keys(bytes(heap.data))
    assert [m.offset for m in matches] == [p.shield_va - heap.base for p in heap.planted]
    for match, key in zip(matches, keys):
        meta = match.metadata
        assert meta["verdict"] == "proven" and meta["proof"] == "proven" and match.confidence == 1.0
        assert meta["key_type"] == key.type and meta["fingerprint"] == key.fingerprint
        assert meta["public_key"].split()[0] == key.type
        assert "key_hex" not in meta and key.private[-32:] not in repr(meta).encode()
    planted = heap.planted[0]
    assert matches[0].metadata["prekey_offset"] == planted.prekey_va - heap.base
    assert matches[0].metadata["shielded_offset"] == planted.shielded_va - heap.base
    assert "struct-pk" in matches[0].metadata["checks"]


def test_the_window_base_is_found_whatever_the_page_aligned_base(keys):
    for base in (0x1000, 0x7F00_DEAD_0000, 0x5555_0000_0000 + 37 * 4096):
        heap = fx.heap_with(keys[:1], base=base)
        assert [m.metadata["verdict"] for m in find_shielded_keys(bytes(heap.data))] == ["proven"]


def test_one_bit_flips_are_not_proven(keys):
    heap = fx.heap_with(keys[:1])
    planted = heap.planted[0]
    heap.flip(planted.prekey_va + 1000)
    assert find_shielded_keys(bytes(heap.data)) == []          # the pre-key no longer opens the blob
    heap = fx.heap_with(keys[:1])
    heap.flip(heap.planted[0].shielded_va + heap.planted[0].shielded_len - 40, 3)
    (match,) = find_shielded_keys(bytes(heap.data))
    assert match.metadata["verdict"] == "rejected" and match.metadata["proof"] == "unverified"


def test_a_key_whose_prekey_is_outside_the_window_is_not_reported(keys):
    heap = fx.heap_with(keys[:1])
    cut = heap.planted[0].prekey_va - heap.base + 100
    assert find_shielded_keys(bytes(heap.data[cut:]).rjust(len(heap.data), b"\0")) == []


def test_noise_has_no_hit():
    assert find_shielded_keys(bytes(fx.heap_with([]).data)) == []


def test_registry_lists_the_finder_and_runs_it(keys):
    algorithm = get_registry().get("openssh_shielded_key")
    assert isinstance(algorithm, OpensshShieldedKeyAlgorithm)
    heap = fx.heap_with(keys)
    result = algorithm.run(bytes(heap.data), AnalysisContext(library="", protocol_version="", phase=""))
    assert result.metadata == {"keys": 3, "proven": 3} and result.confidence == 1.0

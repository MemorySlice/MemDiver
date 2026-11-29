"""A memory-proof format oracle gets the swept dump's memory (engine.memory_bound_oracle).

Before: ``brute_force`` / ``pipeline_run`` loaded ``derived-state`` /
``packet-residue`` from their config alone, so every candidate got the error
verdict "ctx['find'] is missing" and a sweep proved nothing. Now the sweep binds
the reference bytes (lazily, once), screens batches cheaply
(``engine.oracle_memory_screen``) and asks the oracle only about admitted
windows. Synthetic data only; no key bytes are printed.
"""

from __future__ import annotations

import json
import os
import random
from pathlib import Path
from typing import List, Tuple

import numpy as np
import pytest

from memdiver.engine.brute_force import brute_force_with_oracle, run_brute_force
from memdiver.engine.memory_bound_oracle import (
    MemoryBoundOracle,
    bind_memory_context,
    memory_proof_adapter,
)
from memdiver.engine.oracle_memory_screen import (
    SCREEN_AES,
    SCREEN_CHACHA,
    SCREEN_NONE,
    SIGMA,
    MemoryIndex,
    next_round_words,
    screen,
    screen_name,
    swap_words,
)
from memdiver.engine.resources.builtin_oracle import BUILTIN_ORACLE_PATH
from memdiver.engine.resources.format_oracle import FormatOracleAdapter
from memdiver.vol3plugins.linux.secrets import aes

DERIVED_AES = {"resource_type": "format:derived-state", "params": {"chain": "aes"}}
SIZE = 64 * 1024
KEY_OFFSET = 0x4000


def _background(seed: int = 7) -> bytearray:
    return bytearray(random.Random(seed).randbytes(SIZE))


def _with_live_key(data: bytearray, key: bytes, at: int) -> bytearray:
    """The key followed by its expanded schedule, as a cipher context keeps it."""
    schedule = aes.expand_key(key)
    data[at:at + len(schedule)] = schedule
    return data


def _candidates(tmp_path: Path, regions: List[Tuple[int, int]]) -> Path:
    path = tmp_path / "candidates.json"
    path.write_text(json.dumps({"regions": [{"offset": o, "length": n} for o, n in regions]}))
    return path


# ----------------------------------------------------------------------------- screen


@pytest.mark.parametrize("length", [16, 24, 32])
def test_vectorised_schedule_words_equal_the_oracles_own_needles(length):
    from memdiver.oracles import get_format

    oracle = get_format("derived-state").build_oracle({"chain": "aes"}, b"")
    keys = [os.urandom(length) for _ in range(32)]
    rows = np.frombuffer(b"".join(keys), dtype=np.uint8).reshape(len(keys), length)
    natural = next_round_words(rows)
    swapped_candidate = swap_words(next_round_words(swap_words(rows)))
    for i, key in enumerate(keys):
        needles = dict(oracle._needles(key))
        assert needles["natural"][:16] == natural[i].tobytes()
        assert needles["word-swapped"][:16] == swap_words(natural)[i].tobytes()
        assert needles["swapped-candidate"][:16] == swapped_candidate[i].tobytes()


@pytest.mark.parametrize("misalign", range(8))
def test_aes_screen_admits_a_schedule_at_any_alignment(misalign):
    """Exact: a resident needle always holds one buffer-aligned word."""
    key = os.urandom(32)
    data = _background()
    needle = aes.expand_key(key)[32:64]
    data[0x8000 + misalign:0x8000 + misalign + len(needle)] = needle
    decoys = [os.urandom(32) for _ in range(64)]
    admitted = screen(SCREEN_AES, MemoryIndex(bytes(data)), [key] + decoys)
    assert admitted[0] is True
    assert sum(admitted[1:]) == 0


def test_chacha_screen_needs_both_halves_in_a_constant_led_state():
    k2, k1, loose = os.urandom(32), os.urandom(32), os.urandom(32)
    data = _background()
    data[0x100:0x130] = SIGMA + k2
    data[0x200:0x230] = SIGMA + k1
    index = MemoryIndex(bytes(data))
    assert screen(SCREEN_CHACHA, index, [k2 + k1, k2 + loose, loose + k1]) == [True, False, False]


def test_screen_names_per_format_chain_and_length():
    def built(kind, params):
        return FormatOracleAdapter(kind, params).built

    aes_chain = built("derived-state", {"chain": "aes"})
    assert screen_name("derived-state", aes_chain, 32) == SCREEN_AES
    assert screen_name("derived-state", aes_chain, 176) == SCREEN_NONE  # recurrence, no memory
    chacha = built("derived-state", {"chain": "chacha20-keystream"})
    assert screen_name("derived-state", chacha, 64) == SCREEN_CHACHA
    residue = built("packet-residue", {"protocol": "ssh"})
    assert screen_name("packet-residue", residue, 64) == SCREEN_CHACHA
    assert screen_name("packet-residue", residue, 32) == SCREEN_NONE


# ----------------------------------------------------------------------------- binding


def test_only_memory_proof_formats_without_memory_are_bound():
    assert memory_proof_adapter(FormatOracleAdapter("derived-state", {"chain": "aes"}).verify)
    assert memory_proof_adapter(
        FormatOracleAdapter("packet-residue", {"protocol": "ssh"}).verify)
    # A caller that already gave the oracle memory keeps it.
    static = FormatOracleAdapter("derived-state", {"chain": "aes"}, ctx={"find": lambda n: []})
    assert memory_proof_adapter(static.verify) is None
    # ssh-kdf-consistency is not memory-alone (it needs the exchange hash H).
    assert memory_proof_adapter(FormatOracleAdapter("ssh-kdf-consistency").verify) is None

    def plain(candidate):
        return False

    assert bind_memory_context(plain, b"\0" * 64) is plain


def test_bound_oracle_proves_the_live_key_and_rejects_its_neighbours():
    key = os.urandom(16)
    data = bytes(_with_live_key(_background(), key, KEY_OFFSET))
    adapter = FormatOracleAdapter("derived-state", {"chain": "aes"})
    assert adapter.verify(key) is False  # unbound: "ctx['find'] is missing"
    assert "missing" in adapter.last_verdict.detail
    bound = bind_memory_context(adapter.verify, data)
    assert isinstance(bound, MemoryBoundOracle)
    assert bound(key) is True
    assert bound(data[KEY_OFFSET + 1:KEY_OFFSET + 17]) is False
    assert bound(os.urandom(16)) is False
    stats = bound.stats()
    assert stats["proven"] == 1 and stats["screened_out"] == 2
    assert stats["screens"] == {SCREEN_AES: 3}


def test_bound_context_is_built_once_and_lazily(monkeypatch):
    import memdiver.engine.oracle_memory as module

    calls = []
    real = module.oracle_context
    monkeypatch.setattr(module, "oracle_context",
                        lambda **kw: calls.append(1) or real(**kw))
    key = os.urandom(32)
    data = bytes(_with_live_key(_background(), key, KEY_OFFSET))
    bound = bind_memory_context(FormatOracleAdapter("derived-state", {"chain": "aes"}).verify,
                                data)
    assert calls == []
    for _ in range(3):
        assert bound(key) is True
    assert bound(os.urandom(32)) is False
    assert calls == [1]


# ----------------------------------------------------------------------------- sweeps


@pytest.mark.parametrize("jobs", [0, 1, 4])
def test_run_brute_force_proves_a_live_key_with_the_stock_oracle(tmp_path, jobs):
    key = os.urandom(32)
    data = bytes(_with_live_key(_background(), key, KEY_OFFSET))
    candidates = _candidates(tmp_path, [(KEY_OFFSET - 64, 64 + 240 + 64), (0x9000, 512)])
    result = run_brute_force(candidates, data, Path(BUILTIN_ORACLE_PATH),
                             oracle_config=dict(DERIVED_AES), key_sizes=(32,), jobs=jobs)
    assert [h.offset for h in result.hits] == [KEY_OFFSET]
    assert result.oracle_health["healthy"] is True  # decoys rejected, deterministic
    assert result.total_candidates == result.candidates_possible  # every window counted
    out = result.to_dict()["memory_context"]
    assert out["oracle"] == "derived-state" and out["proven"] == 1
    assert out["memory_bytes"] == len(data)


def test_run_brute_force_without_a_live_key_finds_nothing(tmp_path):
    data = bytes(_background())
    candidates = _candidates(tmp_path, [(0x1000, 4096)])
    result = run_brute_force(candidates, data, Path(BUILTIN_ORACLE_PATH),
                             oracle_config=dict(DERIVED_AES), key_sizes=(32,))
    assert result.hits == [] and result.oracle_health["healthy"] is True
    assert result.to_dict()["memory_context"]["verified"] == 0


def test_a_non_memory_oracle_result_has_no_memory_context(tmp_path):
    oracle = tmp_path / "oracle.py"
    oracle.write_text("def verify(candidate):\n    return False\n")
    os.chmod(oracle, 0o600)
    result = run_brute_force(_candidates(tmp_path, [(0, 256)]), bytes(_background()),
                             oracle, key_sizes=(32,))
    assert "memory_context" not in result.to_dict()


def test_brute_force_with_oracle_binds_too():
    from memdiver.engine.oracle import load_oracle

    key = os.urandom(24)
    data = bytes(_with_live_key(_background(), key, KEY_OFFSET))
    oracle = load_oracle(BUILTIN_ORACLE_PATH, dict(DERIVED_AES), sandbox=False)
    result = brute_force_with_oracle([{"offset": KEY_OFFSET - 32, "length": 128}], data,
                                     oracle, key_sizes=(24,))
    assert [h.offset for h in result.hits] == [KEY_OFFSET]
    assert result.memory_context["proven"] == 1


def test_producer_writes_memory_context_to_hits_json(tmp_path):
    from memdiver.app.tools_brute_force import brute_force

    key = os.urandom(32)
    dump = tmp_path / "ref.bin"
    dump.write_bytes(bytes(_with_live_key(_background(), key, KEY_OFFSET)))
    candidates = _candidates(tmp_path, [(KEY_OFFSET - 16, 96)])
    brute_force(candidates_path=str(candidates), reference_path=str(dump),
                      output_dir=str(tmp_path / "bf"), oracle_path=BUILTIN_ORACLE_PATH,
                      oracle_config=dict(DERIVED_AES), key_sizes=[32])
    hits = json.loads((tmp_path / "bf" / "hits.json").read_text())
    assert [h["offset"] for h in hits["hits"]] == [KEY_OFFSET]
    assert hits["memory_context"]["proven"] == 1

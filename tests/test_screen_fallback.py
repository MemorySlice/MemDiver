"""The unscreened screen fallback and swapped-key identity (engine.screen_fallback / key_identity).

1. A chacha20-poly1305 key whose cipher state was wiped (no ``expand 32-byte k``
   before its halves) while a packet it authenticated is still resident is
   dropped by the ``chacha-sigma-state`` screen; the fallback re-tests the
   dropped windows unscreened and proves it.
2. An AES key stored once naturally and once word-swapped (libtomcrypt's
   ``rk[]``) proves two windows but is ONE key everywhere keys are counted.

Synthetic data only; no key bytes are printed.
"""

from __future__ import annotations

import json
import os
import random
from pathlib import Path
from typing import List, Tuple

import numpy as np
import pytest

from memdiver.app.pipeline.escalation_hits import (
    escalation_needed,
    known_keys_hex,
    merge_escalated_hits,
)
from memdiver.app.pipeline.run_verdict import distinct_keys, run_verdict
from memdiver.engine.auto_floor import run_auto_floor
from memdiver.engine.brute_force import brute_force_with_oracle, run_brute_force
from memdiver.engine.key_identity import (
    SWAPPED_ENCODING,
    canonical_key,
    copy_fields,
    key_identities,
    key_identity_hex,
    link_copies,
)
from memdiver.engine.memory_bound_oracle import bind_memory_context
from memdiver.engine.oracle import load_oracle
from memdiver.engine.oracle_memory_screen import SIGMA
from memdiver.engine.resources.builtin_oracle import BUILTIN_ORACLE_PATH
from memdiver.engine.resources.format_oracle import FormatOracleAdapter
from memdiver.engine.screen_fallback import (
    DEFAULT_SCREEN_FALLBACK_BUDGET,
    REASON_KEYS_SHORT,
    REASON_NO_KEY,
    fallback_reason,
    resolve_budget,
    strongest_first,
)
from memdiver.vol3plugins.linux.secrets import aes

pytest.importorskip("cryptography")
from tests import _ssh_chacha_fixtures as F  # noqa: E402

SIZE = 64 * 1024
KEY_OFFSET = 0x4000
PACKET_OFFSET = 0xA000
CHACHA = {"resource_type": "format:packet-residue", "params": {"protocol": "ssh"}}
DERIVED_AES = {"resource_type": "format:derived-state", "params": {"chain": "aes"}}


def _background(seed: int = 11) -> bytearray:
    return bytearray(random.Random(seed).randbytes(SIZE))


def _chacha_memory(key: bytes, *, sigma: bool) -> bytes:
    """The key (each half sigma-led only when *sigma*) and a wire packet it sealed."""
    data = _background()
    data[KEY_OFFSET:KEY_OFFSET + 64] = key
    if sigma:  # a live constant-led state per half (the screen's locator)
        data[KEY_OFFSET - 16:KEY_OFFSET] = SIGMA
        data[KEY_OFFSET + 64:KEY_OFFSET + 80] = SIGMA
        data[KEY_OFFSET + 80:KEY_OFFSET + 112] = key[32:]
    packet = F.wire(key)
    data[PACKET_OFFSET:PACKET_OFFSET + len(packet)] = packet
    return bytes(data)


def _candidates(tmp_path: Path, regions: List[Tuple[int, int]]) -> Path:
    path = tmp_path / "candidates.json"
    path.write_text(json.dumps({"regions": [{"offset": o, "length": n} for o, n in regions]}))
    return path


#: 64-byte windows from KEY_OFFSET-4: the key is the 5th, inside the default budget.
CHACHA_REGION = (KEY_OFFSET - 4, 64 + 4 + 4)


# ----------------------------------------------------------------------------- 1. fallback


def test_fallback_reason_and_budget():
    assert fallback_reason(0, None) == REASON_NO_KEY
    assert fallback_reason(1, None) is None
    assert fallback_reason(1, 2) == REASON_KEYS_SHORT
    assert fallback_reason(2, 2) is None and fallback_reason(3, 2) is None
    assert resolve_budget(None) == DEFAULT_SCREEN_FALLBACK_BUDGET
    assert resolve_budget(5) == 5 and resolve_budget(-1) == 0


def test_wiped_sigma_key_is_found_only_by_the_fallback(tmp_path):
    key = os.urandom(64)
    data = _chacha_memory(key, sigma=False)
    result = run_brute_force(_candidates(tmp_path, [CHACHA_REGION]), data,
                             Path(BUILTIN_ORACLE_PATH), oracle_config=dict(CHACHA),
                             key_sizes=(64,))
    assert [h.offset for h in result.hits] == [KEY_OFFSET]
    fallback = result.to_dict()["memory_context"]["screen_fallback"]
    assert fallback["ran"] is True and fallback["reason"] == REASON_NO_KEY
    assert fallback["keys_added"] == 1 and fallback["hits"] == 1
    assert 0 < fallback["candidates"] <= DEFAULT_SCREEN_FALLBACK_BUDGET
    # Every sweep window was dropped (plus the self-test's decoys, also screened).
    assert fallback["screened"] == fallback["inexact_screened"] >= result.total_candidates


def test_the_screened_sweep_alone_misses_the_wiped_key(tmp_path):
    data = _chacha_memory(os.urandom(64), sigma=False)
    result = run_brute_force(_candidates(tmp_path, [CHACHA_REGION]), data,
                             Path(BUILTIN_ORACLE_PATH), oracle_config=dict(CHACHA),
                             key_sizes=(64,), fallback_budget=0)
    assert result.hits == []
    fallback = result.memory_context["screen_fallback"]
    assert fallback["ran"] is True and fallback["truncated"] is True
    assert fallback["candidates"] == 0 and fallback["keys_added"] == 0


def test_a_sigma_led_key_needs_no_fallback(tmp_path):
    key = os.urandom(64)
    result = run_brute_force(_candidates(tmp_path, [CHACHA_REGION]),
                             _chacha_memory(key, sigma=True), Path(BUILTIN_ORACLE_PATH),
                             oracle_config=dict(CHACHA), key_sizes=(64,))
    assert [h.offset for h in result.hits] == [KEY_OFFSET]
    fallback = result.memory_context["screen_fallback"]
    assert fallback["ran"] is False and fallback["reason"] is None


def test_keys_short_runs_the_fallback_but_finds_no_false_key(tmp_path):
    key = os.urandom(64)
    result = run_brute_force(_candidates(tmp_path, [CHACHA_REGION]),
                             _chacha_memory(key, sigma=True), Path(BUILTIN_ORACLE_PATH),
                             oracle_config=dict(CHACHA), key_sizes=(64,),
                             expected_keys=2, fallback_budget=4)
    assert [h.offset for h in result.hits] == [KEY_OFFSET]
    fallback = result.memory_context["screen_fallback"]
    assert fallback["ran"] is True and fallback["reason"] == REASON_KEYS_SHORT
    assert fallback["candidates"] == 4 and fallback["truncated"] is True
    assert fallback["keys_added"] == 0


def test_brute_force_with_oracle_falls_back_too():
    key = os.urandom(64)
    data = _chacha_memory(key, sigma=False)
    oracle = load_oracle(BUILTIN_ORACLE_PATH, dict(CHACHA), sandbox=False)
    result = brute_force_with_oracle([{"offset": CHACHA_REGION[0], "length": CHACHA_REGION[1]}],
                                     data, oracle, key_sizes=(64,))
    assert [h.offset for h in result.hits] == [KEY_OFFSET]
    assert result.memory_context["screen_fallback"]["keys_added"] == 1


def test_an_exact_screen_never_falls_back(tmp_path):
    """The AES screen drops only windows the oracle cannot prove: nothing to re-test."""
    result = run_brute_force(_candidates(tmp_path, [(0x1000, 256)]), bytes(_background()),
                             Path(BUILTIN_ORACLE_PATH), oracle_config=dict(DERIVED_AES),
                             key_sizes=(32,))
    fallback = result.memory_context["screen_fallback"]
    assert result.hits == [] and fallback["reason"] == REASON_NO_KEY
    assert fallback["ran"] is False and fallback["inexact_screened"] == 0


def test_strongest_first_is_rank_order_with_offset_ties():
    assert strongest_first([0.2, 0.9, 0.2, 0.9], [30, 40, 10, 20]) == [3, 1, 2, 0]
    assert strongest_first([0.5, 0.5, 0.5], [3, 1, 2], strengths=[1.0, 1.0, 7.0]) == [2, 1, 0]
    assert strongest_first([], []) == []


#: Two weak 72-byte regions ahead of the key's: 18 rejected windows before it in sweep order.
WEAK_REGIONS = [(0x1000, 72), (0x2000, 72)]


def _scored_candidates(tmp_path: Path, key_score: float) -> Path:
    regions = [{"offset": o, "length": n, "score": 0.2} for o, n in WEAK_REGIONS]
    regions.append({"offset": CHACHA_REGION[0], "length": CHACHA_REGION[1],
                    "score": key_score})
    path = tmp_path / "candidates.json"
    path.write_text(json.dumps({"regions": regions}))
    return path


def test_the_fallback_retests_the_highest_ranked_region_first(tmp_path):
    """A wiped-sigma key in the top-ranked region, last in sweep order, is found within 8."""
    data = _chacha_memory(os.urandom(64), sigma=False)
    result = run_brute_force(_scored_candidates(tmp_path, 0.9), data,
                             Path(BUILTIN_ORACLE_PATH), oracle_config=dict(CHACHA),
                             key_sizes=(64,))
    assert [h.offset for h in result.hits] == [KEY_OFFSET]
    fallback = result.memory_context["screen_fallback"]
    assert fallback["keys_added"] == 1
    assert fallback["candidates"] <= DEFAULT_SCREEN_FALLBACK_BUDGET


def test_a_low_ranked_key_late_in_sweep_order_stays_beyond_the_budget(tmp_path):
    """The control: the same key in the weakest region is not reached within 8 calls."""
    data = _chacha_memory(os.urandom(64), sigma=False)
    result = run_brute_force(_scored_candidates(tmp_path, 0.1), data,
                             Path(BUILTIN_ORACLE_PATH), oracle_config=dict(CHACHA),
                             key_sizes=(64,))
    assert result.hits == []
    fallback = result.memory_context["screen_fallback"]
    assert fallback["truncated"] is True
    assert fallback["candidates"] == DEFAULT_SCREEN_FALLBACK_BUDGET


def test_a_per_run_budget_still_overrides_the_ranked_fallback(tmp_path):
    data = _chacha_memory(os.urandom(64), sigma=False)
    result = run_brute_force(_scored_candidates(tmp_path, 0.1), data,
                             Path(BUILTIN_ORACLE_PATH), oracle_config=dict(CHACHA),
                             key_sizes=(64,), fallback_budget=32)
    assert [h.offset for h in result.hits] == [KEY_OFFSET]
    assert result.memory_context["screen_fallback"]["budget"] == 32


def _variance_peak(at: int, length: int) -> np.ndarray:
    variance = np.zeros(SIZE, dtype=np.float64)
    variance[at:at + length] = 5000.0
    return variance


def test_escalation_falls_back_and_records_it():
    key = os.urandom(64)
    data = _chacha_memory(key, sigma=False)
    oracle = bind_memory_context(load_oracle(BUILTIN_ORACLE_PATH, dict(CHACHA), sandbox=False),
                                 data)
    result = run_auto_floor(_variance_peak(KEY_OFFSET, 64), data, 4, oracle, key_sizes=(64,),
                            reduce_kwargs={"alignment": 1}, max_hits=None)
    assert [h["offset"] for h in result.hits] == [KEY_OFFSET]
    out = result.to_dict()["memory_context"]["screen_fallback"]
    assert out["ran"] is True and out["keys_added"] == 1


def test_escalation_with_its_fallback_cut_short_is_inconclusive_not_absent():
    data = _chacha_memory(os.urandom(64), sigma=False)
    oracle = bind_memory_context(load_oracle(BUILTIN_ORACLE_PATH, dict(CHACHA), sandbox=False),
                                 data)
    result = run_auto_floor(_variance_peak(KEY_OFFSET, 64), data, 4, oracle, key_sizes=(64,),
                            reduce_kwargs={"alignment": 1}, max_hits=None, oracle_budget=10)
    assert result.verdict == "INCONCLUSIVE" and result.inconclusive_reason == "cost"


# ----------------------------------------------------------------------------- 2. identity

KEY_AT, SCHEDULE_AT = 0x2000, 0x6000


def _aes_two_copies(key: bytes) -> bytes:
    """The key alone at KEY_AT and its schedule word-swapped (libtomcrypt rk[]) at SCHEDULE_AT."""
    data = _background(3)
    data[KEY_AT:KEY_AT + len(key)] = key
    swapped = aes.swap_words(aes.expand_key(key))
    data[SCHEDULE_AT:SCHEDULE_AT + len(swapped)] = swapped
    return bytes(data)


def test_the_adapter_names_the_natural_key_of_a_swapped_copy():
    key = os.urandom(32)
    data = _aes_two_copies(key)
    oracle = bind_memory_context(FormatOracleAdapter("derived-state", {"chain": "aes"}).verify,
                                 data)
    copy = data[SCHEDULE_AT:SCHEDULE_AT + 32]
    assert copy == aes.swap_words(key) and copy != key
    assert oracle(copy) is True and oracle(key) is True
    assert canonical_key(oracle, copy) == key
    assert canonical_key(oracle, key) == key
    assert canonical_key(lambda c: True, copy) == copy  # no hook: its own identity


def test_a_swapped_aes_copy_is_counted_once_but_kept_as_a_row(tmp_path):
    key = os.urandom(32)
    data = _aes_two_copies(key)
    regions = [(KEY_AT - 8, 48), (SCHEDULE_AT - 8, 48)]
    result = run_brute_force(_candidates(tmp_path, regions), data, Path(BUILTIN_ORACLE_PATH),
                             oracle_config=dict(DERIVED_AES), key_sizes=(32,),
                             expected_keys=1)
    rows = result.to_dict()["hits"]
    assert [h["offset"] for h in rows] == [KEY_AT, SCHEDULE_AT]
    natural, copy = rows
    assert "encoding" not in natural and "same_key_as" not in natural
    assert copy["encoding"] == SWAPPED_ENCODING and copy["same_key_as"] == KEY_AT
    assert copy["canonical_key_hex"] == natural["key_hex"]
    assert distinct_keys(rows) == 1 and key_identities(rows) == [natural["key_hex"]]
    assert result.memory_context["screen_fallback"]["ran"] is False  # 1 key >= expected 1


def test_escalation_skips_a_copy_of_a_known_key():
    key = os.urandom(32)
    data = _aes_two_copies(key)
    oracle = bind_memory_context(load_oracle(BUILTIN_ORACLE_PATH, dict(DERIVED_AES),
                                             sandbox=False), data)
    result = run_auto_floor(_variance_peak(SCHEDULE_AT, 32), data, 4, oracle, key_sizes=(32,),
                            reduce_kwargs={"alignment": 1}, max_hits=None, known_keys=[key])
    assert result.hits == [] and result.known_keys == 1


def test_escalation_marks_a_copy_of_a_key_it_found():
    key = os.urandom(32)
    data = _aes_two_copies(key)
    variance = _variance_peak(SCHEDULE_AT, 32) + _variance_peak(KEY_AT, 32)
    oracle = bind_memory_context(load_oracle(BUILTIN_ORACLE_PATH, dict(DERIVED_AES),
                                             sandbox=False), data)
    result = run_auto_floor(variance, data, 4, oracle, key_sizes=(32,),
                            reduce_kwargs={"alignment": 1}, max_hits=None)
    by_offset = {h["offset"]: h for h in result.hits}
    assert set(by_offset) == {KEY_AT, SCHEDULE_AT}
    assert by_offset[SCHEDULE_AT]["encoding"] == SWAPPED_ENCODING
    assert by_offset[SCHEDULE_AT]["same_key_as"] == KEY_AT
    assert distinct_keys(result.hits) == 1


def _row(offset: int, key_hex: str, **extra) -> dict:
    return {"offset": offset, "length": len(key_hex) // 2, "key_hex": key_hex, **extra}


def test_identity_helpers():
    natural, swapped = "aa" * 16, "bb" * 16
    rows = [_row(8, swapped, **copy_fields(bytes.fromhex(swapped), bytes.fromhex(natural))),
            _row(0, natural)]
    link_copies(rows)
    assert rows[0]["same_key_as"] == 0 and key_identity_hex(rows[0]) == natural
    assert copy_fields(b"k", b"k") == {}
    assert key_identities(rows) == [natural]


def test_known_keys_dedupe_and_trigger_count_identities():
    natural, swapped = "aa" * 16, "bb" * 16
    doc = {"verified_count": 2,
           "hits": [_row(0, natural), _row(8, swapped, encoding=SWAPPED_ENCODING,
                                           canonical_key_hex=natural)]}
    assert known_keys_hex(doc) == [natural]
    assert escalation_needed(doc, 2) is True and escalation_needed(doc, 1) is False


def test_merge_does_not_count_an_escalated_copy_of_a_known_key(tmp_path):
    natural, swapped, other = "aa" * 16, "bb" * 16, "cc" * 16
    doc = {"verified_count": 1, "hits": [_row(0, natural, region_index=0)]}
    escalation = {"hits": [_row(64, swapped, encoding=SWAPPED_ENCODING,
                                canonical_key_hex=natural),
                           _row(128, other)]}
    out = tmp_path / "escalate" / "hits.json"
    assert merge_escalated_hits(doc, escalation, out) == 1
    merged = json.loads(out.read_text())["hits"]
    assert [h["offset"] for h in merged] == [0, 128]


def test_run_verdict_counts_identities(tmp_path):
    natural, swapped, other = "aa" * 16, "bb" * 16, "cc" * 16
    rows = [_row(0, natural, source=None),
            _row(64, swapped, encoding=SWAPPED_ENCODING, canonical_key_hex=natural),
            _row(128, other, source="escalate"),
            _row(192, "dd" * 16, source="escalate", encoding=SWAPPED_ENCODING,
                 canonical_key_hex=other)]
    path = tmp_path / "hits.json"
    path.write_text(json.dumps({"hits": rows, "verified_count": 4,
                                "brute_force_verified_count": 2}))
    verdict = run_verdict({"hits_path": str(path),
                           "escalation": {"verdict": "FLOOR_WAS_TOO_HIGH"}},
                          escalate=True, pcap=False, expected_keys=3)
    assert verdict["keys_found"] == 2 and verdict["keys_short"] is True
    assert verdict["verdict_source"] == "escalate"


def test_escalation_orders_its_rejects_by_region_score_then_window_variance():
    from types import SimpleNamespace

    from memdiver.engine.auto_floor import _strongest_screened

    regions = [SimpleNamespace(offset=0, length=100, score=0.3),
               SimpleNamespace(offset=100, length=100, score=0.8)]
    offsets = np.array([10, 20, 150, 120, 300])
    wvar = np.array([1.0, 9.0, 2.0, 2.0, 50.0])
    # Region 0.8 first (equal variance -> offset), then 0.3 by variance, then outside (score 0).
    assert _strongest_screened([0, 1, 2, 3, 4], offsets, wvar, regions) == [3, 2, 1, 0, 4]

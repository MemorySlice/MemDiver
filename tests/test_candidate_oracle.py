"""engine.candidate_oracle: the candidate sweep over a differential's regions, per member.

Memory is synthetic: random filler per member with AES key schedules planted at chosen
offsets of a candidate region. Every member has its own memory; a window is proven only
by the memory of the member it came from.
"""

from __future__ import annotations

import hashlib
import json
import os
from types import SimpleNamespace

import pytest

from memdiver.engine import candidate_oracle as co
from memdiver.vol3plugins.linux.secrets import aes

BASE = 0x7F0000000000
SIZE = 1 << 14
REGION_VA = BASE + 0x1000
REGION_LEN = 128  # a 176-byte whole-schedule window never fits: one proof per planted key
KEY = hashlib.sha256(b"candidate-oracle key A").digest()[:16]
KEY_B = hashlib.sha256(b"candidate-oracle key B").digest()[:16]
PID_A, PID_B = 101, 202


def _flip(key: bytes) -> bytes:
    return bytes([key[0] ^ 1]) + key[1:]


def _memory(*placed) -> list:
    data = bytearray(os.urandom(SIZE))
    for va, blob in placed:
        data[va - BASE:va - BASE + len(blob)] = blob
    return [(BASE, bytes(data))]


def _row(rank=1, length=REGION_LEN, va=REGION_VA, pids=(PID_A, PID_B), **extra):
    members = [dict({"pid": pid, "va": va}, **extra) for pid in pids]
    return {"rank": rank, "length": length, "members": members}


def _diff(*rows, pids=(PID_A, PID_B)):
    return {"members": [{"pid": pid} for pid in pids], "candidates": list(rows)}


def _member(result, pid):
    return next(m for m in result["members"] if m["pid"] == pid)


def _slots(member):
    return {(p["chain"], p["rank"], p["offset"], p["length"]) for p in member["proven"]}


def _sweep(diff, memories, **options):
    options.setdefault("budget_s", None)
    return co.candidate_sweep(diff, memories, **options)


# -- proving, member isolation, decoys ------------------------------------------------------

def test_planted_schedule_proves_only_in_its_member():
    memories = {PID_A: _memory((REGION_VA + 32, aes.expand_key(KEY))),
                PID_B: _memory((REGION_VA + 32, KEY))}  # B: the same bytes, no schedule
    result = _sweep(_diff(_row()), memories)
    a, b = _member(result, PID_A), _member(result, PID_B)
    assert ("ds:aes", 1, 32, 16) in _slots(a)
    proof = next(p for p in a["proven"] if p["offset"] == 32 and p["chain"] == "ds:aes")
    assert proof["va"] == REGION_VA + 32 and proof["outcome"] == "oracle:derived-state"
    assert proof["role"] == "ds:aes@r1+32/16" and proof["stage"] == "aligned"
    assert b["proven"] == []
    assert b["chains"]["ds:aes"]["outcomes"].get("unverified", 0) == b["chains"]["ds:aes"][
        "verified"] > 0
    assert "rejected" not in b["chains"]["ds:aes"]["outcomes"]


def test_one_bit_off_decoy_is_not_proven():
    memories = {PID_A: _memory((REGION_VA, aes.expand_key(KEY)),
                               (REGION_VA + 96, _flip(KEY)))}
    a = _member(_sweep(_diff(_row(), pids=(PID_A,)), memories), PID_A)
    assert ("ds:aes", 1, 0, 16) in _slots(a)
    assert not any(p["offset"] == 96 for p in a["proven"])


def test_window_lengths_follow_the_oracle_and_the_restriction():
    memories = {PID_A: _memory()}
    a = _member(_sweep(_diff(_row(), pids=(PID_A,)), memories, lengths=(16, 32)), PID_A)
    assert a["chains"]["ds:aes"]["verified_by_length"] == {"16": 8, "32": 7}
    assert a["chains"]["ds:hkdf-sha256"]["verified_by_length"] == {"16": 8, "32": 7}
    assert a["windows_tested_by_length"] == {"16": 24, "32": 21}


# -- skipped regions --------------------------------------------------------------------------

def test_unusable_regions_are_skipped_and_counted():
    gap = BASE + SIZE + 0x1000
    runs = _memory() + [(gap, os.urandom(64))]
    rows = [_row(rank=1, va_last=REGION_VA + 5),  # va_last says the VA jumps
            _row(rank=2, va=BASE + SIZE - 32, length=64),  # runs past the end of a run
            _row(rank=3, va=None),
            _row(rank=4, va=BASE + 8 * SIZE),  # not readable at all
            _row(rank=5, va_last=REGION_VA + REGION_LEN - 1)]  # contiguous: kept
    a = _member(_sweep(_diff(*rows, pids=(PID_A,)), {PID_A: runs}), PID_A)
    assert a["skipped"] == {"no_va": 1, "non_contiguous": 2, "unreadable": 1}
    assert a["regions_usable"] == 1


def test_member_without_memory_is_reported_not_swept():
    result = _sweep(_diff(_row()), {PID_A: _memory()})
    assert _member(result, PID_B) == {"pid": PID_B, "skipped": "no memory", "proven": []}


def test_a_dump_source_is_accepted():
    runs = _memory((REGION_VA + 16, aes.expand_key(KEY)))
    source = SimpleNamespace(iter_ranges=lambda: iter([(va, len(d), d) for va, d in runs]))
    a = _member(_sweep(_diff(_row(), pids=(PID_A,)), {PID_A: source}), PID_A)
    assert ("ds:aes", 1, 16, 16) in _slots(a)


# -- budget -----------------------------------------------------------------------------------

def test_budget_stops_the_sweep_and_never_rejects(monkeypatch):
    clock = iter(range(10 ** 6))
    monkeypatch.setattr(co, "time", SimpleNamespace(monotonic=lambda: float(next(clock))))
    memories = {PID_A: _memory((REGION_VA, aes.expand_key(KEY)))}
    a = _member(co.candidate_sweep(_diff(_row(), pids=(PID_A,)), memories, budget_s=6),
                PID_A)
    verified = sum(c["verified"] for c in a["chains"].values())
    assert a["budget_exhausted"] and 0 < verified < 8
    assert a["not_verified"] > 0 and a["not_verified_estimate_s"] > 0
    assert not any("rejected" in c["outcomes"] for c in a["chains"].values())


def test_unlimited_budget_verifies_everything():
    a = _member(_sweep(_diff(_row(), pids=(PID_A,)), {PID_A: _memory()}), PID_A)
    assert not a["budget_exhausted"] and a["not_verified"] == 0
    assert all(c["verified"] == c["windows"] for c in a["chains"].values())
    assert co.make_plan(budget_s=0).budget_s is None


# -- alignment passes -------------------------------------------------------------------------

def test_unaligned_windows_only_on_opt_in_and_after_every_aligned_one(monkeypatch):
    memories = {PID_A: _memory((REGION_VA + 40, aes.expand_key(KEY)))}
    diff = _diff(_row(), pids=(PID_A,))
    assert not any(p["offset"] == 40 for p in _member(_sweep(diff, memories), PID_A)["proven"])
    seen = []
    real = co.verify_built

    def spy(oracle, kind, key, ctx, *, offset=None):
        seen.append((offset - REGION_VA) % co.DEFAULT_ALIGNMENT == 0)
        return real(oracle, kind, key, ctx, offset=offset)
    monkeypatch.setattr(co, "verify_built", spy)
    a = _member(_sweep(diff, memories, unaligned=True), PID_A)
    proof = next(p for p in a["proven"] if p["offset"] == 40)
    assert proof["stage"] == "unaligned" and proof["chain"] == "ds:aes"
    first_unaligned = seen.index(False)
    assert all(seen[:first_unaligned]) and not any(seen[first_unaligned:])


def test_one_oracle_per_member_and_chain(monkeypatch):
    built = []
    real = co.build_oracle
    monkeypatch.setattr(co, "build_oracle", lambda chain: built.append(chain.label)
                        or real(chain))
    plan = co.make_plan(budget_s=None, unaligned=True)
    built.clear()  # the plan's own validation builds
    co.candidate_sweep(_diff(_row(), _row(rank=2)), {PID_A: _memory(), PID_B: _memory()},
                       plan)
    assert sorted(built) == sorted(["ds:" + chain for chain in co.DEFAULT_CHAINS] * 2)


def test_bad_chain_fails_before_any_memory_is_read():
    with pytest.raises(KeyError):
        co.make_plan(chains=[co.Chain("x:nope", "no-such-format", {})])
    with pytest.raises(ValueError):
        co.make_plan(alignment=0)


# -- group signals ----------------------------------------------------------------------------

def test_same_slot_with_distinct_keys_in_two_members_agrees():
    memories = {PID_A: _memory((REGION_VA + 16, aes.expand_key(KEY))),
                PID_B: _memory((REGION_VA + 16, aes.expand_key(KEY_B)))}
    result = _sweep(_diff(_row()), memories)
    slot = next(s for s in result["slot_agreement"] if s["offset"] == 16)
    assert slot["pids"] == [PID_A, PID_B] and slot["distinct_keys"] == 2 and slot["agreed"]
    assert _member(result, PID_A)["proven"][0]["agreement"]["agreed"]


def test_same_key_in_two_members_does_not_agree():
    memories = {PID_A: _memory((REGION_VA + 16, aes.expand_key(KEY))),
                PID_B: _memory((REGION_VA + 16, aes.expand_key(KEY)))}
    slot = next(s for s in _sweep(_diff(_row()), memories)["slot_agreement"]
                if s["offset"] == 16)
    assert slot["members"] == 2 and slot["distinct_keys"] == 1 and not slot["agreed"]


def test_low_entropy_proof_is_flagged_not_dropped():
    zero = bytes(16)
    memories = {PID_A: _memory((REGION_VA, aes.expand_key(zero)),
                               (REGION_VA + 64, aes.expand_key(KEY)))}
    a = _member(_sweep(_diff(_row(), pids=(PID_A,)), memories), PID_A)
    by_offset = {p["offset"]: p for p in a["proven"] if p["chain"] == "ds:aes"}
    assert by_offset[0]["low_entropy"] and by_offset[0]["entropy"] == 0.0
    assert not by_offset[64]["low_entropy"]


# -- packet residue, key hygiene --------------------------------------------------------------

def test_residue_only_when_asked_top_regions_aligned_and_deduplicated():
    filler = bytes(range(32)) * 4  # 128 bytes: every 32-aligned window has the same bytes
    memories = {PID_A: _memory((REGION_VA, filler), (REGION_VA + 0x400, aes.expand_key(KEY)))}
    diff = _diff(_row(), _row(rank=2, va=REGION_VA + 0x400), pids=(PID_A,))
    assert "pr:ssh" not in _member(_sweep(diff, memories), PID_A)["chains"]
    a = _member(_sweep(diff, memories, residue=True, residue_top=1), PID_A)
    stats = a["chains"]["pr:ssh"]
    lengths = co.build_oracle(co.residue_chain()).candidate_lengths  # 16/24/32 (+64 chacha)
    assert stats["windows"] == len(lengths)  # one distinct window per length, region 1 only
    assert stats["verified"] == len(lengths) and "rejected" not in stats["outcomes"]


def test_key_bytes_appear_only_when_asked():
    memories = {PID_A: _memory((REGION_VA, aes.expand_key(KEY)))}
    diff = _diff(_row(), pids=(PID_A,))
    hidden = _sweep(diff, memories)
    assert KEY.hex() not in json.dumps(hidden)
    proof = _member(hidden, PID_A)["proven"][0]
    assert proof["key_id"] == hashlib.sha256(KEY).hexdigest()[:16] and "_key" not in proof
    shown = _member(_sweep(diff, memories, include_keys=True), PID_A)["proven"][0]
    assert shown["key_hex"] == KEY.hex()


def test_entropy_bits():
    assert co.entropy_bits(b"") == 0.0 and co.entropy_bits(bytes(32)) == 0.0
    assert co.entropy_bits(bytes(range(16))) == 4.0


def test_entropy_bits_is_core_shannon_entropy_up_to_summation_order():
    """The same quantity as ``core.entropy.shannon_entropy`` (edge + random inputs), within
    float rounding; not bit-identical (summation order), which is why it does not delegate."""
    import random

    from memdiver.core.entropy import shannon_entropy

    rng = random.Random(5)
    inputs = [b"", b"\x00", b"\xff", bytes(64), b"A" * 4096, bytes(range(256))]
    inputs += [rng.randbytes(size) for size in (16, 32, 64, 4096) for _ in range(50)]
    inputs += [bytes(rng.choice(b"\x00\x01\x02") for _ in range(32)) for _ in range(50)]
    for data in inputs:
        assert co.entropy_bits(data) == pytest.approx(shannon_entropy(data), abs=1e-12)
    for data in inputs[:6]:  # empty, one byte, all-same: exact
        assert co.entropy_bits(data) == shannon_entropy(data)


def test_prefilter_rejects_only_on_a_reason_and_a_broken_one_rejects_nothing():
    def broken(_key):
        raise RuntimeError("boom")
    assert co.prefilter_reason(SimpleNamespace(prefilter=lambda key: "weak"), KEY) == "weak"
    assert co.prefilter_reason(SimpleNamespace(prefilter=broken), KEY) is None
    assert co.prefilter_reason(object(), KEY) is None

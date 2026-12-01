"""The candidate sweep's window grid is address-aligned (+ the region start), and a tight
budget runs hkdf before hmac.

Before: windows were 16-aligned RELATIVE to the region start. A differential region starts
at a byte-precise boundary, so the gocryptfs master key (region ``0xc0000bc1fa``, key
``0xc0000bc220``, offset 38) was never on the grid, and the hkdf chain that proves it ran
after the hmac chain, which the default budget never got past.
"""

from __future__ import annotations

import hashlib
import os
import time

from memdiver.engine import candidate_oracle as co
from memdiver.vol3plugins.linux.secrets import aes

BASE = 0x7F0000000000
KEY = hashlib.sha256(b"grid key").digest()[:16]


def _offsets(length, va, stage="aligned"):
    return sorted({o for o, _s in co.region_offsets(length, (16,), 16, stage, va)})


def test_the_grid_is_address_aligned_plus_the_region_start():
    assert _offsets(76, 0xc0000bc1fa) == [0, 6, 22, 38, 54]
    assert _offsets(64, 0x1000) == [0, 16, 32, 48]          # aligned start: unchanged
    aligned, unaligned = _offsets(76, 0x1005), _offsets(76, 0x1005, "unaligned")
    assert not set(aligned) & set(unaligned)
    assert sorted(aligned + unaligned) == list(range(0, 76 - 16 + 1))


def test_a_key_at_an_aligned_address_in_an_unaligned_region_is_proven():
    region_va = BASE + 0x1000 + 0x1a
    key_va = BASE + 0x1000 + 0x20                            # region offset 6
    data = bytearray(os.urandom(1 << 13))
    data[key_va - BASE:key_va - BASE + 176] = aes.expand_key(KEY)
    diff = {"members": [{"pid": 1}],
            "candidates": [{"rank": 1, "length": 64, "members": [{"pid": 1, "va": region_va}]}]}
    member = co.candidate_sweep(diff, {1: [(BASE, bytes(data))]}, chains=["aes"],
                                lengths=[16], budget_s=None)["members"][0]
    assert [(p["va"], p["offset"]) for p in member["proven"]] == [(key_va, 6)]


def _sweep(deadline):
    plan = co.make_plan(budget_s=None)
    sweep = co.MemberSweep(1, [(BASE, os.urandom(1 << 12))], plan, deadline)
    return [c.label for c in sweep._chain_order([co.Region(1, 2048, BASE)])]


def test_a_tight_budget_runs_hkdf_before_hmac():
    assert _sweep(None) == ["ds:aes", "ds:hmac-sha256", "ds:hkdf-sha256"]
    assert _sweep(time.monotonic() + 3600) == ["ds:aes", "ds:hmac-sha256", "ds:hkdf-sha256"]
    assert _sweep(time.monotonic() + 0.5) == ["ds:aes", "ds:hkdf-sha256", "ds:hmac-sha256"]

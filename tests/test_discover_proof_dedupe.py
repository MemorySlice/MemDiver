"""One proof row per (address, key bytes) per member (engine ``MemberSweep._add_proof``).

Pointer propagation pairs one heap object along several paths, each its own ranked candidate
region, so regions overlap in a member's VA. On the address-aligned grid every overlapping
region tries the same window, and the C-XOS2 AES discover reported the same key at the same
VA up to 9 times. Now a later proof of the same bytes at the same address joins the first
row (``regions`` lists every region window that proved it) and still holds its slot; the same
key at another address stays its own row. Synthetic memory only.
"""

from __future__ import annotations

import hashlib
import os
from collections import Counter

from memdiver.app import tools_discover as td
from memdiver.engine import candidate_oracle as co
from memdiver.vol3plugins.linux.secrets import aes

BASE = 0x7F0000000000
KEY_VA = BASE + 0x1000                    # 16-aligned
KEY = hashlib.sha256(b"dedupe key").digest()[:16]
PID = 7


def _memory(*placed) -> list:
    data = bytearray(os.urandom(1 << 14))
    for va, blob in placed:
        data[va - BASE:va - BASE + len(blob)] = blob
    return [(BASE, bytes(data))]


def _region(rank: int, va: int, length: int = 96) -> dict:
    return {"rank": rank, "length": length, "members": [{"pid": PID, "va": va}]}


def _proven(memory, *regions) -> dict:
    diff = {"members": [{"pid": PID}], "candidates": list(regions)}
    return co.candidate_sweep(diff, {PID: memory}, chains=["aes"], lengths=[16],
                              budget_s=None)


def _rows(result) -> list:
    return result["members"][0]["proven"]


def test_overlapping_regions_prove_a_key_once_with_every_region_window():
    memory = _memory((KEY_VA, aes.expand_key(KEY)))
    # Three regions hold the key's address: offset 1 (the C-XOS2 shape), 0 and 17.
    result = _proven(memory, _region(1, KEY_VA - 1), _region(2, KEY_VA),
                     _region(3, KEY_VA - 17))
    rows = [r for r in _rows(result) if r["va"] == KEY_VA]
    assert len(rows) == 1, [(r["rank"], r["offset"]) for r in rows]
    row = rows[0]
    assert (row["rank"], row["offset"], row["role"]) == (1, 1, "ds:aes@r1+1/16")
    assert row["regions"] == [{"rank": 1, "offset": 1, "chain": "ds:aes"},
                              {"rank": 2, "offset": 0, "chain": "ds:aes"},
                              {"rank": 3, "offset": 17, "chain": "ds:aes"}]
    assert "copies" not in row                    # a high-entropy key: no copy count
    assert result["members"][0]["chains"]["ds:aes"]["proven"] == 3   # every window ran


def test_every_region_window_keeps_its_slot():
    memory = _memory((KEY_VA, aes.expand_key(KEY)))
    result = _proven(memory, _region(1, KEY_VA - 1), _region(2, KEY_VA))
    slots = {(s["rank"], s["offset"], s["chain"]) for s in result["slot_agreement"]}
    assert {(1, 1, "ds:aes"), (2, 0, "ds:aes")} <= slots
    assert _rows(result)[0]["agreement"]["members"] == 1


def test_the_same_key_at_another_address_stays_its_own_row():
    other = KEY_VA + 0x200
    memory = _memory((KEY_VA, aes.expand_key(KEY)), (other, aes.expand_key(KEY)))
    result = _proven(memory, _region(1, KEY_VA - 1), _region(2, KEY_VA),
                     _region(3, other))
    rows = sorted((r for r in _rows(result) if r["key_id"] == co.key_id(KEY)),
                  key=lambda r: r["va"])
    assert Counter(r["va"] for r in rows) == {KEY_VA: 1, other: 1}
    assert [len(r["regions"]) for r in rows] == [2, 1]


def test_a_low_entropy_key_counts_each_address_once():
    zero = aes.expand_key(bytes(16))
    memory = _memory((KEY_VA, zero))

    def copies(*regions):
        (row,) = [r for r in _rows(_proven(memory, *regions)) if r["low_entropy"]]
        return row["copies"], row["regions"]

    alone, _sites = copies(_region(1, KEY_VA, 128))
    overlapped, sites = copies(_region(1, KEY_VA, 128), _region(2, KEY_VA, 128))
    assert overlapped == alone                     # the second region adds no address
    assert sites == [{"rank": 1, "offset": 0, "chain": "ds:aes"},
                     {"rank": 2, "offset": 0, "chain": "ds:aes"}]


def _member_row(rank: int, offset: int, key: bytes, regions=None) -> dict:
    row = {"chain": "ds:aes", "rank": rank, "offset": offset, "va": KEY_VA,
           "length": len(key), "key_kind": "enc", "key_id": co.key_id(key),
           "low_entropy": False, "_key": key, "schedule_of": None}
    if regions is not None:
        row["regions"] = [{"rank": r, "offset": o, "chain": "ds:aes"} for r, o in regions]
    return row


def test_key_slots_hold_every_region_window_of_a_merged_row():
    key_b = hashlib.sha256(b"dedupe key B").digest()[:16]
    members = [{"pid": 1, "proven": [_member_row(4, 1, KEY, [(4, 1), (9, 1)])]},
               {"pid": 2, "proven": [_member_row(9, 1, key_b)]}]   # an older row: no regions
    slots = {s["slot"]: s for s in td.key_slots(members)}
    assert set(slots) == {"enc@r4+1/16", "enc@r9+1/16"}
    assert slots["enc@r9+1/16"]["pids"] == [1, 2] and slots["enc@r9+1/16"]["agreed"]
    first = td._first_row_by_slot(members[0])
    assert set(first) == {(4, 1, 16, "enc"), (9, 1, 16, "enc")}


def test_a_keyscan_hit_joins_the_merged_row_once():
    swept = {"proven": [dict(_member_row(4, 1, KEY, [(4, 1), (9, 1)]), key_hex=KEY.hex())]}
    for row in swept["proven"]:
        row.pop("_key")
    scanned = [{"va": KEY_VA, "_key": KEY, "detail": "schedule", "chain": "ks:aes",
                "fingerprint_natural": "x/16", "rank": 4, "offset": 1, "length": 16,
                "role": "ks:aes@r4+1/16", "key_id": co.key_id(KEY)}]
    report = td._member_report(td.Member(1, "m.msl"), swept, scanned, {"complete": True})
    (row,) = report["proven"]
    assert row["sources"] == [td.SOURCE_DIFFERENTIAL, td.SOURCE_KEYSCAN]
    assert len(row["regions"]) == 2 and report["keys"] == 1

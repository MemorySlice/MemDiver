"""``app.tools_discover``: zero-window verdict (F10) and natural-order keyscan
fingerprints (F11), Windows block D."""
from memdiver.app import tools_discover as T
from memdiver.vol3plugins.memdiver.keyscan import fingerprint, stored_form

KEY = bytes(range(0x10, 0x30))                     # natural order (synthetic)


def _member(pid, windows, **extra):
    chains = {"ds:aes": {"windows": windows, "outcomes": {}}}
    return dict({"pid": pid, "proven": [], "regions_usable": 0 if not windows else 3,
                 "chains": chains, "budget_exhausted": False, "skipped": {"no_va": 1}},
                **extra)


def test_zero_windows_tested_is_inconclusive():
    verdict, why = T.group_verdict([_member(1, 0), _member(2, 0)])
    assert verdict == T.VERDICT_INCONCLUSIVE
    assert "no candidate window was tested" in why and "1: 0" in why


def test_windows_tested_without_proof_stays_none_proven():
    verdict, why = T.group_verdict([_member(1, 0), _member(2, 5)])
    assert verdict == T.VERDICT_NONE
    assert why == "every window was verified and none was proven"


def test_member_without_chain_stats_keeps_none_proven():
    assert T.group_verdict([{"pid": 1, "proven": []}])[0] == T.VERDICT_NONE


def _keyscan_hit(encoding):
    return {"va": 0x1000, "algorithm": "aes-256", "key": KEY, "encoding": encoding,
            "proof": "proven", "detail": "schedule", "test_vector": False}


def _annotated(encoding):
    row = T._keyscan_row(_keyscan_hit(encoding), 9, [])
    proven = [dict(row, sources=[T.SOURCE_KEYSCAN])]
    T._annotate(proven)
    return proven[0]


def test_swapped_keyscan_key_prints_natural_fingerprint():
    row = _annotated("swapped")
    stored = stored_form(_keyscan_hit("swapped"))
    assert stored != KEY and row["_key"] == stored          # the stored bytes are kept
    assert row["fingerprint"] == fingerprint(KEY) == "10111213/32"
    assert row["fingerprint_stored"] == fingerprint(stored) == "13121110/32"
    assert "fingerprint_natural" not in row


def test_natural_keyscan_key_has_one_fingerprint():
    row = _annotated("natural")
    assert row["fingerprint"] == fingerprint(KEY)
    assert "fingerprint_stored" not in row and "fingerprint_natural" not in row


def test_keyscan_joining_a_differential_proof_gives_it_the_natural_fingerprint():
    scanned = T._keyscan_row(_keyscan_hit("swapped"), 9, [])
    proven = [{"va": 0x1000, "_key": scanned["_key"], "chain": "ds:aes", "detail": "",
               "length": 32, "role": "r", "sources": [T.SOURCE_DIFFERENTIAL]}]
    T._merge_keyscan(proven, [scanned])
    T._annotate(proven)
    assert proven[0]["sources"] == [T.SOURCE_DIFFERENTIAL, T.SOURCE_KEYSCAN]
    assert proven[0]["fingerprint"] == fingerprint(KEY)

"""The blind run puts each proven row's oracle spec and each key slot's label + oracle on the
wire (``tools_discover._wire_labels_and_oracles``), by the synthesis' own rules, so the web
UI no longer recomputes them (its copy lacked ``chacha20-poly1305``). Synthetic rows only."""

from __future__ import annotations

from memdiver.app import tools_discover as td
from memdiver.engine import candidate_oracle as co


def _row(chain, rank, kind, key=b"k" * 32, schedule_of=None):
    return {"chain": chain, "rank": rank, "offset": 0, "length": len(key), "key_kind": kind,
            "key_id": co.key_id(key), "low_entropy": False, "_key": key,
            "schedule_of": schedule_of}


def _choice():
    return td.OracleChoice([co.derived_chain("aes")], dict(co.DEFAULT_RESIDUE_PARAMS))


def test_rows_and_slots_carry_the_synthesis_oracle_and_label():
    members = [{"pid": 1, "proven": [_row("ds:aes", 3, "enc"), _row("ks:chacha20-poly1305", 7,
                                                                    "enc", b"c" * 64),
                                     _row("pr:ssh", 9, "mac", b"m" * 32)]},
               {"pid": 2, "proven": [_row("ds:aes", 3, "enc")]}]
    slots = td.key_slots(members)
    td._wire_labels_and_oracles(members, slots, _choice())
    oracles = [row["oracle"] for row in members[0]["proven"]]
    assert oracles == [{"kind": "derived-state", "params": {"chain": "aes"}},
                       {"kind": "packet-residue", "params": {"protocol": "ssh"}},
                       {"kind": "packet-residue", "params": {"protocol": "ssh"}}]
    assert [(s["slot"], s["label"]) for s in slots] == [
        ("enc@r3+0/32", "enc_1"), ("enc@r7+0/64", "enc_2"), ("mac@r9+0/32", "mac_1")]
    assert slots[1]["oracle"] == {"kind": "packet-residue", "params": {"protocol": "ssh"}}


def test_a_chain_the_choice_does_not_hold_gets_no_oracle_instead_of_failing():
    members = [{"pid": 1, "proven": [_row("ds:chacha20-keystream", 1, "enc")]}]
    slots = td.key_slots(members)
    td._wire_labels_and_oracles(members, slots, td.OracleChoice([co.derived_chain("aes")]))
    assert members[0]["proven"][0]["oracle"] is None and slots[0]["oracle"] is None


def test_the_labeller_numbers_per_kind_as_the_synthesis_does():
    label = td._Labeller()
    assert [label(k) for k in ("enc", "mac", "enc", "key")] == ["enc_1", "mac_1", "enc_2",
                                                                 "key_1"]

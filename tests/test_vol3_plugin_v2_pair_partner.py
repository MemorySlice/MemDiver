"""A pair proof re-verifies the partner it named (generated plugin, ``_verify_partners``).

``packet-residue`` mode C proves an encryption key and a MAC key together, but pairs a
candidate only with the first ``max_partners`` keys of ``ctx["found"]``. An anchor /
pointer-path MAC key is verified first, while its encryption key -- an entropy window --
ranks behind higher-entropy windows: on the real libssh slices the MAC key stayed
``unverified`` although the encryption key's own proof named it as partner. The fake
oracle below keeps exactly that cap (one partner).
"""

from __future__ import annotations

import pytest

from tests.test_vol3_plugin_v2_multikey import _plugin, _recipe

pytest.importorskip("volatility3")

MAC, ENC = bytes(range(32)), bytes(range(100, 132))
NOISE = [bytes([0xA0 + i]) * 32 for i in range(3)]


class _PairOracle:
    """Proves a key when its partner is the FIRST other key of ``found`` (max_partners 1)."""

    unique = False

    def __init__(self, derived=True):
        self.calls = []
        self.derived = derived

    def verify(self, key, ctx):
        self.calls.append(key)
        partner = next(k for k in ctx["found"] if k != key)
        if {key, partner} == {MAC, ENC}:
            derived = {"partner": partner[:4].hex()} if self.derived else {}
            return {"status": "proven", "detail": "pair", "derived": derived}
        return {"status": "error", "undecided": True, "detail": "no packet residue matched"}


def _candidates(module):
    mac, enc = module.Candidate(MAC), module.Candidate(ENC)
    mac.add_label("mac_1")
    return mac, enc


def _verify(oracle):
    plugin, module = _plugin(_recipe())
    mac, enc = _candidates(module)
    found = (MAC,) + tuple(NOISE) + (ENC,)   # the MAC's one partner slot holds noise
    plugin._verify_in_order([mac, enc], oracle, "packet-residue", {"found": found}, False)
    return mac, enc


def test_the_partner_a_pair_proof_named_is_verified_again_and_proven():
    oracle = _PairOracle()
    mac, enc = _verify(oracle)
    assert enc.is_proven and enc.partner == MAC[:4].hex()
    assert mac.is_proven and mac.partner == ENC[:4].hex()
    assert oracle.calls == [MAC, ENC, MAC]


def test_without_a_named_partner_nothing_is_verified_again():
    oracle = _PairOracle(derived=False)
    mac, enc = _verify(oracle)
    assert enc.is_proven and not mac.is_proven and mac.proven == "unverified"
    assert oracle.calls == [MAC, ENC]


def test_a_unique_oracle_is_not_retried():
    oracle = _PairOracle()
    oracle.unique = True
    mac, enc = _verify(oracle)
    assert enc.is_proven and not mac.is_proven
    assert oracle.calls == [MAC, ENC]


# -- per-label chains: cheapest oracle first, proven keys first in ``found`` --------------

class _Costed:
    def __init__(self, cost_us):
        self.cost_us = cost_us


def _entry(oracle, cost_us=None):
    return {"oracle": oracle, "kind": "k", "error": None, "ctx": {}, "cost_us": cost_us,
            "guessed": False}


def test_entry_order_is_cheapest_first_with_unknown_cost_last():
    plugin, _module = _plugin(_recipe())
    plugin._entries = [_entry(_Costed(5e6)), _entry(None), _entry(_Costed(2e4)),
                       _entry(None, cost_us=1e3)]
    assert plugin._entry_order() == [3, 2, 0, 1]


def test_a_stage_lists_the_proven_keys_first_in_found(monkeypatch):
    """The derived-state stage (cheap) proves the encryption key; the packet-residue stage
    that follows pairs the MAC key with it FIRST, not after the unproven windows."""
    plugin, module = _plugin(_recipe())
    plugin._entries = [_entry(_Costed(5e6)), _entry(_Costed(2e4))]
    plugin._chains = {"mac_1": [0], "enc_1": [1]}
    mac, enc = _candidates(module)
    enc.add_label("enc_1")
    noise = module.Candidate(NOISE[0])
    noise.add_label("mac_1")
    calls = []

    def stage(group, entry, found, layer_name, proven_before, outcomes):
        calls.append((plugin._entries.index(entry), found))
        if entry is plugin._entries[1]:
            enc.proven = "oracle:derived-state"

    monkeypatch.setattr(plugin, "_judge_stage", stage)
    plugin._judge_chains({c.key: c for c in (mac, noise, enc)}, "proc")
    assert [index for index, _found in calls] == [1, 0]
    assert calls[1][1][0] == ENC

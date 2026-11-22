"""engine.candidate_oracle: the residue completion past ``residue_top`` (C-DISC1 v2c Dropbear).

One synthetic member: an AES-256 schedule (``derived-state`` proves the cipher key), its
live counter beside it, and an SSH packet encrypted under that key with its HMAC tag kept
(mode C residue). The MAC key sits in a ranked region PAST the residue cap, as Dropbear's
``mac_s2c`` does on v2c (rank 9, cap 8). The completion finds it only when a MAC key is
missing, stops when the counts balance, skips the proven key's own bytes and spends the
member's budget. No ground truth: the sweep sees only the differential rows and memory.
"""

from __future__ import annotations

import hashlib
import hmac
import random
import struct
import time

from memdiver.engine import candidate_oracle as co
from memdiver.oracles import get_format
from memdiver.oracles.formats import packet_residue as pr
from memdiver.vol3plugins.linux.secrets import aes

get_format(pr.KIND)  # binds the residue primitives into the format module

BASE = 0x7F0000000000
SIZE = 1 << 16
PID = 4242
MAC_KEY = hashlib.sha256(b"completion mac key").digest()
ENC_KEY = hashlib.sha256(b"completion enc key").digest()
IV = hashlib.sha256(b"completion iv").digest()[:16]
SCHEDULE_SITE = 0x6000
COUNTER_SITE = SCHEDULE_SITE - 44
CIPHER_SITE = 0xA000
SEQ, BACKOFF = 3, 5
DECOYS = (0x1000, 0x1100, 0x1300)
MAC_SITE = 0x1200
SCHEDULE_LEN = 240
RANKS = {DECOYS[0]: 1, DECOYS[1]: 2, MAC_SITE: 3, SCHEDULE_SITE: 4, DECOYS[2]: 5}


def _packet() -> bytes:
    payload = bytes([94]) + b"\x00\x00\x00\x00" + b"server window data"
    padding = 4 + (-(4 + 1 + len(payload) + 4)) % 16
    return struct.pack(">IB", 1 + len(payload) + padding, padding) + payload + bytes(
        range(1, padding + 1))


def _memory() -> list:
    rng = random.Random(11)
    data = bytearray(SIZE)
    for offset in range(0, SIZE, 64):
        if rng.random() < 0.5:
            data[offset:offset + 32] = bytes(rng.getrandbits(8) for _ in range(32))
    for site in DECOYS:
        data[site:site + 32] = hashlib.sha256(b"decoy %d" % site).digest()
    data[MAC_SITE:MAC_SITE + 32] = MAC_KEY
    data[SCHEDULE_SITE - 512:SCHEDULE_SITE + 1024] = bytes(1536)  # nothing random beside it
    data[SCHEDULE_SITE:SCHEDULE_SITE + SCHEDULE_LEN] = aes.expand_key(ENC_KEY)
    live = int.from_bytes(IV, "big") + 40
    data[COUNTER_SITE:COUNTER_SITE + 16] = live.to_bytes(16, "big")
    packet = _packet()
    pad = pr.keystream(ENC_KEY, live - BACKOFF, len(packet) // 16)
    cipher = bytes(a ^ b for a, b in zip(packet, pad))
    tag = hmac.new(MAC_KEY, struct.pack(">I", SEQ) + packet, hashlib.sha256).digest()
    data[CIPHER_SITE:CIPHER_SITE + len(cipher) + 32] = cipher + tag
    return [(BASE, bytes(data))]


def _diff() -> dict:
    rows = [{"rank": rank, "length": SCHEDULE_LEN if site == SCHEDULE_SITE else 32,
             "members": [{"pid": PID, "va": BASE + site}]} for site, rank in RANKS.items()]
    return {"members": [{"pid": PID}], "candidates": rows}


def _sweep(**options) -> dict:
    options.setdefault("budget_s", None)
    options.setdefault("residue", True)
    options.setdefault("residue_top", 1)
    return co.candidate_sweep(_diff(), {PID: _memory()}, **options)["members"][0]


def _mac_proofs(member: dict) -> list:
    return [p for p in member["proven"] if co.proof_kind(p) == co.KIND_MAC]


# -- the completion --------------------------------------------------------------------------

def test_missing_mac_past_the_cap_is_proven_by_its_cipher_keys_residue():
    member = _sweep()
    (enc,) = [p for p in member["proven"] if p["chain"] == "ds:aes" and p["length"] == 32]
    assert enc["rank"] == RANKS[SCHEDULE_SITE]
    (mac,) = _mac_proofs(member)
    assert (mac["rank"], mac["offset"], mac["length"]) == (RANKS[MAC_SITE], 0, 32)
    assert mac["chain"] == "pr:ssh" and mac["stage"] == co.STAGE_COMPLETION
    assert mac["role"] == "pr:ssh@r3+0/32" and mac["key_id"] == co.key_id(MAC_KEY)
    assert mac["detail"].startswith("packet-residue:C:seq=%d:va=0x%x;" % (SEQ, BASE + CIPHER_SITE))
    # windows r2, r3, r5 (r4 is the proven key's own bytes); r2 tried, r3 proven, then the
    # counts balance and r5 is never tried
    assert member["residue_completion"] == {"missing_mac": 1, "windows": 3, "verified": 2,
                                            "proven": 1, "missing_mac_after": 0}
    assert member["chains"]["pr:ssh"]["verified"] == 3 + 2  # r1's 16/24/32 + the completion's


def test_without_the_completion_the_cap_misses_the_key():
    member = _sweep(residue_complete=False)
    assert not _mac_proofs(member) and member["residue_completion"] is None
    assert co.make_plan(residue=True, residue_complete=False).to_dict()["residue_complete"] is False
    assert co.make_plan().to_dict()["residue_complete"] is None  # no residue, no completion


def test_a_cap_that_already_covers_the_key_runs_no_completion():
    member = _sweep(residue_top=3)
    (mac,) = _mac_proofs(member)
    assert mac["stage"] == co.STAGE_RESIDUE and mac["rank"] == RANKS[MAC_SITE]
    assert member["residue_completion"] == {"missing_mac": 0, "windows": 0, "verified": 0,
                                            "proven": 0, "missing_mac_after": 0}


def test_completion_rows_equal_a_larger_cap_and_are_deterministic():
    def slots(member):
        return sorted((p["rank"], p["offset"], p["length"], p["chain"], p["key_id"])
                      for p in member["proven"])
    completed = _sweep()
    assert slots(completed) == slots(_sweep()) == slots(_sweep(residue_top=3))


def test_completion_spends_the_members_budget(monkeypatch):
    real = co.MemberSweep._run_residue

    def then_expire(self, chain, regions):
        real(self, chain, regions)
        self.deadline = time.monotonic() - 1.0
    monkeypatch.setattr(co.MemberSweep, "_run_residue", then_expire)
    member = _sweep()
    assert not _mac_proofs(member) and member["budget_exhausted"]
    assert member["residue_completion"]["verified"] == 0
    assert member["not_verified"] == member["residue_completion"]["windows"] == 3


def test_a_proven_cipher_keys_own_schedule_is_never_a_completion_window():
    head, tail = BASE + SCHEDULE_SITE, BASE + SCHEDULE_SITE + 32
    rows = [{"rank": 1, "length": 32, "members": [{"pid": PID, "va": BASE + DECOYS[0]}]},
            {"rank": 2, "length": SCHEDULE_LEN - 32, "members": [{"pid": PID, "va": tail}]},
            {"rank": 3, "length": 32, "members": [{"pid": PID, "va": head}]}]
    member = co.candidate_sweep({"members": [{"pid": PID}], "candidates": rows}, {PID: _memory()},
                                budget_s=None, residue=True, residue_top=1)["members"][0]
    assert [p["rank"] for p in member["proven"] if p["chain"] == "ds:aes"] == [3]
    assert member["residue_completion"] == {"missing_mac": 1, "windows": 0, "verified": 0,
                                            "proven": 0, "missing_mac_after": 1}
    state = co.cipher_state([ENC_KEY])
    assert aes.expand_key(ENC_KEY) in state and aes.swap_words(aes.expand_key(ENC_KEY)) in state
    assert aes.kernel_key_dec(ENC_KEY) in state and len(state) == 12


def test_no_completion_for_a_protocol_or_role_without_a_mac():
    for params in ({"protocol": "wireguard"}, {"protocol": "ssh", "role": "enc"}):
        member = _sweep(residue_params=params)
        assert member["residue_completion"] is None and not _mac_proofs(member)


# -- the helpers -----------------------------------------------------------------------------

def test_proof_kind_names_the_role_of_every_chain():
    assert co.proof_kind({"chain": "ds:aes"}) == co.KIND_ENC
    assert co.proof_kind({"chain": "ks:aes"}) == co.KIND_ENC
    assert co.proof_kind({"chain": "ds:chacha20-keystream"}) == co.KIND_ENC
    assert co.proof_kind({"chain": "ds:hmac-sha256"}) == co.KIND_MAC
    assert co.proof_kind({"chain": "ds:hkdf-sha256"}) == co.KIND_KEY
    assert co.proof_kind({"chain": "pr:ssh", "detail": "packet-residue:A:seq=1; mac key"}) == "mac"
    assert co.proof_kind({"chain": "pr:ssh", "detail": "packet-residue:C:seq=1; enc key"}) == "enc"
    assert co.proof_kind({"chain": "pr:ssh", "detail": "packet-residue:P:wire; chacha20"}) == "key"
    assert co.proof_kind({"chain": "gocryptfs-gcm"}) == co.KIND_KEY


def test_proof_kind_reads_the_verdict_role_before_the_detail():
    row = {"chain": "pr:ssh", "detail": "packet-residue:C:seq=1; the MAC half of a pair"}
    assert co.proof_kind(row) == co.KIND_KEY  # no role in the reworded text: the fallback
    assert co.proof_kind(dict(row, verdict_role="mac")) == co.KIND_MAC
    assert co.proof_kind(dict(row, verdict_role="enc")) == co.KIND_ENC
    # the structured role wins over the text; an unknown value falls back to the text
    assert co.proof_kind({"chain": "pr:ssh", "detail": "x; enc key", "verdict_role": "mac"}) == "mac"
    assert co.proof_kind({"chain": "pr:ssh", "detail": "x; enc key", "verdict_role": "?"}) == "enc"
    # only a residue chain reads it: a derived-state chain keeps its chain's kind
    assert co.proof_kind({"chain": "ds:aes", "verdict_role": "mac"}) == co.KIND_ENC


def test_a_residue_proof_row_carries_its_verdicts_role():
    member = _sweep()
    (mac,) = _mac_proofs(member)
    assert mac[co.VERDICT_ROLE] == co.KIND_MAC
    assert all(co.VERDICT_ROLE not in p for p in member["proven"] if p["kind"] != co.PACKET_RESIDUE)
    # the oracle's own verdict: the structured role and the detail's text name the same role
    search = pr.residue_proof.ResidueSearch(pr._aes(), dict(pr.DEFAULTS)).bind(_memory())
    found = search.mode_c_as_mac(MAC_KEY, [ENC_KEY])
    detail, derived = pr.residue_proof.residue_detail(found)
    assert derived["role"] == "mac" and "; mac key;" in detail


def test_completion_survives_a_reworded_residue_detail(monkeypatch):
    """The completion counts MAC keys by role: a reworded detail must not lose the MAC key."""
    original = pr.residue_proof.residue_detail

    def reworded(found, protocol="ssh"):
        detail, derived = original(found, protocol)
        return detail.replace("; mac key;", "; authenticates the packet;"), derived

    monkeypatch.setattr(pr.residue_proof, "residue_detail", reworded)
    member = _sweep()
    (mac,) = _mac_proofs(member)
    assert "mac key" not in mac["detail"] and mac["stage"] == co.STAGE_COMPLETION
    assert mac["key_id"] == co.key_id(MAC_KEY)
    assert member["residue_completion"]["missing_mac_after"] == 0


def test_a_key_and_its_word_swapped_form_are_one_cipher_key():
    swapped = b"".join(ENC_KEY[at:at + 4][::-1] for at in range(0, 32, 4))
    assert co.word_order_canonical(ENC_KEY) == co.word_order_canonical(swapped)
    assert co.word_order_canonical(ENC_KEY) != co.word_order_canonical(MAC_KEY)
    sweep = co.MemberSweep(PID, [(BASE, bytes(64))], co.make_plan(residue=True), None)
    sweep.proven = [{"chain": "ds:aes", "length": 32, "_key": ENC_KEY},
                    {"chain": "ds:aes", "length": 32, "_key": swapped},
                    {"chain": "ds:aes", "length": 240, "_key": aes.expand_key(ENC_KEY)}]
    assert sweep._missing_macs((16, 24, 32)) == 1
    sweep.proven.append({"chain": "ds:hmac-sha256", "length": 32, "_key": MAC_KEY})
    assert sweep._missing_macs((16, 24, 32)) == 0


def test_role_lengths_come_from_the_oracle():
    ssh = co.residue_chain()
    assert co.role_lengths(ssh, co.KIND_MAC) == pr.MAC_KEY_LENGTHS
    assert co.role_lengths(ssh, co.KIND_ENC) == pr.ENC_KEY_LENGTHS
    assert co.role_lengths(co.residue_chain({"protocol": "wireguard"}), co.KIND_MAC) == ()

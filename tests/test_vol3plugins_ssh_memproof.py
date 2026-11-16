"""R9f: ``memdiver.ssh`` Tier B/C keys proven from memory alone (``ssh_memproof``).

Synthetic process memory: an AES schedule or HMAC midstates resident -> ``oracle:derived-state``;
a leftover packet whose tag checks -> ``oracle:packet-residue`` (mode A plaintext, mode C
ciphertext + a counter beside the AES partner's schedule); nothing resident -> the row stays
``unverified`` (never ``rejected``); the residue search stops at its budget. The shared
primitives (``state_proof``, ``residue_proof``) stay one implementation with the format oracles.
"""
import hashlib
import hmac
import random
import struct
from pathlib import Path

import pytest

from memdiver.oracles.formats import packet_residue as pr
from memdiver.vol3plugins.linux.secrets import aes, hkdf_midstate, residue_proof, ssh_kdf
from memdiver.vol3plugins.memdiver import ssh_engine as E
from memdiver.vol3plugins.memdiver import ssh_memproof as M
from tests.test_vol3plugins_import_rules import py38_violations

RNG = random.Random(0x9F)
BASE = 0x7F00_1000_0000
SIZE = 1 << 16


def rand(n):
    return bytes(RNG.getrandbits(8) for _ in range(n))


class Heap(object):
    """One random-filled segment at ``BASE``."""

    def __init__(self, size=SIZE):
        self.data = bytearray(rand(size))

    def put(self, offset, blob):
        self.data[offset:offset + len(blob)] = blob
        return BASE + offset

    def memory(self):
        return E.Memory([(BASE, bytes(self.data))])


ENC, MAC, IV = rand(32), rand(32), rand(16)


def _row(kind, cipher, key, tier="B", va=None):
    return E.KeyRow("openssh", tier, "s2c", kind, cipher, key, [va] if va else [], E.UNVERIFIED,
                    "tier %s: structure" % tier)


def _midstates(key):
    inner, outer = hkdf_midstate.hmac_sha256_midstates(key)
    return hkdf_midstate.pack_state(inner) + hkdf_midstate.pack_state(outer)


def _packet(msg_type=94, body=b"channel data body!", padding=8):
    payload = bytes([msg_type]) + body
    length = 1 + len(payload) + padding
    while (length + 4) % 16:
        padding += 1
        length += 1
    return struct.pack(">IB", length, padding) + payload + bytes(padding)


def _tag(mac_key, seq, packet):
    return hmac.new(mac_key, struct.pack(">I", seq) + packet, hashlib.sha256).digest()


def _ciphertext_residue(heap, enc, mac, seq=3, at=0x9000, schedule_at=0x6000):
    """``ct || tag`` at *at*, the natural schedule at *schedule_at*, the live counter before it."""
    packet = _packet()
    counter = int.from_bytes(IV, "big")
    pad = residue_proof.keystream(aes, enc, counter, len(packet) // 16)
    ciphertext = bytes(a ^ b for a, b in zip(packet, pad))
    heap.put(at, ciphertext + _tag(mac, seq, packet))
    heap.put(schedule_at, aes.expand_key(enc))
    live = (counter + len(packet) // 16).to_bytes(16, "big")
    heap.put(schedule_at - 44, live)


def _upgrade(heap, rows, budget_s=M.RESIDUE_BUDGET_S):
    stats = {}
    M.upgrade(heap.memory(), rows, E.UNVERIFIED, stats, budget_s)
    return stats


# --------------------------------------------------------------------------- derived state


@pytest.mark.parametrize("swapped", [False, True], ids=["natural", "word-swapped"])
def test_resident_aes_schedule_proves_the_enc_key(swapped):
    heap = Heap()
    schedule = aes.expand_key(ENC)
    heap.put(0x4000, aes.swap_words(schedule) if swapped else schedule)
    key_va = heap.put(0x100, ENC)
    row = _row("key", "aes256-ctr", ENC, va=key_va)
    stats = _upgrade(heap, [row])
    assert row.proven == M.PROVEN_DERIVED and stats["memory-proven"] == 1
    assert "derived-state:aes:%s" % ("word-swapped" if swapped else "natural") in row.detail
    assert row.tier == "B" and row.direction == "s2c"          # structure's labels kept


def test_hmac_sha256_midstates_prove_the_mac_key():
    heap = Heap()
    heap.put(0x5000, _midstates(MAC))
    row = _row("mac", "hmac-sha2-256", MAC)
    _upgrade(heap, [row])
    assert row.proven == M.PROVEN_DERIVED and "derived-state:hmac-sha256:le" in row.detail


def test_one_bit_off_midstate_is_not_a_proof():
    heap = Heap()
    blob = bytearray(_midstates(MAC))
    blob[0] ^= 1
    blob[32] ^= 1
    heap.put(0x5000, bytes(blob))
    row = _row("mac", "hmac-sha2-256", MAC)
    _upgrade(heap, [row])
    assert row.proven == E.UNVERIFIED


def test_absent_state_stays_unverified_never_rejected():
    heap = Heap()
    rows = [_row("key", "aes256-ctr", ENC, va=heap.put(0x100, ENC)),
            _row("mac", "hmac-sha2-256", MAC, va=heap.put(0x200, MAC))]
    stats = _upgrade(heap, rows)
    assert [r.proven for r in rows] == [E.UNVERIFIED, E.UNVERIFIED]
    assert stats == {"memory-proof-tried": 2, "memory-proven": 0}


def test_the_key_bytes_themselves_are_not_derived_state():
    """A needle inside the candidate's own bytes never counts (``foreign_hits``)."""
    heap = Heap()
    own = heap.put(0x300, ENC)
    prover = M.MemoryProver(heap.memory())
    needles = [("self", ENC[:16])]
    assert prover.derived_state("aes", needles, own, 32) is None
    assert prover.derived_state("aes", needles, None, 32).proven == M.PROVEN_DERIVED


# --------------------------------------------------------------------------- packet residue


def test_mode_a_plaintext_packet_proves_a_mac_key_without_midstates():
    heap = Heap()
    packet = _packet()
    heap.put(0x7000, packet + _tag(MAC, 1, packet))
    row = _row("mac", "hmac-sha2-256", MAC)
    _upgrade(heap, [row])
    assert row.proven == M.PROVEN_RESIDUE and "packet-residue:A:seq=1:va=0x%x" % (BASE + 0x7000) \
        in row.detail


def test_mode_c_ciphertext_proves_the_mac_key_with_its_aes_partner():
    heap = Heap()
    _ciphertext_residue(heap, ENC, MAC, seq=3)
    rows = [_row("key", "aes256-ctr", ENC), _row("mac", "hmac-sha2-256", MAC)]
    _upgrade(heap, rows)
    assert rows[0].proven == M.PROVEN_DERIVED                 # its schedule is resident
    assert rows[1].proven == M.PROVEN_RESIDUE
    assert "packet-residue:C:seq=3" in rows[1].detail and "partner enc %s" % ENC[:4].hex() \
        in rows[1].detail


def test_mode_c_one_bit_off_mac_is_not_a_proof():
    heap = Heap()
    _ciphertext_residue(heap, ENC, MAC)
    wrong = bytes([MAC[0] ^ 1]) + MAC[1:]
    rows = [_row("key", "aes256-ctr", ENC), _row("mac", "hmac-sha2-256", wrong)]
    _upgrade(heap, rows)
    assert rows[1].proven == E.UNVERIFIED


def test_etm_mac_is_not_tried_by_residue():
    assert M.residue_mac("hmac-sha2-256", MAC)
    assert not M.residue_mac("hmac-sha2-256-etm@openssh.com", MAC)
    assert not M.residue_mac("hmac-sha2-512", rand(64))


def test_budget_stops_the_residue_search_and_says_so():
    heap = Heap()
    packet = _packet()
    heap.put(0x7000, packet + _tag(MAC, 1, packet))
    row = _row("mac", "hmac-sha2-256", MAC)
    _upgrade(heap, [row], budget_s=-1)
    assert row.proven == E.UNVERIFIED and "residue budget" in row.detail


def test_candidates_are_capped_and_only_tier_b_c_aes_or_hmac():
    rows = [_row("key", "aes256-ctr", rand(32)) for _ in range(M.MAX_CANDIDATES + 5)]
    rows += [_row("key", "chacha20-poly1305@openssh.com", rand(64)),
             _row("iv", "aes256-ctr", rand(16)),
             _row("mac", "hmac-sha1", rand(20)),
             _row("key", "aes256-ctr", rand(32), tier="A")]
    picked = M.candidates(rows, E.UNVERIFIED)
    assert len(picked) == M.MAX_CANDIDATES and all(r.cipher == "aes256-ctr" for r in picked)
    # G3a: a 64-byte chacha20-poly1305 key is now a candidate; IV, SHA-1 MAC and tier A not
    assert [r.cipher for r in M.candidates(rows[-4:], E.UNVERIFIED)] == \
        ["chacha20-poly1305@openssh.com"]


# --------------------------------------------------------------------------- engine wiring


def _dropbear_heap():
    heap = Heap()
    keys = (rand(32), rand(32))
    for offset, key in zip((0x2004, 0x3004), keys):
        heap.put(offset, aes.swap_words(aes.expand_key(key)))   # libtomcrypt rk[]
    return heap, keys


def test_dropbear_tier_c_aes_schedules_become_derived_state_proven():
    heap, keys = _dropbear_heap()
    analysis = E.analyze(heap.memory(), "dropbear")
    rows = [r for r in analysis.rows if r.tier == "C"]
    assert {r.key for r in rows} == set(keys)
    assert all(r.proven == M.PROVEN_DERIVED and r.direction == "?" for r in rows)
    assert all("derived-state:aes:word-swapped" in r.detail for r in rows)
    assert analysis.stats["memory-proven"] == 2
    plain = E.analyze(heap.memory(), "dropbear", memory_proofs=False)
    assert {r.proven for r in plain.rows} == {E.UNVERIFIED}


def test_openssh_tier_b_aes_ctr_key_and_mac_are_proven_iv_stays_unverified():
    heap = Heap(1 << 15)
    name = heap.put(0x100, b"aes256-ctr\0")
    mac_name = heap.put(0x140, b"hmac-sha2-256\0")
    key_va, iv_va, mac_va = heap.put(0x200, ENC), heap.put(0x240, IV), heap.put(0x280, MAC)
    enc = heap.put(0x1000, struct.pack("<QQiIIIQQ", name, 0x5D00_0000_0000, 1, 32, 16, 16,
                                       key_va, iv_va))
    heap.put(0x1030, struct.pack("<QiIQI4x", mac_name, 1, 32, mac_va, 32))
    other = heap.put(0x1100, struct.pack("<QQiIIIQQ", name, 0x5D00_0000_0000, 1, 32, 16, 16,
                                         heap.put(0x300, rand(32)), iv_va) + bytes(32))
    heap.put(0x2000, struct.pack("<QQ", enc, other))           # newkeys[MODE_MAX]
    heap.put(0x4000, aes.expand_key(ENC))                     # EVP_CIPHER_CTX schedule
    heap.put(0x5000, _midstates(MAC))                         # HMAC_CTX midstates
    analysis = E.analyze(heap.memory(), "sshd")
    mine = {r.kind: r for r in analysis.rows if r.tier == "B" and r.key in (ENC, IV, MAC)}
    assert mine["key"].proven == M.PROVEN_DERIVED and mine["mac"].proven == M.PROVEN_DERIVED
    assert mine["iv"].proven == E.UNVERIFIED
    assert mine["key"].direction == "c2s"                      # server: newkeys "in"
    assert not [r for r in analysis.rows if r.proven == E.REJECTED]
    assert E.is_proven(M.PROVEN_DERIVED) and E.is_proven(E.PROVEN)
    assert not E.is_proven(E.UNVERIFIED)


def test_chacha_pairs_have_no_memory_oracle_and_stay_unverified():
    heap = Heap()
    key = rand(64)
    for i, half in enumerate((key[:32], key[32:])):
        state = E.CHACHA_CONSTANTS + half + bytes(16) + rand(64)
        heap.put(0x1000 + 152 * i, state + struct.pack("<QQi4x", 0, 8, 20))
    analysis = E.analyze(heap.memory(), "dropbear")
    assert {r.proven for r in analysis.rows if r.tier == "C"} <= {E.UNVERIFIED}


# --------------------------------------------------------------------------- one implementation


def test_format_caps_and_primitive_caps_agree():
    assert pr.DEFAULTS == residue_proof.DEFAULTS


@pytest.mark.parametrize("path", ["linux/secrets/state_proof.py", "linux/secrets/residue_proof.py",
                                  "memdiver/ssh_memproof.py", "memdiver/ssh_engine.py",
                                  "memdiver/ssh.py"])
def test_new_code_is_python38_clean(path):
    root = Path(E.__file__).resolve().parent.parent
    assert py38_violations((root / path).read_text(encoding="utf-8")) == []


def test_ssh_kdf_mac_names_cover_the_hmac_chains():
    assert M.hmac_hash("hmac-sha2-512", rand(64)) == "sha512"
    assert M.hmac_hash("hmac-sha2-256-etm@openssh.com", rand(32)) == "sha256"
    assert M.hmac_hash("hmac-sha2-256", rand(20)) is None
    assert ssh_kdf.mac_key_length("hmac-sha2-256") == 32


# --------------------------------------------------------------------------- F2 cleanup pins


class _CountingMemory(object):
    """An ``ssh_engine.Memory`` that counts its ``find_all`` passes."""

    def __init__(self, memory):
        self.memory, self.calls = memory, []
        self.segments = memory.segments

    def find_all(self, needle, limit=64):
        self.calls.append(needle)
        return self.memory.find_all(needle, limit=limit)


def test_rows_sharing_a_key_search_each_needle_once_with_the_same_result():
    """Rows with one key (Tier B + C, several copies) cost one memory pass per needle,
    and every row still gets the verdict and detail it got with its own pass."""
    heap = Heap()
    heap.put(0x4000, aes.expand_key(ENC))
    vas = [heap.put(0x100, ENC), heap.put(0x800, ENC), heap.put(0x4000, ENC)]
    alone = [_row("key", "aes256-ctr", ENC, va=va) for va in vas]
    for row in alone:                    # the reference: a fresh prover (no reuse) per row
        M.upgrade(heap.memory(), [row], E.UNVERIFIED, {})
    shared = [_row("key", "aes256-ctr", ENC, va=va) for va in vas]
    counting = _CountingMemory(heap.memory())
    M.upgrade(counting, shared, E.UNVERIFIED, {})
    assert [(r.proven, r.detail) for r in shared] == [(r.proven, r.detail) for r in alone]
    assert {r.proven for r in shared} == {M.PROVEN_DERIVED}
    assert len(counting.calls) == len(set(counting.calls)) == 3      # aes: 3 needles


def test_detail_is_one_format_for_the_oracle_and_the_plugin():
    from memdiver.vol3plugins.linux.secrets import state_proof
    counts = {"word-swapped": 1, "natural": 2}
    assert state_proof.detail("aes", counts) == "derived-state:aes:natural+word-swapped; 3 hit(s)"
    prover = M.MemoryProver(E.Memory([(BASE, b"\0" * 8 + ENC[:16])]))
    proof = prover.derived_state("aes", [("natural", ENC[:16])], None, 32)
    assert proof.detail == "derived-state:aes:natural; 1 hit(s)"


def test_find_cache_key_is_needle_and_limit():
    heap = Heap()
    prover = M.MemoryProver(heap.memory())
    needle = bytes(heap.data[0x100:0x110])
    assert prover._find(needle) == prover._find(needle, M.FIND_LIMIT)
    prover._find(needle, 4)
    assert set(prover._hits) == {(needle, M.FIND_LIMIT), (needle, 4)}

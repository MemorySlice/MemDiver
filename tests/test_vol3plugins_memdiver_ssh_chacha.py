"""G3a: ``memdiver.ssh`` proves chacha20-poly1305@openssh.com keys from memory alone, and
takes the role (client/server) and the direction from structure.

Synthetic process memory, built with an INDEPENDENT ChaCha20/Poly1305 (``cryptography``):

* an OpenSSL 3 ``PROV_CHACHA20_CTX`` per half beside an OpenSSH ``newkeys``/``sshenc``
  (Tier B) and libtomcrypt ``chacha_state`` pairs with a valid key-stream tail (Dropbear,
  Tier C) -> ``oracle:derived-state`` (``chacha20-keystream:<layout>``);
* a leftover wire packet (or Dropbear's in-place decrypted one) -> ``oracle:packet-residue``
  (mode P);
* one half only, nothing, or a key one bit off -> ``unverified``, never ``rejected``;
* ``session_state.server_side`` + the cipher contexts' encrypt flags -> the role, also with
  no process name (a ``.msl`` slice); Dropbear's ``ses.keys`` -> recv/trans;
* AES/HMAC rows keep their exact detail; the NEWKEYS keylog MODE follows the role.
"""
import random
import struct
from pathlib import Path

import pytest

from memdiver.vol3plugins.linux.secrets import aes, chacha_state_proof, hkdf_midstate
from memdiver.vol3plugins.memdiver import ssh_engine as E
from memdiver.vol3plugins.memdiver import ssh_memproof as M
from memdiver.vol3plugins.memdiver import ssh_packets as P
from tests import _ssh_chacha_fixtures as F
from tests.test_vol3plugins_import_rules import py38_violations

pytest.importorskip("cryptography")

RNG = random.Random(0x63A)
BASE = 0x7F00_2000_0000
SIZE = 1 << 16
CHACHA = "chacha20-poly1305@openssh.com"
SEQ = 15


def rand(n):
    return bytes(RNG.getrandbits(8) for _ in range(n))


KEY_IN, KEY_OUT = rand(64), rand(64)          # K_2 || K_1 each


class Heap(object):
    def __init__(self, size=SIZE):
        self.data = bytearray(rand(size))

    def put(self, offset, blob):
        self.data[offset:offset + len(blob)] = blob
        return BASE + offset

    def memory(self):
        return E.Memory([(BASE, bytes(self.data))])


def openssl_ctx(key32, counter, seq=SEQ):
    """``PROV_CHACHA20_CTX``: key.d[8] | counter[4] (LE64 block counter, BE64 seq) | buf[64]
    (the block of *counter*) | partial_len."""
    return (key32 + struct.pack("<Q", counter) + struct.pack(">Q", seq)
            + F.stream(key32, counter, seq, 64) + struct.pack("<I", 8) + bytes(12))


def libtomcrypt_state(key32, counter, ksleft, seq=SEQ):
    """``chacha_state``: input[16] | kstream[64] (block counter - 1, valid in its last
    *ksleft* bytes) | ksleft | ivlen 8 | rounds 20."""
    block = F.stream(key32, counter - 1, seq, 64)
    kstream = rand(64 - ksleft) + block[64 - ksleft:]
    words = struct.pack("<Q", counter) + struct.pack(">Q", seq)
    return (chacha_state_proof.SIGMA + key32 + words + kstream
            + struct.pack("<QQi", ksleft, 8, 20) + bytes(4))


def wire_packet(key, seq=7):
    return F.assemble("wire", key, seq, F.plain_packet())


def in_place_packet(key, seq=7):
    return F.assemble("in-place", key, seq, F.plain_packet(msg_type=50))


# --------------------------------------------------------------------------- OpenSSH structure


def sshenc(heap, at, name_va, key_va, key_len=64, iv_len=0, block=8, iv_va=0, mac=b""):
    return heap.put(at, struct.pack("<QQiIIIQQ", name_va, 0x5D00_0000_0000, 1, key_len, iv_len,
                                    block, key_va, iv_va) + (mac or bytes(32)))


SLOT = 0x6000                                 # newkeys[MODE_MAX] (8-aligned)


def session_state(heap, server_side, flags=((0, 0), (0, 1)), initialized=1):
    """``struct session_state`` around the newkeys slot: receive/send cipher contexts at
    +16/+24, ``initialized`` and ``server_side`` 28 and 20 bytes before ``newkeys``."""
    base = SLOT - E.SESSION_NEWKEYS_OFFSET
    contexts = [heap.put(0x7000 + 0x40 * i, struct.pack("<iiQQ", p, e, 0, BASE + 0x7800))
                for i, (p, e) in enumerate(flags)]
    heap.put(base + 16, struct.pack("<QQ", *contexts))
    heap.put(SLOT - E.SESSION_INITIALIZED_BACK, struct.pack("<i", initialized))
    heap.put(SLOT - E.SESSION_SERVER_SIDE_BACK, struct.pack("<i", server_side))


def openssh_heap(server_side=None, contexts=True, packets=(), flags=((0, 0), (0, 1))):
    """newkeys in/out with chacha keys KEY_IN/KEY_OUT; with *contexts* an OpenSSL ctx per
    half of each key (the K_2 block of counter 1, the K_1 block of counter 0)."""
    heap = Heap()
    name = heap.put(0x100, CHACHA.encode() + b"\0")
    enc_in = sshenc(heap, 0x1000, name, heap.put(0x200, KEY_IN))
    enc_out = sshenc(heap, 0x1100, name, heap.put(0x300, KEY_OUT))
    heap.put(SLOT, struct.pack("<QQ", enc_in, enc_out))
    if server_side is not None:
        session_state(heap, server_side, flags)
    if contexts:
        for i, key in enumerate((KEY_IN, KEY_OUT)):
            heap.put(0x9000 + 0x400 * i, openssl_ctx(key[:32], 1))
            heap.put(0x9200 + 0x400 * i, openssl_ctx(key[32:], 0))
    for offset, blob in packets:
        heap.put(offset, blob)
    return heap


def tier_b(analysis):
    return {r.key: r for r in analysis.rows if r.tier == "B" and r.cipher == CHACHA}


# --------------------------------------------------------------------------- derived state


def test_openssl_cached_blocks_prove_both_tier_b_chacha_keys():
    analysis = E.analyze(openssh_heap().memory(), "ssh")
    rows = tier_b(analysis)
    assert {r.proven for r in rows.values()} == {M.PROVEN_DERIVED}
    for row in rows.values():
        assert "derived-state:chacha20-keystream:openssl-prov; K2 1 hit(s), K1 1 hit(s)" \
            in row.detail
        assert "a live ChaCha20-Poly1305 key (both 32-byte halves)" in row.detail
    assert {r.direction: r.key for r in rows.values()} == {"s2c": KEY_IN, "c2s": KEY_OUT}
    assert analysis.stats["memory-proven"] == 2


def test_one_half_cached_is_not_a_proof():
    heap = openssh_heap(contexts=False)
    heap.put(0x9000, openssl_ctx(KEY_IN[:32], 1))             # K_2 only
    row = tier_b(E.analyze(heap.memory(), "ssh"))[KEY_IN]
    assert row.proven == E.UNVERIFIED


def _dropbear_heap(ksleft=(48, 60), anchor=True):
    heap = Heap()
    recv, trans = 0x2000, 0x2000 + E.DROPBEAR_DIRECTIONAL
    for at, key in ((recv, KEY_IN), (trans, KEY_OUT)):
        heap.put(at, libtomcrypt_state(key[:32], SEQ + 1, ksleft[0])
                 + libtomcrypt_state(key[32:], SEQ + 1, ksleft[1]))
    if anchor:
        heap.put(0x8008, struct.pack("<Q", BASE + recv - E.DROPBEAR_CIPHER_STATE))  # ses.keys
    return heap


def test_libtomcrypt_tails_prove_dropbear_tier_c_chacha_keys():
    rows = {r.key: r for r in E.analyze(_dropbear_heap().memory(), "dropbear").rows
            if r.tier == "C"}
    assert {r.proven for r in rows.values()} == {M.PROVEN_DERIVED}
    assert all("chacha20-keystream:libtomcrypt" in r.detail for r in rows.values())
    assert rows[KEY_IN].direction == "c2s" and rows[KEY_OUT].direction == "s2c"   # server


def test_libtomcrypt_tail_one_bit_off_is_not_a_proof():
    heap = _dropbear_heap()
    heap.data[0x2000 + 128 - 1] ^= 1                          # last kstream byte of recv K_2
    rows = {r.key: r for r in E.analyze(heap.memory(), "dropbear").rows if r.tier == "C"}
    assert rows[KEY_IN].proven == E.UNVERIFIED and rows[KEY_OUT].proven == M.PROVEN_DERIVED


# --------------------------------------------------------------------------- packet residue


def test_wire_packet_proves_the_key_when_no_context_is_cached():
    heap = openssh_heap(contexts=False, packets=[(0xA000, wire_packet(KEY_OUT, seq=7))])
    rows = tier_b(E.analyze(heap.memory(), "ssh"))
    assert rows[KEY_OUT].proven == M.PROVEN_RESIDUE
    assert "packet-residue:P:wire:seq=7:va=0x%x" % (BASE + 0xA000) in rows[KEY_OUT].detail
    assert rows[KEY_IN].proven == E.UNVERIFIED                # nothing resident for it


def test_dropbear_in_place_packet_proves_the_key():
    heap = _dropbear_heap(ksleft=(0, 0))                      # no valid tail: no derived state
    heap.put(0xB000, in_place_packet(KEY_IN, seq=3))
    rows = {r.key: r for r in E.analyze(heap.memory(), "dropbear").rows if r.tier == "C"}
    assert rows[KEY_IN].proven == M.PROVEN_RESIDUE
    assert "packet-residue:P:in-place:seq=3" in rows[KEY_IN].detail
    assert rows[KEY_OUT].proven == E.UNVERIFIED


def test_absent_state_and_packets_stay_unverified_never_rejected():
    analysis = E.analyze(openssh_heap(contexts=False).memory(), "ssh")
    assert {r.proven for r in analysis.rows} == {E.UNVERIFIED}
    assert analysis.stats["memory-proof-tried"] == 2 and analysis.stats["memory-proven"] == 0


@pytest.mark.parametrize("bit", [0, 255, 256, 511], ids=["K2-first", "K2-last", "K1-first",
                                                         "K1-last"])
def test_one_bit_off_key_is_not_proven_by_either_oracle(bit):
    heap = openssh_heap(packets=[(0xA000, wire_packet(KEY_OUT))])
    wrong = F.flip(KEY_OUT, bit)
    row = E.KeyRow("openssh", "B", "c2s", "key", CHACHA, wrong, [], E.UNVERIFIED, "tier B")
    M.upgrade(heap.memory(), [row], E.UNVERIFIED, {})
    assert row.proven == E.UNVERIFIED


def test_chacha_residue_shares_the_budget():
    heap = openssh_heap(contexts=False, packets=[(0xA000, wire_packet(KEY_OUT))])
    row = E.KeyRow("openssh", "B", "c2s", "key", CHACHA, KEY_OUT, [], E.UNVERIFIED, "tier B")
    M.upgrade(heap.memory(), [row], E.UNVERIFIED, {}, budget_s=-1)
    assert row.proven == E.UNVERIFIED and "residue budget" in row.detail


# --------------------------------------------------------------------------- role from structure


@pytest.mark.parametrize("server_side,role,c2s", [(1, "server", KEY_IN), (0, "client", KEY_OUT)])
def test_role_comes_from_session_state_without_a_process_name(server_side, role, c2s):
    analysis = E.analyze(openssh_heap(server_side).memory(), None)       # a .msl slice
    rows = tier_b(analysis)
    assert analysis.role == role and analysis.stats["role-source"] == "structure"
    assert rows[c2s].direction == "c2s"
    assert all("; role %s from structure (session_state 0x%x" % (
        role, BASE + SLOT - E.SESSION_NEWKEYS_OFFSET) in r.detail for r in rows.values())


def test_structure_wins_over_the_process_name_and_says_so():
    analysis = E.analyze(openssh_heap(1).memory(), "ssh")
    rows = tier_b(analysis)
    assert analysis.role == "server" and rows[KEY_IN].direction == "c2s"
    assert all("process name says client" in r.detail for r in rows.values())


def test_structure_that_agrees_with_the_name_leaves_the_detail_alone():
    agreed = E.analyze(openssh_heap(1).memory(), "sshd")
    named = E.analyze(openssh_heap(None).memory(), "sshd")
    assert agreed.stats["role-source"] == "structure=name"
    assert named.stats["role-source"] == "process-name"
    assert [(r.direction, r.detail) for r in agreed.rows] == \
        [(r.direction, r.detail) for r in named.rows]


@pytest.mark.parametrize("flags,server_side", [(((0, 1), (0, 0)), 1), (((0, 0), (0, 1)), 2),
                                               (((1, 0), (0, 1)), 1)],
                         ids=["encrypt-swapped", "server_side-2", "plaintext"])
def test_a_session_state_that_does_not_read_cleanly_falls_back(flags, server_side):
    analysis = E.analyze(openssh_heap(server_side, flags=flags).memory(), None)
    assert analysis.role is None and analysis.stats["role-source"] == "unknown"
    assert {r.direction for r in tier_b(analysis).values()} == {"in", "out"}
    fallback = E.analyze(openssh_heap(server_side, flags=flags).memory(), "sshd")
    assert fallback.role == "server" and fallback.stats["role-source"] == "process-name"


def test_dropbear_direction_from_ses_keys_and_address_order_fallback():
    anchored = [r for r in E.analyze(_dropbear_heap().memory(), None).rows if r.tier == "C"]
    assert {r.key: r.direction for r in anchored} == {KEY_IN: "recv", KEY_OUT: "trans"}
    assert all("(ses.keys)" in r.detail for r in anchored)
    plain = [r for r in E.analyze(_dropbear_heap(anchor=False).memory(), None).rows
             if r.tier == "C"]
    assert {r.key: r.direction for r in plain} == {KEY_IN: "recv", KEY_OUT: "trans"}
    assert all("(address order)" in r.detail for r in plain)


def test_ses_keys_anchor_works_where_address_order_cannot():
    heap = _dropbear_heap()
    stray = rand(64)                                           # a third pair: order gives up
    heap.put(0x5000, libtomcrypt_state(stray[:32], 1, 0) + libtomcrypt_state(stray[32:], 1, 0))
    rows = {r.key: r for r in E.analyze(heap.memory(), "dropbear").rows if r.tier == "C"}
    assert rows[KEY_IN].direction == "c2s" and rows[KEY_OUT].direction == "s2c"
    assert rows[stray].direction == "?"


# --------------------------------------------------------------------------- keylog MODE


def _keylog_rows():
    return [E.KeyRow("openssh", "B", "c2s", "key", CHACHA, KEY_OUT, [], M.PROVEN_DERIVED, ""),
            E.KeyRow("openssh", "B", "s2c", "key", CHACHA, KEY_IN, [], M.PROVEN_DERIVED, "")]


def _modes(lines):
    return {line.split()[7][:8]: line.split()[3] for line in lines}


def test_newkeys_mode_of_c2s_is_out_for_a_client_and_in_for_a_server():
    """Regression: c2s used to be MODE OUT whatever the role -- wrong for every sshd row."""
    out, inn = KEY_OUT.hex()[:8], KEY_IN.hex()[:8]
    assert _modes(E.openssh_newkeys_lines(_keylog_rows(), 1, "client")) == {out: "OUT",
                                                                            inn: "IN"}
    assert _modes(E.openssh_newkeys_lines(_keylog_rows(), 1, "server")) == {out: "IN",
                                                                            inn: "OUT"}
    assert _modes(E.openssh_newkeys_lines(_keylog_rows(), 1)) == {out: "OUT", inn: "IN"}


def test_newkeys_mode_of_raw_halves_is_process_relative():
    rows = [E.KeyRow("dropbear", "C", d, "key", CHACHA, k, [], M.PROVEN_DERIVED, "")
            for d, k in (("recv", KEY_IN), ("trans", KEY_OUT))]
    assert _modes(E.openssh_newkeys_lines(rows, 1)) == {KEY_IN.hex()[:8]: "IN",
                                                        KEY_OUT.hex()[:8]: "OUT"}


def test_analysis_role_feeds_the_keylog_of_a_slice():
    analysis = E.analyze(openssh_heap(1).memory(), None)
    lines = E.openssh_newkeys_lines(analysis.rows, 1, analysis.role)
    assert _modes(lines) == {KEY_IN.hex()[:8]: "IN", KEY_OUT.hex()[:8]: "OUT"}


# --------------------------------------------------------------------------- AES/HMAC unchanged


ENC, MAC, IV = rand(32), rand(32), rand(16)


def _aes_heap(server_side=None):
    heap = Heap(1 << 15)
    name = heap.put(0x100, b"aes256-ctr\0")
    mac_name = heap.put(0x140, b"hmac-sha2-256\0")
    key_va, iv_va, mac_va = heap.put(0x200, ENC), heap.put(0x240, IV), heap.put(0x280, MAC)
    mac = struct.pack("<QiIQI4x", mac_name, 1, 32, mac_va, 32)
    enc = sshenc(heap, 0x1000, name, key_va, 32, 16, 16, iv_va, mac)
    other = sshenc(heap, 0x1100, name, heap.put(0x300, rand(32)), 32, 16, 16,
                   heap.put(0x340, rand(16)))
    heap.put(SLOT, struct.pack("<QQ", enc, other))
    if server_side is not None:
        session_state(heap, server_side)
    heap.put(0x4000, aes.expand_key(ENC))
    inner, outer = hkdf_midstate.hmac_sha256_midstates(MAC)
    heap.put(0x5000, hkdf_midstate.pack_state(inner) + hkdf_midstate.pack_state(outer))
    return heap, enc


@pytest.mark.parametrize("server_side", [None, 1], ids=["no-session_state", "session_state"])
def test_aes_and_hmac_rows_are_byte_identical_to_before(server_side):
    heap, enc = _aes_heap(server_side)
    rows = {r.kind: r.as_dict() for r in E.analyze(heap.memory(), "sshd").rows
            if r.tier == "B" and r.key in (ENC, IV, MAC)}
    base = ("tier B: OpenSSH newkeys/sshenc at 0x%x (aes256-ctr, key_len 32, iv_len 16) "
            "consistent; K not resident, no KDF proof" % enc)
    proof = "; memory-only proof (class D): %s -- a live %s in this process; direction " \
            "from the structure, not the proof"
    assert {k: (r["direction"], r["proven"], r["detail"]) for k, r in rows.items()} == {
        "key": ("c2s", M.PROVEN_DERIVED,
                base + proof % ("derived-state:aes:natural; 1 hit(s)", "AES-256 key")),
        "iv": ("c2s", E.UNVERIFIED, base),
        "mac": ("c2s", M.PROVEN_DERIVED,
                base + proof % ("derived-state:hmac-sha256:le; 2 hit(s)", "MAC key")),
    }


@pytest.mark.parametrize("path", ["memdiver/ssh_memproof.py", "memdiver/ssh_engine.py",
                                  "memdiver/ssh.py", "memdiver/ssh_packets.py"])
def test_changed_modules_stay_python38_clean(path):
    root = Path(E.__file__).resolve().parent.parent
    assert py38_violations((root / path).read_text(encoding="utf-8")) == []


# --------------------------------------------------------------------------- structure anchors


def test_aligned_pointers_keep_only_8_aligned_slots():
    heap = Heap()
    target = BASE + 0x1234
    heap.put(0x3000, struct.pack("<Q", target))
    heap.put(0x3013, struct.pack("<Q", target))                  # unaligned copy
    assert E._aligned_pointers(heap.memory(), target) == [BASE + 0x3000]


def test_newkeys_slots_feed_modes_and_role_like_a_fresh_search():
    memory = openssh_heap(1).memory()
    encs = E.find_openssh_newkeys(memory)
    slots = E.newkeys_slots(memory, encs)
    assert E.openssh_modes(memory, encs, slots) == E.openssh_modes(memory, encs)
    assert E.openssh_structure_role(memory, encs, slots) == \
        E.openssh_structure_role(memory, encs) == ("server", BASE + SLOT - E.SESSION_NEWKEYS_OFFSET)


def test_analysis_records_the_session_state_and_one_role_decision():
    analysis = E.analyze(openssh_heap(1).memory(), None)
    where = BASE + SLOT - E.SESSION_NEWKEYS_OFFSET
    assert analysis.anchors["session_state"] == ("server", where)
    assert analysis.role == "server" and analysis.stats["role-source"] == "structure"
    assert analysis.role_note and all(r.detail.endswith(analysis.role_note)
                                      for r in tier_b(analysis).values()
                                      if r.proven == E.UNVERIFIED)


def test_analysis_records_the_ses_keys_slots_of_recv_pairs():
    analysis = E.analyze(_dropbear_heap().memory(), "dropbear")
    assert analysis.anchors["ses.keys"] == {BASE + 0x2000: [BASE + 0x8008]}
    assert E.analyze(_dropbear_heap(anchor=False).memory(), None).anchors["ses.keys"] == {}


def _no_rescan(monkeypatch):
    def boom(*_args, **_kwargs):
        raise AssertionError("structure searched again")
    for name in ("find_openssh_newkeys", "openssh_structure_role", "find_chacha_pairs",
                 "dropbear_keys_modes"):
        monkeypatch.setattr(E, name, boom)


def test_session_times_read_the_analysis_anchors_without_searching_again(monkeypatch):
    heap = openssh_heap(1)
    heap.put(SLOT - E.SESSION_NEWKEYS_OFFSET + E.OPENSSH_REKEY_TIME, struct.pack("<Q", 1736))
    openssh = heap.memory()
    openssh_analysis = E.analyze(openssh, None)
    heap = _dropbear_heap()
    for offset in E.DROPBEAR_TIME_SLOTS:
        heap.put(0x8008 + offset, struct.pack("<Q", 1739))
    dropbear = heap.memory()
    dropbear_analysis = E.analyze(dropbear, "dropbear")
    expected = (P.openssh_rekey_time(openssh), P.dropbear_session_time(dropbear))
    _no_rescan(monkeypatch)
    assert (P.openssh_rekey_time(openssh, openssh_analysis),
            P.dropbear_session_time(dropbear, dropbear_analysis)) == expected
    assert expected == ((1736, BASE + SLOT - E.SESSION_NEWKEYS_OFFSET + 440),
                        (1739, BASE + 0x8008 - 0x30))


def test_an_implementation_filter_that_skipped_the_structure_falls_back_to_a_search():
    heap = openssh_heap(1)
    heap.put(SLOT - E.SESSION_NEWKEYS_OFFSET + E.OPENSSH_REKEY_TIME, struct.pack("<Q", 1736))
    memory = heap.memory()
    analysis = E.analyze(memory, None, implementation="go")
    assert "session_state" not in analysis.anchors and "ses.keys" not in analysis.anchors
    assert P.openssh_rekey_time(memory, analysis) == P.openssh_rekey_time(memory)
    assert P.openssh_rekey_time(memory, analysis)[0] == 1736


def test_keylog_modes_derive_from_the_direction_table():
    assert E.NEWKEYS_MODES == {"client": {"c2s": "OUT", "s2c": "IN"},
                               "server": {"c2s": "IN", "s2c": "OUT"}}
    for role, table in E.DIRECTIONS.items():
        for mode, direction in table.items():
            assert E._direction(mode, role) == direction
            assert E.newkeys_mode(direction, role) == E.newkeys_mode(mode)

"""F4: a Dropbear SERVER's AES-CTR keys get their direction and MAC key from its own memory.

Synthetic process memory with Dropbear 2022.83's ``struct key_context`` (``recv`` then
``trans``, 4616 = 0x1208 bytes each): a libtomcrypt CTR header 40 bytes into each half, the
word-swapped AES schedule at half + 0x140, the ``mackey`` 0x10a0 bytes past the schedule, and
a pointer to the struct (``ses.keys``). Checked: ``recv`` -> c2s and ``trans`` -> s2c for the
server; the MAC key length from the zero tail; no anchor, an ambiguous anchor, no CTR header,
an empty ``mackey``, a client (``dbclient``) or no process name -> the old unbound AES row.
"""
import random
import struct

from memdiver.vol3plugins.linux.secrets import aes, hkdf_midstate, ssh_kdf, state_proof
from memdiver.vol3plugins.memdiver import ssh_engine as E
from memdiver.vol3plugins.memdiver import ssh_memproof as M

RNG = random.Random(0xF4)
BASE = 0x7F00_3000_0000
KEYS = 0x4000                       # key_context (recv half) offset in the heap
SLOT = 0x9008                       # the ses.keys pointer slot


def rand(n):
    return bytes(RNG.getrandbits(8) for _ in range(n))


ENC_RECV, ENC_TRANS = rand(32), rand(32)
MAC_RECV, MAC_TRANS = rand(32), rand(32)


class Heap(object):
    def __init__(self, size=1 << 16):
        self.data = bytearray(rand(size))

    def put(self, offset, blob):
        self.data[offset:offset + len(blob)] = blob
        return BASE + offset

    def memory(self):
        return E.Memory([(BASE, bytes(self.data))])


def ctr_header(blocklen=16, mode=E.DROPBEAR_CTR_BIG_ENDIAN):
    return E.DROPBEAR_CTR_HEADER.pack(0, blocklen, blocklen, mode, 0)


def put_half(heap, half, enc, mac, header=None):
    heap.put(half + E.DROPBEAR_CIPHER_STATE, ctr_header() if header is None else header)
    heap.put(half + E.DROPBEAR_CTR_SCHEDULE, ssh_kdf.swap_words(aes.expand_key(enc)))
    heap.put(half + E.DROPBEAR_MAC_KEY, mac.ljust(E.DROPBEAR_MAX_MAC_LEN, b"\0"))


def dropbear_heap(macs=(MAC_RECV, MAC_TRANS), anchors=(KEYS,), header=None):
    heap = Heap()
    put_half(heap, KEYS, ENC_RECV, macs[0], header)
    put_half(heap, KEYS + E.DROPBEAR_DIRECTIONAL, ENC_TRANS, macs[1], header)
    for index, target in enumerate(anchors):
        heap.put(SLOT + 16 * index, struct.pack("<Q", BASE + target))
    return heap


def session_rows(heap, name="dropbear", proofs=False):
    """Tier C rows; ``proofs`` runs the memory-only oracles (seconds of residue search)."""
    return [r for r in E.analyze(heap.memory(), name, memory_proofs=proofs).rows if r.tier == "C"]


def by_slot(rows):
    return {(r.direction, r.kind): r for r in rows}


def test_server_halves_give_direction_cipher_and_mac_key():
    rows = by_slot(session_rows(dropbear_heap()))
    assert sorted(rows) == [("c2s", "key"), ("c2s", "mac"), ("s2c", "key"), ("s2c", "mac")]
    assert rows["c2s", "key"].key == ENC_RECV and rows["s2c", "key"].key == ENC_TRANS
    assert rows["c2s", "mac"].key == MAC_RECV and rows["s2c", "mac"].key == MAC_TRANS
    assert {r.implementation for r in rows.values()} == {"dropbear"}
    assert {r.cipher for k, r in rows.items() if k[1] == "key"} == {"aes256-ctr"}
    assert {r.cipher for k, r in rows.items() if k[1] == "mac"} == {"hmac-sha2-256"}
    assert "key_context.recv" in rows["c2s", "key"].detail
    assert "key_context.trans" in rows["s2c", "mac"].detail


def test_aes_keys_prove_from_memory_alone_and_mac_without_state_stays_unverified():
    rows = by_slot(session_rows(dropbear_heap(), proofs=True))
    assert rows["c2s", "key"].proven == M.PROVEN_DERIVED == rows["s2c", "key"].proven
    assert rows["c2s", "mac"].proven == E.UNVERIFIED        # no midstate, no packet residue
    assert not any(E.is_peer_bound(r.proven) for r in rows.values())


def test_mac_key_with_its_hmac_midstate_resident_proves_memory_only():
    heap = dropbear_heap()
    _encoding, needle = state_proof.hmac_needles(hkdf_midstate, MAC_TRANS, "sha256")[0]
    heap.put(0xC000, needle)
    rows = by_slot(session_rows(heap, proofs=True))
    assert rows["s2c", "mac"].proven == M.PROVEN_DERIVED
    assert rows["c2s", "mac"].proven == E.UNVERIFIED


def test_keys_follow_their_half_not_the_address_order():
    """Wrong-direction negative: the recv key is never reported s2c, the trans key never c2s."""
    rows = by_slot(session_rows(dropbear_heap()))
    assert rows["c2s", "key"].key != ENC_TRANS and rows["s2c", "key"].key != ENC_RECV
    assert rows["c2s", "mac"].key != MAC_TRANS and rows["s2c", "mac"].key != MAC_RECV


def test_twenty_byte_mac_key_is_hmac_sha1_by_its_zero_tail():
    sha1 = rand(20)
    rows = by_slot(session_rows(dropbear_heap(macs=(sha1, MAC_TRANS))))
    assert rows["c2s", "mac"].cipher == "hmac-sha1" and rows["c2s", "mac"].key == sha1


def test_missing_mac_key_gives_no_mac_row():
    rows = by_slot(session_rows(dropbear_heap(macs=(bytes(32), b"\x01" * 32))))
    assert sorted(rows) == [("c2s", "key"), ("s2c", "key")]


def _unbound(rows):
    return [r for r in rows if r.direction == "?" and r.implementation == "?"
            and r.kind == "key" and "not bound to SSH" in r.detail]


def test_no_anchor_keeps_the_unbound_aes_rows():
    rows = session_rows(dropbear_heap(anchors=()))
    assert len(_unbound(rows)) == 2 and len(rows) == 2


def test_ambiguous_anchor_keeps_the_unbound_aes_rows():
    """A pointer to the struct AND one 4616 bytes before it: the recv schedule reads as both."""
    rows = session_rows(dropbear_heap(anchors=(KEYS, KEYS - E.DROPBEAR_DIRECTIONAL)))
    recv = [r for r in rows if r.key == ENC_RECV]
    assert len(recv) == 1 and _unbound(recv)
    assert not [r for r in rows if r.kind == "mac" and r.key == MAC_RECV]


def test_no_ctr_header_keeps_the_unbound_aes_rows():
    for header in (ctr_header(blocklen=8), ctr_header(mode=0)):
        rows = session_rows(dropbear_heap(header=header))
        assert len(_unbound(rows)) == 2 and len(rows) == 2


def test_client_and_nameless_processes_are_unchanged():
    for name in ("dbclient", None):
        rows = [r for r in E.analyze(dropbear_heap().memory(), name, show_unbound=True,
                                     memory_proofs=False).rows if r.tier == "C"]
        assert len(_unbound(rows)) == 2 and len(rows) == 2, name


def test_dropbear_ctr_halves_and_mac_key_helpers():
    memory = dropbear_heap().memory()
    schedules = E.find_aes_schedules(memory)
    halves = E.dropbear_ctr_halves(memory, schedules)
    recv, trans = BASE + KEYS, BASE + KEYS + E.DROPBEAR_DIRECTIONAL
    assert sorted(halves.values()) == [("recv", recv), ("trans", trans)]
    assert all(va - half == E.DROPBEAR_CTR_SCHEDULE for va, (_m, half) in halves.items())
    assert E.DROPBEAR_DIRECTIONAL == 0x1208 and E.DROPBEAR_MAC_KEY - E.DROPBEAR_CTR_SCHEDULE == 0x10a0
    name, key, va = E.dropbear_mac_key(memory, trans)
    assert (name, key, va) == ("hmac-sha2-256", MAC_TRANS, trans + E.DROPBEAR_MAC_KEY)
    assert E.dropbear_mac_key(memory, BASE + 0x100000) is None        # unreadable

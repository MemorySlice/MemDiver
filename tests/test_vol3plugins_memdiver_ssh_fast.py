"""memdiver.ssh ``--fast``: the opt-in Tier A screen (first hash block, impossible-tuple
pruning, per-exchange early stop) proves what the default, exhaustive mode proves on the
existing fixtures, with fewer full derivations."""
import struct

import pytest

from memdiver.vol3plugins.linux.secrets import ssh_kdf
from memdiver.vol3plugins.memdiver import ssh_engine as E
from tests.test_vol3plugins_memdiver_ssh import (Heap, _libssh_heap, _openssh_heap, high_bit,
                                                 low_bit, rand)
from tests.test_vol3plugins_memdiver_ssh_paramiko import _paramiko_after_newkeys


def _tier_a(analysis):
    """Tier A rows, comparable across modes (addresses as a sorted list)."""
    return sorted((r.implementation, r.letter, r.direction, r.kind, r.cipher, r.key,
                   tuple(sorted(r.addresses)), r.proven, r.detail, r.locator, r.session,
                   r.context) for r in analysis.rows if r.tier == "A")


def _go_heap():
    heap = Heap()
    k_enc = ssh_kdf.encode_mpint(high_bit(32))
    h = rand(32)
    d = ssh_kdf.derive_all(k_enc, h, h, 64, "sha256")
    h_va, k_va = heap.put(0x1000, h), heap.put(0x2000, k_enc)
    heap.put(0x4000, struct.pack("<16Q", h_va, 32, 32, k_va, len(k_enc), 48, heap.base + 0x3000,
                                 51, 64, heap.base + 0x3100, 83, 96, 5, h_va, 32, 32))
    heap.put(0x5000, d["C"][32:] + d["C"][:32])
    heap.put(0x5200, d["D"][32:] + d["D"][:32])
    return heap


def _wolfssh_heap():
    heap = Heap(1 << 15)
    k_raw, h = high_bit(32), rand(32)
    d = ssh_kdf.derive_all(ssh_kdf.encode_mpint(k_raw), h, h, 64, "sha256")
    heap.put(0x1000, h + rand(32) + struct.pack("<I", 32) + k_raw + rand(1028 - 32)
             + struct.pack("<I", 32) + h + rand(32) + struct.pack("<I", 32) + d["A"][:16]
             + b"\x10" + d["C"][:32] + b"\x20" + d["E"][:32])
    return heap


def _libssh():
    k_raw, h = low_bit(32), rand(32)
    d = ssh_kdf.derive_all(ssh_kdf.encode_mpint(k_raw), h, h, 64, "sha256")
    return _libssh_heap(k_raw, h, d)


FIXTURES = {
    "libssh": (_libssh, "client"),
    "paramiko": (lambda: _paramiko_after_newkeys()[0], "python3"),
    "go": (_go_heap, "client"),
    "wolfssh": (_wolfssh_heap, "client"),
    "openssh-with-K": (lambda: _openssh_heap(k_resident=True)[0], "ssh"),
}


@pytest.mark.parametrize("name", sorted(FIXTURES))
def test_fast_mode_proves_the_same_tier_a_rows(name):
    build, process = FIXTURES[name]
    memory = build().memory()
    exact = E.analyze(memory, process)
    fast = E.analyze(memory, process, fast=True)
    assert [r for r in exact.rows if r.tier == "A" and r.proven == E.PROVEN]
    assert _tier_a(fast) == _tier_a(exact)


def test_fast_mode_keeps_a_wrong_k_rejected():
    k_raw, h = low_bit(32), rand(32)
    d = ssh_kdf.derive_all(ssh_kdf.encode_mpint(k_raw), h, h, 64, "sha256")
    memory = _libssh_heap(k_raw, h, d, own_keys=False).memory()
    assert _tier_a(E.analyze(memory, "client", fast=True)) == _tier_a(E.analyze(memory, "client"))


# --------------------------------------------------------------------------- rekey + early stop


def _rekey_process():
    """One process, two exchanges of one session: (K1, H1, sid=H1) and the rekey
    (K2, H2, sid=H1), each with its C/D keys resident; tuples are the K x H cross product."""
    heap = Heap(1 << 15)
    k1, k2 = ssh_kdf.encode_mpint(high_bit(32)), ssh_kdf.encode_mpint(high_bit(32))
    h1, h2 = rand(32), rand(32)
    first = ssh_kdf.derive_all(k1, h1, h1, 64, "sha256")
    rekey = ssh_kdf.derive_all(k2, h2, h1, 64, "sha256")
    for index, letter in enumerate("ABCDEF"):
        heap.put(0x1000 + 0x80 * index, first[letter])
        heap.put(0x2000 + 0x80 * index, rekey[letter])
    tuples = [E.KexTuple("test", [k], h, h1, "sha256", {"H": heap.base + 0x10})
              for k in (k1, k2) for h in (h1, h2)]
    return heap.memory(), tuples, first, rekey


def _proven_keys(memory, evidences):
    rows, _keys = E._tier_a_rows(memory, evidences)
    return {(r.session, r.letter, r.key) for r in rows}


@pytest.mark.parametrize("batch", [1, E.FAST_BATCH])
def test_rekey_both_exchanges_stay_proven_in_fast_mode(monkeypatch, batch):
    monkeypatch.setattr(E, "FAST_BATCH", batch)
    memory, tuples, first, rekey = _rekey_process()
    exact = _proven_keys(memory, E.prove(memory, tuples))
    fast = _proven_keys(memory, E.prove(memory, tuples, fast=True))
    assert fast == exact
    for exchange in (first, rekey):                  # all six keys of BOTH exchanges
        assert {letter for _sid, letter, key in fast
                if exchange[letter].startswith(key)} == set(ssh_kdf.LETTERS)


def _count_derivations(monkeypatch, length=ssh_kdf.MAX_DERIVED):
    """The ``derive_all`` calls of ``length`` bytes (64: full; FIRST_BLOCK: the screen)."""
    calls = []
    real = ssh_kdf.derive_all

    def counting(k_encoded, exchange_hash, session_id, size=ssh_kdf.MAX_DERIVED,
                 hash_name="sha256"):
        if size == length:
            calls.append(exchange_hash)
        return real(k_encoded, exchange_hash, session_id, size, hash_name)

    monkeypatch.setattr(ssh_kdf, "derive_all", counting)
    return calls


def test_a_settled_exchange_skips_its_remaining_tuples(monkeypatch):
    """Batch size 1: once (K1, H1) proves all six letters, the other (K, H1) tuples are not
    even screened; the rekey's H2 tuples still are, and both exchanges are proven."""
    monkeypatch.setattr(E, "FAST_BATCH", 1)
    memory, tuples, _first, _rekey = _rekey_process()
    h1, sid = tuples[0].exchange_hash, tuples[0].session_id
    wrong_ks = [E.KexTuple("test", [ssh_kdf.encode_mpint(high_bit(32))], h1, sid, "sha256",
                           {"H": 1}) for _ in range(5)]
    screened = _count_derivations(monkeypatch, E.FIRST_BLOCK)
    proven = E.prove(memory, tuples + wrong_ks, fast=True)
    assert len({e.kex.exchange_hash for e in proven}) == 2
    assert screened == [h1] + [tuples[1].exchange_hash] * 2     # (K1,H1), then the H2 tuples


def test_fast_mode_runs_fewer_full_derivations(monkeypatch):
    heap = _paramiko_after_newkeys()[0]
    memory = heap.memory()
    tuples = E.find_python_kex(memory) + _rekey_process()[1]
    calls = _count_derivations(monkeypatch)
    E.prove(memory, tuples)
    exhaustive = len(calls)
    del calls[:]
    E.prove(memory, tuples, fast=True)
    assert len(calls) < exhaustive


# --------------------------------------------------------------------------- pruning


def test_a_wrong_length_h_is_dropped_before_any_derivation(monkeypatch):
    memory, tuples, _first, _rekey = _rekey_process()
    short_h = E.KexTuple("test", tuples[0].k_options, rand(20), rand(20), "sha256", {"H": 1})
    kept = [kex for _index, kex in E._drop_impossible(list(enumerate(tuples + [short_h])))]
    assert short_h not in kept and kept == tuples
    unknown = E.KexTuple("test", tuples[0].k_options, rand(20), rand(20), None, {})
    assert E._drop_impossible([(0, unknown)]) == [(0, unknown)]   # no kex hash: kept


def test_first_exchanges_are_tried_first():
    sid, h = rand(32), rand(32)
    rekey = E.KexTuple("t", [b"\0\0\0\1\1"], h, sid, "sha256")
    first = E.KexTuple("t", [b"\0\0\0\1\1"], sid, sid, "sha256")
    assert [kex for _i, kex in E._fast_order([(0, rekey), (1, first)])] == [first, rekey]


def test_the_default_mode_is_unchanged_and_fast_is_opt_in():
    assert E.prove.__kwdefaults__ == {"fast": False}
    assert E.prove.__defaults__ == (E.MAX_COMBINATIONS,)

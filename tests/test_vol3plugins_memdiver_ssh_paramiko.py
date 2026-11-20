"""``memdiver.ssh`` after Paramiko's NEWKEYS, ``--comm`` and peer binding, on synthetic memory.

Pinned:

* Paramiko sets ``Transport.K = None`` at NEWKEYS (the int object is freed: a pymalloc free-list
  link over its refcount), but the encoded K its exchange-hash ``Message`` held stays resident.
  An encoded K x the live ``H`` bytes object is a Tier A proof (``cpython:encoded-K+bytes``);
  those tuples come FIRST (an exchange-hash tail first of all), so the 50,000-tuple cap of
  ``prove`` cuts the int x bytes tuples, never them. The KEXINIT cookie is located through the
  attribute storage that references the H object; a freed KEXINIT gives none.
* ``--comm`` selects processes by name, a union with ``--pid``; without it the default set.
* Within one run, a process without a K of its own binds keys to another process's Tier A
  proof: C/D only as cipher state (an AES schedule) or an unbound row, E/F only when their bytes
  are present AND the session's C or D is bound here. ``peer-bound:<pid>``, Tier C -- never
  ``oracle:ssh-kdf-consistency``, never Tier A. A process with its own proof is never re-read.

The real-data claims (v2b/v2c: every Paramiko client proves A-F equal to the sidecar, the v2b
Paramiko server binds C-F to its libssh client) are C-SSH7 in ``test_vol3plugins_corpus_gate.py``.
"""
import struct
from types import SimpleNamespace

import pytest

from memdiver.vol3plugins.linux.secrets import aes, ssh_kdf
from memdiver.vol3plugins.memdiver import ssh_engine as E
from tests.test_vol3plugins_memdiver_ssh import Heap, _libssh_heap, _rows, high_bit, rand
from tests.test_vol3plugins_memdiver_ssh_wireshark import kexinit
from tests.test_vol3plugins_secrets_cpython_heap import bytes_object, pool_bytes

BYTES_TYPE_AT, LONG_TYPE_AT = 0x10, 0x20


def _py_bytes(heap, at, blob, refcnt=1):
    """A live CPython bytes object at ``heap.base + at``; returns the OBJECT's address."""
    heap.put(at, struct.pack("<QQQQ", refcnt, heap.base + BYTES_TYPE_AT, len(blob),
                             0xFFFFFFFFFFFFFFFF) + blob + b"\0")
    return heap.base + at


def _freed_k_int(heap, at, k_int):
    """``Transport.K`` after ``self.K = None``: a pymalloc free-list link over ``ob_refcnt``,
    ``ob_type`` and the 30-bit digits intact -- not a live int."""
    digits = [(k_int >> (30 * i)) & ((1 << 30) - 1) for i in range(9)]
    heap.put(at, struct.pack("<QQQ9I", heap.base + at + 0x40, heap.base + LONG_TYPE_AT, 9, *digits))


def _exchange_hash_tail(k_enc):
    """The end of the exchange-hash input: ``string(Q_C) string(Q_S) mpint(K)`` (RFC 8731)."""
    return ssh_kdf.encode_string(rand(32)) + ssh_kdf.encode_string(rand(32)) + k_enc


def _paramiko_after_newkeys(tail_at=0x5003, h_ref_gap=0x80, encoded=True):
    """A Paramiko ``Transport`` after NEWKEYS: K freed, its encoded form in an exchange-hash
    tail, ``H`` and the two derived MAC keys as live bytes objects, the live
    ``local_kex_init`` referenced from the attribute storage that references H, and a freed
    ``remote_kex_init`` (glibc: its first two words overwritten)."""
    heap = Heap(1 << 16)
    k_raw = high_bit(32)
    k_enc = ssh_kdf.encode_mpint(k_raw)
    h = rand(32)
    d = ssh_kdf.derive_all(k_enc, h, h, 64, "sha256")
    _freed_k_int(heap, 0x1000, int.from_bytes(k_raw, "big"))
    h_obj = _py_bytes(heap, 0x2000, h, refcnt=2)                    # Transport.H is session_id
    for blob, at in ((d["E"][:32], 0x2100), (d["F"][:32], 0x2200), (rand(32), 0x2300)):
        _py_bytes(heap, at, blob)
    if encoded:
        heap.put(tail_at, _exchange_hash_tail(k_enc))
    cookies = {"client": rand(16), "server": rand(16)}
    local = _py_bytes(heap, 0x3000, kexinit(cookies["client"]))
    remote = _py_bytes(heap, 0x3400, kexinit(cookies["server"],
                                             "curve25519-sha256,kex-strict-s-v00@openssh.com"))
    heap.put(0x3400, struct.pack("<QQ", heap.base + 0x9000, 0x5A5A5A5A5A5A5A5A))   # freed
    heap.put(0x6000, struct.pack("<Q", h_obj))                       # values[i]
    heap.put(0x6000 + h_ref_gap, struct.pack("<QQ", local, remote))  # values[j], values[j+1]
    return heap, k_enc, h, d, cookies


# --------------------------------------------------------------------------- encoded K (Tier A)


def test_paramiko_after_newkeys_proves_from_the_encoded_k():
    heap, k_enc, h, d, _cookies = _paramiko_after_newkeys()
    memory = heap.memory()
    analysis = E.analyze(memory, "python3")
    proven = _rows(analysis, tier="A", proven=E.PROVEN)
    assert {(r.letter, r.key) for r in proven} == {("E", d["E"][:32]), ("F", d["F"][:32])}
    assert {(r.implementation, r.locator) for r in proven} == {
        ("python/paramiko", E.PY_ENCODED_K_LOCATOR)}
    assert analysis.stats["paramiko-encoded-K"] > 0
    # the freed K int is no live int: the int x bytes locator has nothing to offer
    assert not [t for t in E.find_python_kex(memory) if t.locator == E.PY_INT_K_LOCATOR]


def test_without_a_resident_encoded_k_nothing_is_proven():
    heap, _k, _h, _d, _c = _paramiko_after_newkeys(encoded=False)
    assert not _rows(E.analyze(heap.memory(), "python3"), proven=E.PROVEN)


def test_exchange_hash_tail_ranks_first_and_encoded_k_precedes_the_ints():
    heap, k_enc, _h, _d, _c = _paramiko_after_newkeys(tail_at=0xF003)
    for at in (0x8001, 0x8101, 0x8201):                    # lower addresses, no tail
        heap.put(at, ssh_kdf.encode_mpint(high_bit(32)))
    for index in range(4):                                  # live big ints (RSA/DH residue)
        value = int.from_bytes(high_bit(32), "big")
        digits = [(value >> (30 * i)) & ((1 << 30) - 1) for i in range(9)]
        heap.put(0x9000 + 0x40 * index, struct.pack("<QQQ9I", 1, heap.base + LONG_TYPE_AT, 9,
                                                    *digits))
    memory = heap.memory()
    tuples = E.find_python_kex(memory)
    locators = [t.locator for t in tuples]
    assert locators.index(E.PY_INT_K_LOCATOR) == locators.count(E.PY_ENCODED_K_LOCATOR)
    # the tail (K, and Q_S: a 32-byte string after a field, also a string-K look-alike) sits
    # ABOVE the three look-alikes, yet all its tuples come first
    tail = [E.ends_exchange_hash_input(memory, t.where["K"]) for t in tuples if t.locator == E.PY_ENCODED_K_LOCATOR]
    ranked = tail.index(False)
    assert ranked and not any(tail[ranked:])
    assert (k_enc,) in {t.k_options for t in tuples[:ranked]}
    assert max(t.where["K"] for t in tuples[ranked:len(tail)]) < min(t.where["K"] for t in tuples[:ranked])


def test_the_tuple_cap_cuts_the_int_tuples_not_the_encoded_k(monkeypatch):
    """Under the cap the encoded-K tuples, tried first, still prove; the same tuples behind
    the int x bytes ones (the order before) prove nothing. The cap stays 50,000."""
    assert E.MAX_COMBINATIONS == 50000
    heap, _k, _h, _d, _c = _paramiko_after_newkeys(tail_at=0xF003)
    for index in range(40):
        value = int.from_bytes(high_bit(32), "big")
        digits = [(value >> (30 * i)) & ((1 << 30) - 1) for i in range(9)]
        heap.put(0x9000 + 0x40 * index, struct.pack("<QQQ9I", 1, heap.base + LONG_TYPE_AT, 9,
                                                    *digits))
    memory = heap.memory()
    tuples = E.find_python_kex(memory)
    encoded = [t for t in tuples if t.locator == E.PY_ENCODED_K_LOCATOR]
    ints = [t for t in tuples if t.locator == E.PY_INT_K_LOCATOR]
    cap = len(encoded)
    assert len(ints) > cap
    assert E.prove(memory, tuples, max_combinations=cap)
    assert not E.prove(memory, ints + encoded, max_combinations=cap)
    monkeypatch.setattr(E.prove, "__defaults__", (cap,))   # analyze() runs under that cap
    assert _rows(E.analyze(memory, "python3"), tier="A", proven=E.PROVEN)


# --------------------------------------------------------------------------- the cookie


def test_cookie_located_through_the_attribute_storage_of_the_h_object():
    heap, k_enc, _h, _d, cookies = _paramiko_after_newkeys()
    memory = heap.memory()
    analysis = E.analyze(memory, "python3")
    (secret,) = E.shared_secrets(memory, analysis)
    assert secret.k_encoded == k_enc and secret.locator == E.PY_ENCODED_K_LOCATOR
    # only the live local_kex_init: the freed remote one is referenced but no live object
    assert [(c.side, c.cookie, c.source) for c in secret.cookies] == [
        ("client", cookies["client"], "cpython:kex_init bytes")]
    assert memory.read(secret.cookies[0].va, 16) == cookies["client"]
    assert secret.lines() == ["%s SHARED_SECRET %s" % (cookies["client"].hex(), k_enc[4:].hex())]


def test_cookie_beyond_the_attribute_window_of_h_is_not_located():
    heap, _k, _h, _d, _c = _paramiko_after_newkeys(h_ref_gap=E.PY_ATTRIBUTE_WINDOW + 0x100)
    memory = heap.memory()
    (secret,) = E.shared_secrets(memory, E.analyze(memory, "python3"))
    assert secret.cookies == [] and secret.lines() == []


# --------------------------------------------------------------------------- --comm


@pytest.fixture
def ssh_plugin():
    pytest.importorskip("volatility3")
    from memdiver.vol3plugins.memdiver import ssh
    return ssh


TASKS = [SimpleNamespace(pid=11587, comm="libssh_client"), SimpleNamespace(pid=11578, comm="python3"),
         SimpleNamespace(pid=11794, comm="sshd")]


def _selection(ssh, monkeypatch, config, msl=False):
    """``(plugin._targets(), calls)`` with process_scope's walks replaced by fakes over TASKS."""
    calls = {}
    scope = ssh.process_scope
    monkeypatch.setattr(scope, "base_layer", lambda context, config: "base")
    monkeypatch.setattr(scope, "kernel_module", lambda context, config: "kernel-module")
    monkeypatch.setattr(scope, "comm", lambda task: task.comm)
    monkeypatch.setattr(scope, "selected_tasks", lambda context, kernel, pids, comms: [
        t for t in TASKS if t.pid in set(pids) or t.comm in set(comms)])

    def process_targets(context, kernel, pids, wanted, all_regions):
        calls["process_targets"] = (list(pids), wanted)
        return ["by-pid"]

    def targets(context, config, name, wanted):
        calls["targets"] = wanted
        return ["default"]

    monkeypatch.setattr(scope, "process_targets", process_targets)
    monkeypatch.setattr(scope, "targets", targets)
    plugin = object.__new__(ssh.SSHKeys)
    plugin._config_cache = dict(config, kernel="kernel")
    plugin._context = SimpleNamespace(layers={"base": SimpleNamespace(metadata={"msl": msl})})
    return plugin._targets(), calls


def test_comm_requirement_is_an_optional_name_list(ssh_plugin):
    (comm,) = [r for r in ssh_plugin.SSHKeys.get_requirements() if r.name == "comm"]
    assert comm.optional and "python3" in comm.description


def test_comm_and_pid_select_a_union(ssh_plugin, monkeypatch):
    found, calls = _selection(ssh_plugin, monkeypatch, {"comm": ["python3"], "pid": [11587]})
    assert found == ["by-pid"] and calls["process_targets"] == ([11578, 11587],
                                                               ssh_plugin.is_ssh_process)
    found, calls = _selection(ssh_plugin, monkeypatch, {"comm": ["python3", "sshd"]})
    assert calls["process_targets"][0] == [11578, 11794]


def test_without_comm_the_default_set_and_a_missing_name_selects_nothing(ssh_plugin, monkeypatch):
    found, calls = _selection(ssh_plugin, monkeypatch, {"pid": [11587]})
    assert found == ["default"] and calls == {"targets": ssh_plugin.is_ssh_process}
    found, calls = _selection(ssh_plugin, monkeypatch, {"comm": ["nosuch"]})
    assert found == [] and calls == {}
    found, calls = _selection(ssh_plugin, monkeypatch, {"comm": ["python3"]}, msl=True)
    assert found == ["default"]     # a .msl slice is its one process


# --------------------------------------------------------------------------- peer binding

POOL_VA = 0x7F00_0040_0000      # a 16 KiB pymalloc pool (80-byte blocks)


def _libssh_peer():
    k_raw, h = high_bit(32), rand(32)
    d = ssh_kdf.derive_all(ssh_kdf.encode_mpint(k_raw), h, h, 64, "sha256")
    analysis = E.analyze(_libssh_heap(k_raw, h, d).memory(), "libssh_client")
    assert {r.letter for r in _rows(analysis, tier="A", proven=E.PROVEN)} == set("ABCDEF")
    return analysis, d


def _keyless_server(d, schedules=("C", "D"), mac_in_freed_bytes="E", show_unbound=False):
    """A Paramiko server whose K is gone: the AES schedules of ``schedules`` (C natural, D
    word-swapped, as OpenSSL / libtomcrypt keep them) and the MAC key ``mac_in_freed_bytes`` as
    the payload of a FREED bytes object in a pymalloc pool."""
    heap = Heap(1 << 15)
    for letter, at in zip(schedules, (0x1000, 0x2000)):
        schedule = aes.expand_key(d[letter][:32])
        heap.put(at, schedule if letter == "C" else ssh_kdf.swap_words(schedule))
    blocks = {0: bytes_object(rand(32))}
    if mac_in_freed_bytes:
        blocks[1] = bytes_object(d[mac_in_freed_bytes][:32])
    pool = pool_bytes(POOL_VA, 4, 16384, 3, blocks, free=(1,) if mac_in_freed_bytes else (),
                      carved=3)
    memory = heap.memory([(POOL_VA, pool)])
    return memory, E.analyze(memory, "python3", show_unbound=show_unbound)


def _bind(entries, memories):
    reads = []

    def read(index):
        reads.append(index)
        return memories[index]

    return E.bind_peers(entries, read), reads


def test_keyless_server_binds_cipher_state_and_a_present_mac_key_never_as_tier_a():
    peer, d = _libssh_peer()
    memory, server = _keyless_server(d)
    assert server.rows == []
    before = [(r.letter, r.proven, r.key) for r in peer.rows]
    bound, reads = _bind([(11587, peer), (11578, server)], [None, memory])
    assert bound == 3 and reads == [1]
    assert {(r.letter, r.direction, r.kind, r.key) for r in server.rows} == {
        ("C", "c2s", "key", d["C"][:32]), ("D", "s2c", "key", d["D"][:32]),
        ("E", "c2s", "mac", d["E"][:32])}                     # F is not in this process
    for row in server.rows:
        assert row.tier == "C" and row.proven == "peer-bound:11587" and row.proven != E.PROVEN
        assert E.is_peer_bound(row.proven) and E.is_proven(row.proven)
        assert "no KDF proof here" in row.detail and "pid 11587 (libssh)" in row.detail
    (mac,) = [r for r in server.rows if r.letter == "E"]
    assert "1 CPython bytes object (free)" in mac.detail
    assert all("derived-state:aes" in r.detail for r in server.rows if r.kind == "key")
    assert [(r.letter, r.proven, r.key) for r in peer.rows] == before


def test_mac_keys_bind_only_with_a_bound_cipher_key_of_their_session():
    peer, d = _libssh_peer()
    memory, server = _keyless_server(d, schedules=(), mac_in_freed_bytes="E")
    bound, reads = _bind([(11587, peer), (11578, server)], [None, memory])
    assert bound == 0 and server.rows == [] and reads == [1]


def test_an_unbound_row_is_bound_in_place():
    peer, d = _libssh_peer()
    memory, server = _keyless_server(d, schedules=("C",), mac_in_freed_bytes=None,
                                     show_unbound=True)
    (row,) = [r for r in server.rows if r.direction == "?" and r.key == d["C"][:32]]
    bound, _reads = _bind([(11587, peer), (11578, server)], [None, memory])
    assert bound == 1 and (row.letter, row.direction, row.proven) == ("C", "c2s", "peer-bound:11587")
    assert row.detail.startswith("tier C: AES key schedule") and "peer-bound:" in row.detail


def test_nothing_is_read_without_a_peer_proof_or_for_a_process_with_its_own():
    peer, d = _libssh_peer()
    memory, server = _keyless_server(d)
    assert _bind([(11578, server)], [memory]) == (0, [])
    other, _d2 = _libssh_peer()
    assert _bind([(11587, peer), (11600, other)], [None, None]) == (0, [])


def test_keys_a_structure_already_binds_are_left_alone():
    peer, d = _libssh_peer()
    held = [E.KeyRow("openssh", "B", direction, "key", "aes256-ctr", d[letter][:32], [0x1000],
                     E.UNVERIFIED, "tier B") for letter, direction in (("C", "c2s"), ("D", "s2c"))]
    server = E.Analysis(list(held), 0, [], {})
    bound, reads = _bind([(11587, peer), (11794, server)], [None, None])
    assert (bound, reads) == (0, []) and [r.proven for r in server.rows] == [E.UNVERIFIED] * 2


def test_the_plugin_binds_after_the_run_reading_the_keyless_process_again(ssh_plugin, monkeypatch):
    peer, d = _libssh_peer()
    memory, server = _keyless_server(d)
    reads = []

    def target_segments(context, config, target):
        reads.append(target.pid)
        return memory.segments

    monkeypatch.setattr(ssh_plugin.process_scope, "target_segments", target_segments)
    plugin = object.__new__(ssh_plugin.SSHKeys)
    plugin._config_cache, plugin._context = {}, None
    plugin._bind_peers([(SimpleNamespace(pid=11587), peer), (SimpleNamespace(pid=11578), server)])
    assert reads == [11578] and {(r.letter, r.proven) for r in server.rows} == {
        ("C", "peer-bound:11587"), ("D", "peer-bound:11587"), ("E", "peer-bound:11587")}

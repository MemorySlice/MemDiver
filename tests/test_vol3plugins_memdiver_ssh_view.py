"""Tests for the session-grouped SSHKeys view (vol3plugins/memdiver/ssh_view.py)."""
from memdiver.vol3plugins.memdiver import ssh_engine as E
from memdiver.vol3plugins.memdiver import ssh_memproof as M
from memdiver.vol3plugins.memdiver import ssh_view as V

AES = "aes256-ctr"
CHACHA = "chacha20-poly1305@openssh.com"
HMAC = "hmac-sha2-256"


def _bytes(seed, length=32):
    return bytes((seed * 7 + i) % 256 for i in range(length))


def _row(impl, tier, direction, kind, cipher, key, proven, letter="", locator="", addr=0x1000,
         context=None):
    row = E.KeyRow(impl, tier, direction, kind, cipher, key, [addr, addr + 0x100], proven,
                   "detail", letter, locator)
    if context is not None:
        row.context = context
    return row


def _tier_a(impl, keys, ivs):
    """C/D keys, E/F macs, A/B ivs of a tier A KDF proof."""
    rows = []
    for letter, (kind, direction) in (("A", ("iv", "c2s")), ("B", ("iv", "s2c")),
                                      ("C", ("key", "c2s")), ("D", ("key", "s2c")),
                                      ("E", ("mac", "c2s")), ("F", ("mac", "s2c"))):
        key = ivs[letter] if kind == "iv" else keys[letter]
        rows.append(_row(impl, "A", direction, kind, HMAC if kind == "mac" else AES, key,
                         E.PROVEN, letter, "libssh:ssh_crypto_struct"))
    return rows


def _scenario():
    pk = {l: _bytes(i) for i, l in enumerate("CDEF", 1)}
    entries = [(11641, "python3", r) for r in _tier_a("paramiko", pk,
                                                       {"A": _bytes(20, 16), "B": _bytes(21, 16)})]
    entries += [(11648, "dropbear", _row("dropbear", "C", d, k, c, pk[l], E.UNVERIFIED,
                                         locator="dropbear:key_context"))
                for d, k, c, l in (("c2s", "key", AES, "C"), ("s2c", "key", AES, "D"),
                                   ("c2s", "mac", HMAC, "E"), ("s2c", "mac", HMAC, "F"))]
    lk = {l: _bytes(i) for i, l in enumerate("CDEF", 40)}
    entries += [(11595, "ssh", r) for r in _tier_a("libssh", lk,
                                                   {"A": _bytes(60, 16), "B": _bytes(61, 16)})]
    entries += [(11584, "python3", _row("?", "C", "c2s", "key", AES, lk["C"],
                                        E.PEER_BOUND + "11595", "C"))]
    chacha_c, chacha_s = _bytes(70, 64), _bytes(71, 64)
    entries += [(10000, "ssh", _row("openssh", "B", "c2s", "key", CHACHA, chacha_c,
                                    M.PROVEN_DERIVED, locator="openssh:newkeys")),
                (10000, "ssh", _row("openssh", "B", "s2c", "key", CHACHA, chacha_s,
                                    M.PROVEN_DERIVED, locator="openssh:newkeys")),
                (10137, "sshd", _row("dropbear", "C", "c2s", "key", CHACHA, chacha_c,
                                     E.UNVERIFIED)),
                (10137, "sshd", _row("dropbear", "C", "s2c", "key", CHACHA, chacha_s,
                                     E.UNVERIFIED))]
    sk = {l: _bytes(i) for i, l in enumerate("CDEF", 80)}
    entries += [(11698, "python3", r) for r in _tier_a("paramiko", sk,
                                                       {"A": _bytes(90, 16), "B": _bytes(91, 16)})]
    entries += [(11860, "sshd", _row("openssh", "B", "c2s", "key", AES, sk["C"], E.UNVERIFIED,
                                     locator="openssh:newkeys")),
                (11860, "sshd", _row("openssh", "B", "c2s", "iv", AES, _bytes(99, 16),
                                     E.UNVERIFIED, locator="openssh:newkeys"))]
    entries += [(12000, "orphan", _row("?", "C", "?", "key", "aes256", _bytes(120), E.UNVERIFIED))]
    return entries


def _pids(session):
    return [e.pid for e in session.endpoints]


# --------------------------------------------------------------------------- fingerprint

def test_fingerprint_short_and_full():
    hex_str = "93f17d49" + "00" * 12 + "aaaaf143"
    assert V.fingerprint(hex_str) == "93f17d49…f143"
    assert V.fingerprint(hex_str, full=True) == hex_str


def test_fingerprint_chacha_splits_k2_k1():
    key = "11" * 31 + "2a" + "33" * 31 + "4b"
    assert V.fingerprint(key) == "K2=1111…112a/K1=3333…334b"
    assert V.fingerprint(key, full=True) == key


def test_fingerprint_passthrough():
    assert V.fingerprint("") == ""
    assert V.fingerprint("-") == "-"
    assert V.fingerprint("abcd") == "abcd"


# --------------------------------------------------------------------------- short_proof

def test_short_proof_known_verdicts():
    assert V.short_proof(E.PROVEN) == "kdf"
    assert V.short_proof(M.PROVEN_DERIVED) == "state"
    assert V.short_proof(M.PROVEN_RESIDUE) == "residue"
    assert V.short_proof(E.PEER_BOUND + "11595") == "peer:11595"
    for other in ("unverified", "rejected", "exported", "written"):
        assert V.short_proof(other) == other


def test_best_proof_and_tier():
    assert V.best_proof([E.UNVERIFIED, E.PROVEN, "peer-bound:1"]) == "kdf"
    assert V.best_proof([]) == "-"
    assert V.best_tier(["C", "A", "B"]) == "A"
    assert V.best_tier(["?"]) == "-"


# --------------------------------------------------------------------------- grouping

def test_group_sessions_real_scenario():
    sessions = V.group_sessions(_scenario())
    assert [_pids(s) for s in sessions] == [[10000, 10137], [11584, 11595], [11641, 11648],
                                            [11698, 11860], [12000]]
    assert [s.index for s in sessions] == [1, 2, 3, 4, 5]


def test_session_attributes():
    sessions = {tuple(_pids(s)): s for s in V.group_sessions(_scenario())}
    paramiko = sessions[(11641, 11648)]
    assert paramiko.tier == "A" and paramiko.proof == "kdf"
    assert [e.implementation for e in paramiko.endpoints] == ["paramiko", "dropbear"]
    assert [e.tier for e in paramiko.endpoints] == ["A", "C"]
    assert sessions[(10000, 10137)].ciphers == [CHACHA]
    assert sessions[(10000, 10137)].proof == "state"


def test_iv_bytes_never_join():
    iv = _bytes(5, 16)
    entries = [(1, "a", _row("x", "B", "c2s", "iv", AES, iv, E.UNVERIFIED)),
               (2, "b", _row("y", "B", "c2s", "iv", AES, iv, E.UNVERIFIED))]
    assert len(V.group_sessions(entries)) == 2


def test_context_separates_sessions_in_one_pid():
    entries = [(7, "sshd", _row("openssh", "B", "c2s", "key", AES, _bytes(1), E.UNVERIFIED,
                                context="ssh#1")),
               (7, "sshd", _row("openssh", "B", "c2s", "iv", AES, _bytes(2, 16), E.UNVERIFIED,
                                context="ssh#1")),
               (7, "sshd", _row("openssh", "B", "c2s", "key", AES, _bytes(3), E.UNVERIFIED,
                                context="ssh#2"))]
    sessions = V.group_sessions(entries)
    assert [len(s.rows) for s in sessions] == [2, 1]
    assert sessions[0].endpoints[0].context == "ssh#1"


def test_empty_context_rows_of_a_pid_join():
    entries = [(7, "sshd", _row("openssh", "B", "c2s", "key", AES, _bytes(1), E.UNVERIFIED)),
               (7, "sshd", _row("openssh", "B", "s2c", "key", AES, _bytes(3), E.UNVERIFIED))]
    assert len(V.group_sessions(entries)) == 1


# --------------------------------------------------------------------------- display helpers

def test_short_cipher():
    assert V.short_cipher(CHACHA) == "chacha20-poly1305"
    assert V.short_cipher(AES) == AES
    assert V.short_cipher(HMAC) == HMAC
    assert V.short_cipher("aes256-gcm@openssh.com") == "aes256-gcm"


def test_cipher_alternatives_and_resolution():
    assert V.cipher_alternatives("aes256-ctr|cbc") == ["aes256-ctr", "aes256-cbc"]
    assert V.cipher_alternatives(AES) == [AES]
    assert V.cipher_covers("aes256-ctr|cbc", AES) and not V.cipher_covers(AES, "aes256-cbc")
    assert V.resolve_ciphers(["aes256-ctr|cbc", AES]) == [AES]
    assert V.resolve_ciphers([AES, "aes256-ctr|cbc"]) == [AES]
    assert V.resolve_ciphers(["aes256-ctr|cbc"]) == ["aes256-ctr|cbc"]
    assert V.resolve_ciphers([AES, CHACHA]) == [AES, CHACHA]


def test_ambiguous_cipher_resolved_in_the_session():
    key = _bytes(3)
    entries = [(11641, "python3", _row("python/paramiko", "A", "c2s", "key", "aes256-ctr|cbc",
                                       key, E.PROVEN, "C")),
               (11648, "dropbear", _row("dropbear", "C", "c2s", "key", AES, key, E.UNVERIFIED))]
    (session,) = V.group_sessions(entries)
    assert session.ciphers == [AES]


def test_endpoint_label_uses_last_implementation_part():
    endpoint = V.Endpoint(11641, "python3", "python/paramiko", "A", "")
    assert endpoint.label == "python3/paramiko 11641"
    assert endpoint.short_name == "paramiko 11641"
    assert V.Endpoint(5, "dropbear", "dropbear", "C", "").label == "dropbear 5"
    assert V.Endpoint(6, "sshd", "openssh/sshd", "B", "").label == "sshd 6"
    assert V.Endpoint(7, "python3", "?", "C", "").label == "python3 7"
    assert V.Endpoint(7, "python3", "?", "C", "").short_name == "python3 7"


def test_proof_summary_drops_unverified_when_proven():
    assert V.proof_summary([M.PROVEN_DERIVED, E.UNVERIFIED]) == "state"
    assert V.proof_summary([E.PEER_BOUND + "1", E.UNVERIFIED]) == "peer:1"
    assert V.proof_summary([E.UNVERIFIED]) == "unverified"
    assert V.proof_summary([E.UNVERIFIED, "rejected"]) == "unverified,rejected"

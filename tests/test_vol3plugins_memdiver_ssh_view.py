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


# --------------------------------------------------------------------------- tree

def _tree(full_keys=False):
    return list(V.session_tree(V.group_sessions(_scenario()), ["footer one", "x" * 300],
                               full_keys))


def test_tree_levels_and_column_counts():
    tree = _tree()
    assert all(len(values) == len(V.SESSION_COLUMNS) for _level, values in tree)
    assert [lvl for lvl, _v in tree].count(0) == 6  # 5 sessions + summary
    assert tree[0][0] == 0 and tree[1][0] == 1 and tree[2][0] == 2


def test_tree_column_types():
    for _level, values in _tree():
        for (name, kind), value in zip(V.session_columns(int), values):
            assert value is V.NOT_APPLICABLE or isinstance(value, kind), (name, value)


def _is_na(value):
    return value is V.NOT_APPLICABLE


def test_columns():
    assert [name for name, _t in V.SESSION_COLUMNS] == [
        "Session", "Endpoint", "Tier", "Key", "Cipher", "Value", "Address", "Proof", "Where"]


def test_session_row_content():
    level, values = next(item for item in _tree() if item[1][0] == "#3")
    assert level == 0
    assert values[1] == "paramiko 11641 ↔ dropbear 11648"
    assert values[2] == "A" and values[3] == "session" and values[7] == "kdf"
    assert values[4] == AES
    assert all(_is_na(values[i]) for i in (5, 6, 8))  # Value Address Where


def test_session_row_cipher_is_short_alias():
    level, values = next(item for item in _tree() if item[1][0] == "#1")
    assert values[4] == "chacha20-poly1305"


def test_endpoint_row_content():
    rows = [v for lvl, v in _tree() if lvl == 1 and v[3] == "endpoint"]
    labels = [v[1] for v in rows]
    assert "python3/paramiko 11641" in labels and "dropbear 11648" in labels
    dropbear = next(v for v in rows if v[1] == "dropbear 11648")
    assert dropbear[8] == "key_context 0x1000; no resident K"
    peer = next(v for v in rows if v[1] == "python3 11584")
    assert peer[7] == "peer:11595"
    for row in rows:  # Cipher Value Address do not apply to an endpoint
        assert all(_is_na(row[i]) for i in (4, 5, 6)), row


def test_key_row_content():
    rows = [v for lvl, v in _tree() if lvl == 2]
    labels = {v[3] for v in rows}
    assert {"c2s iv/A", "c2s key/C", "s2c mac/F", "c2s iv", "key"} <= labels
    chacha = next(v for v in rows if v[5].startswith("K2="))
    assert chacha[6] == 0x1000


def test_key_row_cipher_only_when_it_differs_from_the_session():
    tree = _tree()
    paramiko = tree.index(next(item for item in tree if item[1][0] == "#3"))
    end = next(i for i in range(paramiko + 1, len(tree)) if tree[i][0] == 0)
    keys = [v for lvl, v in tree[paramiko:end] if lvl == 2]
    assert all(v[4] == "" for v in keys if " mac" not in v[3])
    assert {v[4] for v in keys if " mac" in v[3]} == {HMAC}
    chacha = [v for lvl, v in tree if lvl == 2 and v[5].startswith("K2=")]
    assert chacha and all(v[4] == "" for v in chacha)


def test_key_row_cipher_blank_is_not_the_absent_value():
    marker = object()
    tree = list(V.session_tree(V.group_sessions(_scenario()), [], absent=marker))
    keys = [v for lvl, v in tree if lvl == 2 and v[3].endswith(("key", "key/C", "key/D"))]
    assert keys and all(v[4] == "" for v in keys if v[1] != "orphan")
    assert all(v[4] is marker for lvl, v in tree if v[3] in ("endpoint", "note"))


def test_key_row_cipher_shown_when_session_has_several_ciphers():
    entries = [(7, "sshd", _row("openssh", "B", "c2s", "key", AES, _bytes(1), E.UNVERIFIED)),
               (7, "sshd", _row("openssh", "B", "s2c", "key", CHACHA, _bytes(3, 64),
                                E.UNVERIFIED))]
    tree = list(V.session_tree(V.group_sessions(entries)))
    assert tree[0][1][4] == AES + "/chacha20-poly1305"
    assert [v[4] for lvl, v in tree if lvl == 2] == [AES, "chacha20-poly1305"]


def test_key_row_without_address_is_not_applicable():
    row = _row("openssh", "B", "c2s", "key", AES, _bytes(1), E.UNVERIFIED)
    row.addresses = []
    values = list(V.session_tree(V.group_sessions([(7, "sshd", row)])))[2][1]
    assert _is_na(values[6])


def test_full_keys_prints_hex():
    rows = [v for lvl, v in _tree(full_keys=True) if lvl == 2]
    assert any(len(v[5]) == 128 for v in rows)


def test_summary_has_footer_and_legend():
    tree = _tree()
    start = next(i for i, (lvl, v) in enumerate(tree) if lvl == 0 and v[0] == "summary")
    notes = [v[8] for _lvl, v in tree[start + 1:]]
    assert notes[0] == "footer one"
    assert any(n.startswith("tier A = KDF") for n in notes)
    assert len(notes) >= 4  # the 300-char line is wrapped
    summary = tree[start][1]
    assert summary[3] == "summary" and all(_is_na(v) for i, v in enumerate(summary)
                                           if i not in (0, 3))
    for _lvl, note in tree[start + 1:]:
        assert note[3] == "note" and all(_is_na(note[i]) for i in (2, 4, 5, 6, 7))


def test_no_field_excessively_long():
    for _level, values in _tree():
        assert len(" ".join(str(v) for v in values)) < 160, values
        assert all(len(str(v)) <= V.FOOTER_WIDTH for v in values)


def test_footer_width_fits_pretty_where_column():
    assert V.FOOTER_WIDTH == 45


def test_wrap_note_packs_legend_clauses():
    notes = V.wrap_note(V.LEGEND)
    assert len(notes) >= 2 and all(len(n) <= V.FOOTER_WIDTH for n in notes)
    assert all(n.endswith((";", "proof")) for n in notes)
    assert " ".join(notes) == V.LEGEND


def test_wrap_note_never_splits_a_pid():
    pids = " ".join(str(11600 + i) for i in range(30))
    line = "no resident K: 30 processes; dropbear: pid " + pids
    notes = V.wrap_note(line)
    assert all(len(n) <= V.FOOTER_WIDTH for n in notes)
    words = " ".join(notes).split()
    assert words == line.split()


def test_wrap_note_keeps_short_line_and_empty_line():
    line = "wireshark: 10 lines, 9 proven K -> x.log"
    assert V.wrap_note(line) == [line]
    assert V.wrap_note("") == [""]


def test_wrap_note_splits_overlong_word_at_width():
    notes = V.wrap_note("x" * 130)
    assert [len(n) for n in notes] == [45, 45, 40]


def test_hex_type_wraps_addresses():
    class Hex(int):
        pass
    tree = V.session_tree(V.group_sessions(_scenario()), [], hex_type=Hex)
    addresses = [values[6] for level, values in tree if level == 2]
    assert addresses and all(isinstance(a, Hex) for a in addresses)
    assert V.session_columns(Hex)[6] == ("Address", Hex)


def test_absent_value_is_injected():
    marker = object()
    tree = list(V.session_tree(V.group_sessions(_scenario()), [], absent=marker))
    assert tree[0][1][5] is marker and tree[0][1][6] is marker
    assert not any(v is V.NOT_APPLICABLE for _lvl, values in tree for v in values)
    assert str(V.NOT_APPLICABLE) == "N/A"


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


def test_ambiguous_cipher_resolved_in_session_and_key_rows():
    key = _bytes(3)
    entries = [(11641, "python3", _row("python/paramiko", "A", "c2s", "key", "aes256-ctr|cbc",
                                       key, E.PROVEN, "C")),
               (11648, "dropbear", _row("dropbear", "C", "c2s", "key", AES, key, E.UNVERIFIED))]
    tree = list(V.session_tree(V.group_sessions(entries)))
    assert tree[0][1][4] == AES
    assert [v[4] for lvl, v in tree if lvl == 2] == ["", ""]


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


def test_key_label():
    row = _row("x", "A", "s2c", "mac", HMAC, _bytes(1), E.PROVEN, "F")
    assert V.key_label(row) == "s2c mac/F"
    row = _row("x", "B", "c2s", "iv", AES, _bytes(1, 16), E.UNVERIFIED)
    assert V.key_label(row) == "c2s iv"
    row = _row("x", "C", "?", "key", AES, _bytes(1), E.UNVERIFIED)
    assert V.key_label(row) == "key"


def test_short_footer_line_is_one_verbatim_note():
    line = "full report: /tmp/out/ssh_report.txt"
    tree = list(V.session_tree([], [line]))
    assert tree[1] == (1, ("", "", V.NOT_APPLICABLE, "note", V.NOT_APPLICABLE,
                           V.NOT_APPLICABLE, V.NOT_APPLICABLE, V.NOT_APPLICABLE, line))


# --------------------------------------------------------------------------- pretty width

def _real_like_entries():
    """12 sessions like a real capture: paramiko<->dropbear (tier A + C), paramiko<->openssh
    (paramiko's ambiguous ``aes256-ctr|cbc``, OpenSSH iv/mac rows) and chacha pairs."""
    entries, seed = [], 0
    for pair in range(4):
        keys = {l: _bytes(seed + i) for i, l in enumerate("CDEF")}
        ivs = {"A": _bytes(seed + 4, 16), "B": _bytes(seed + 5, 16)}
        seed += 10
        pid = 11641 + pair * 20
        entries += [(pid, "python3", r) for r in _tier_a("python/paramiko", keys, ivs)]
        entries += [(pid + 7, "dropbear", _row("dropbear", "C", d, k, c, keys[l], E.UNVERIFIED,
                                               locator="dropbear:key_context"))
                    for d, k, c, l in (("c2s", "key", AES, "C"), ("s2c", "key", AES, "D"),
                                       ("c2s", "mac", HMAC, "E"), ("s2c", "mac", HMAC, "F"))]
    for pair in range(4):
        keys = {l: _bytes(seed + i) for i, l in enumerate("CDEF")}
        seed += 10
        pid = 11800 + pair * 20
        for row in _tier_a("python/paramiko", keys, {"A": _bytes(seed, 16),
                                                     "B": _bytes(seed + 1, 16)}):
            if row.kind == "key":
                row.cipher = "aes256-ctr|cbc"
            entries.append((pid, "python3", row))
        for direction, kind, cipher, letter in (("c2s", "key", AES, "C"), ("s2c", "key", AES, "D"),
                                                ("c2s", "iv", AES, None), ("s2c", "iv", AES, None),
                                                ("c2s", "mac", HMAC, "E"),
                                                ("s2c", "mac", HMAC, "F")):
            value = keys[letter] if letter else _bytes(seed + 5, 16)
            entries.append((pid + 9, "sshd", _row("openssh", "B", direction, kind, cipher, value,
                                                  M.PROVEN_DERIVED if kind == "key"
                                                  else E.UNVERIFIED,
                                                  locator="openssh:newkeys")))
    for pair in range(4):
        chacha_c, chacha_s = _bytes(seed, 64), _bytes(seed + 1, 64)
        seed += 10
        pid = 10000 + pair * 30
        for direction, value in (("c2s", chacha_c), ("s2c", chacha_s)):
            entries.append((pid, "ssh", _row("openssh", "B", direction, "key", CHACHA, value,
                                             M.PROVEN_DERIVED, locator="openssh:newkeys")))
            entries.append((pid + 11, "sshd", _row("openssh", "C", direction, "key", CHACHA,
                                                   value, E.UNVERIFIED)))
    return entries


def _pretty_lines(tree):
    """Rows padded like vol3's PrettyTextRenderer: a tree-depth column, then every column
    padded to its widest cell (header included), joined by `` | ``."""
    names = [name for name, _t in V.SESSION_COLUMNS]
    cells = [[str(v) for v in values] for _level, values in tree]
    widths = [max([len(n)] + [len(c[i]) for c in cells]) for i, n in enumerate(names)]
    depth = max(level for level, _v in tree) + 1
    return [" | ".join(["*" * (level + 1) + " " * (depth - level - 1)]
                       + [c.rjust(w) for c, w in zip(row, widths)])
            for (level, _v), row in zip(tree, cells)]


#: Widest ``-r pretty`` line the columns allow with 45-wide notes in Where, chacha keys
#: (``K2=xxxx…xxxx/K1=xxxx…xxxx`` Value, ``chacha20-poly1305`` Cipher) and 31-wide session
#: labels: measured 177 on this scenario (was ~210 with 60-wide notes and 8+4 chacha halves).
PRETTY_WIDTH_LIMIT = 180


def test_real_like_tree_fits_pretty_width():
    footer = ["wireshark: 10 lines, 9 proven K -> /home/user/out/ssh_keys.wireshark.log",
              "full keys + proof details: /home/user/out/ssh_keys.report.txt"]
    sessions = V.group_sessions(_real_like_entries())
    assert len(sessions) == 12
    tree = list(V.session_tree(sessions, footer, legend=False))
    lines = _pretty_lines(tree)
    assert max(len(line) for line in lines) <= PRETTY_WIDTH_LIMIT, max(lines, key=len)
    assert any("paramiko 11800 ↔ openssh 11809" in line for line in lines)
    session_ciphers = {v[4] for lvl, v in tree if lvl == 0 and v[0].startswith("#")}
    assert session_ciphers == {AES, "chacha20-poly1305"}


def test_legend_false_leaves_the_legend_out():
    tree = list(V.session_tree([], ["one"], legend=False))
    assert [v[8] for lvl, v in tree if lvl == 1] == ["one"]
    assert any(v[8].startswith("tier A") for lvl, v in V.session_tree([], ["one"]) if lvl == 1)


def test_wrap_note_keeps_a_path_whole():
    path = "/home/user/cases/2026/out/" + "d" * 40 + "/ssh_keys.report.txt"
    notes = V.wrap_note("full keys + proof details: " + path)
    assert notes == ["full keys + proof details:", path]

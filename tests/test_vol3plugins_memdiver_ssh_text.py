"""Tests for the SSHKeys per-session detail blocks (vol3plugins/memdiver/ssh_text.py) and the
verification labels of vol3plugins/memdiver/ssh_view.py."""
from memdiver.vol3plugins.memdiver import ssh_engine as E
from memdiver.vol3plugins.memdiver import ssh_memproof as M
from memdiver.vol3plugins.memdiver import ssh_summary as S
from memdiver.vol3plugins.memdiver import ssh_text as T
from memdiver.vol3plugins.memdiver import ssh_view as V
from tests.test_vol3plugins_memdiver_ssh_view import AES, CHACHA, HMAC, _bytes
from tests.test_vol3plugins_memdiver_ssh_view import _row

PARAMIKO_PID, OPENSSH_PID = 11698, 11860
H_CONTEXT = "H 0x769e754b8640"
NEWKEYS_CONTEXT = "newkeys[] 0x587e8ad52238"
#: (letter, direction, kind) of the six RFC 4253 values.
LETTERS = (("A", "c2s", "iv"), ("B", "s2c", "iv"), ("C", "c2s", "key"), ("D", "s2c", "key"),
           ("E", "c2s", "mac"), ("F", "s2c", "mac"))

SESSION_8 = """\
Session 1
Cipher: aes256-ctr
MAC:    hmac-sha2-256

PID    Process   Direction  Material  Value            Address         Verification
11698  paramiko  c2s        key/C     15161718...3334  0x769e7000ae70  KDF match
11698  paramiko  c2s        mac/E     23242526...4142  0x769e7000ae70  KDF match
11698  paramiko  c2s        iv/A      0708090a...1516  0x769e7000ae70  KDF match
11698  paramiko  s2c        key/D     1c1d1e1f...3a3b  0x769e7000ae70  KDF match
11698  paramiko  s2c        mac/F     2a2b2c2d...4849  0x769e7000ae70  KDF match
11698  paramiko  s2c        iv/B      0e0f1011...1c1d  0x769e7000ae70  KDF match
11860  openssh   c2s        key/C     15161718...3334  0x5f00          Structure
11860  openssh   c2s        mac/E     23242526...4142  0x5f00          Structure
11860  openssh   c2s        iv        3f404142...4d4e  -               Unverified
11860  openssh   s2c        key/D     1c1d1e1f...3a3b  0x5f00          Structure
11860  openssh   s2c        mac/F     2a2b2c2d...4849  0x5f00          Structure
11860  openssh   s2c        iv        46474849...5455  -               Unverified

c2s = client to server; s2c = server to client
A-F = SSH key-derivation labels; - = address not reported

Provenance:
  PID 11698: H at 0x769e754b8640; shared secret K recovered
  PID 11860: newkeys[] at 0x587e8ad52238; shared secret K not recovered

Export:
  Included in Wireshark key log using the verified K from PID 11698."""


def _key_row(impl, tier, direction, kind, value, proven, letter="", addresses=(0x5f00,),
             context="", cipher=None):
    cipher = cipher or (HMAC if kind == "mac" else AES)
    return E.KeyRow(impl, tier, direction, kind, cipher, value, list(addresses), proven,
                    "detail", letter, "", context=context)


def _values():
    return {letter: _bytes(index + 1, 16 if kind == "iv" else 32)
            for index, (letter, _direction, kind) in enumerate(LETTERS)}


def _paramiko_rows(values):
    return [(PARAMIKO_PID, "python3",
             _key_row("python/paramiko", "A", direction, kind, values[letter], E.PROVEN, letter,
                      (0x769e7000ae70,), H_CONTEXT))
            for letter, direction, kind in LETTERS]


def _openssh_rows(values):
    rows = [_key_row("openssh", "B", direction, kind, values[letter], M.PROVEN_DERIVED, letter,
                     context=NEWKEYS_CONTEXT)
            for letter, direction, kind in LETTERS if kind != "iv"]
    rows += [_key_row("openssh", "B", direction, "iv", _bytes(seed, 16), E.UNVERIFIED,
                      addresses=(), context=NEWKEYS_CONTEXT)
             for seed, direction in ((9, "c2s"), (10, "s2c"))]
    return [(OPENSSH_PID, "sshd", row) for row in rows]


def _session_8_entries():
    values = _values()
    return _openssh_rows(values) + _paramiko_rows(values)


def _data(entries, exported=frozenset({PARAMIKO_PID}), no_cookie=frozenset()):
    sessions = V.group_sessions(entries)
    return S.SummaryInput(sessions, 2, 2, exported, no_cookie, ())


def _block(entries, **kwargs):
    data = _data(entries, **kwargs)
    return T.session_block(data.sessions[0], data)


def _chacha_entries():
    return [(12374, "ssh", _key_row("openssh", "B", direction, "key", _bytes(seed, 64),
                                    M.PROVEN_DERIVED, cipher=CHACHA, context=NEWKEYS_CONTEXT))
            for seed, direction in ((40, "c2s"), (41, "s2c"))]


# --------------------------------------------------------------------------- detail blocks

def test_session_8_shape():
    assert "\n".join(_block(_session_8_entries())) == SESSION_8


def test_detail_lines_precede_every_block_with_the_separator():
    data = _data(_session_8_entries() + _chacha_entries())
    lines = T.detail_lines(data.sessions, data)
    separator = ["", "-" * 78, ""]
    assert lines[:4] == separator + ["Session 1"]
    second = lines.index("Session 2")
    assert lines[second - 3:second] == separator


def test_chacha_session_has_no_mac_line_and_k2_k1_value():
    lines = _block(_chacha_entries(), exported=frozenset())
    assert lines[:3] == ["Session 1", "Cipher: chacha20-poly1305", ""]
    row = lines[4].split()
    assert row[4].startswith("K2=") and "/K1=" in row[4] and "..." in row[4]
    assert row[4] == "K2=%s...%s/K1=%s...%s" % (
        _bytes(40, 64)[:2].hex(), _bytes(40, 64)[30:32].hex(),
        _bytes(40, 64)[32:34].hex(), _bytes(40, 64)[62:].hex())


def test_legend_without_letters_or_missing_addresses():
    lines = _block(_chacha_entries(), exported=frozenset())
    start = lines.index(T.DIRECTION_LEGEND)
    assert lines[start + 1] == ""


def test_peer_bound_label_and_provenance():
    values = _values()
    entries = _paramiko_rows(values)
    entries += [(11584, "python3", _key_row("?", "C", "c2s", "key", values["C"],
                                            E.PEER_BOUND + str(PARAMIKO_PID), "C"))]
    lines = _block(entries)
    assert any(line.startswith("11584  python3") and line.endswith("Peer KDF (PID 11698)")
               for line in lines)
    assert "  PID 11584: keys bound to PID 11698; shared secret K not recovered" in lines


def test_peer_context_gives_the_bound_pid():
    row = _key_row("?", "C", "c2s", "key", _bytes(1), E.UNVERIFIED)
    endpoint = V.Endpoint(5, "python3", "?", "C", "peer 30,31 H 0x10", [row])
    assert T.location(endpoint) == "keys bound to PID 30,31"


def test_unknown_location():
    row = _key_row("?", "C", "c2s", "key", _bytes(1), E.UNVERIFIED)
    assert T.location(V.Endpoint(5, "x", "?", "C", "", [row])) == T.UNKNOWN_LOCATION
    assert T.location(V.Endpoint(5, "x", "?", "C", "key_context 0x20", [row])) == \
        "key_context at 0x20"


def test_full_keys_show_the_hex():
    lines = _block(_session_8_entries())
    data = _data(_session_8_entries())
    full = T.session_block(data.sessions[0], data, full_keys=True)
    assert _values()["C"].hex() in full[5] and _values()["C"].hex() not in lines[5]


def test_export_lines():
    entries = _session_8_entries()
    assert _block(entries, exported=None)[-1] == "  Wireshark key log not requested."
    assert _block(entries, exported=frozenset(), no_cookie=frozenset({PARAMIKO_PID}))[-1] == \
        "  Not in the Wireshark key log: K recovered, KEXINIT cookie not found."
    assert _block(_chacha_entries(), exported=frozenset())[-1] == \
        ("  Not in the Wireshark key log: no K in memory, traffic keys recovered. "
         "Decrypt keys-only sessions with --export json --export-unverified and "
         "memdiver ssh decrypt-pcap, "
         "or in Wireshark with memdiver ssh keyfile and memdiver ssh lua-path.")
    mac_only = [(500, "dropbear", _row("dropbear", "C", "c2s", "mac", HMAC, _bytes(500),
                                        M.PROVEN_DERIVED))]
    assert _block(mac_only, exported=frozenset())[-1] == \
        "  Not in the Wireshark key log: shared secret K not recovered."


def test_rows_sorted_by_pid_direction_kind():
    lines = _block(_session_8_entries())
    table = lines[lines.index("") + 2:lines.index(T.DIRECTION_LEGEND) - 1]
    keys = [(int(line.split()[0]), line.split()[2], line.split()[3].split("/")[0])
            for line in table]
    order = {"c2s": 0, "s2c": 1, "key": 0, "mac": 1, "iv": 2}
    assert keys == sorted(keys, key=lambda k: (k[0], order[k[1]], order[k[2]]))


def test_output_is_ascii():
    data = _data(_session_8_entries() + _chacha_entries())
    assert all(ord(char) < 128 for line in T.detail_lines(data.sessions, data) for char in line)


# --------------------------------------------------------------------------- verification

def _labelled(tier, kind, proven):
    row = _key_row("x", tier, "c2s", kind, _bytes(1), proven)
    return V.verification_label(row), V.check_name(row)


def test_verification_label_ranks():
    assert _labelled("A", "key", E.PROVEN) == ("KDF match", "KDF")
    assert _labelled("C", "key", E.PEER_BOUND + "7,9") == ("Peer KDF (PID 7,9)", "Peer KDF")
    assert _labelled("B", "key", M.PROVEN_DERIVED) == ("Structure", "Structure")
    assert _labelled("B", "mac", E.UNVERIFIED) == ("Structure", "Structure")
    assert _labelled("B", "iv", M.PROVEN_DERIVED) == ("Unverified", "Unverified")
    assert _labelled("C", "key", M.PROVEN_DERIVED) == ("Cipher state", "Cipher state")
    assert _labelled("C", "key", M.PROVEN_RESIDUE) == ("Packet tag", "Packet tag")
    assert _labelled("C", "key", E.UNVERIFIED) == ("Unverified", "Unverified")
    assert _labelled("B", "key", E.REJECTED) == ("Rejected", "Rejected")


def test_view_verdict_constants_match_the_engine():
    assert V.KDF_VERDICT == E.PROVEN and V.REJECTED == E.REJECTED
    assert (V.DERIVED_VERDICT, V.RESIDUE_VERDICT) == (M.PROVEN_DERIVED, M.PROVEN_RESIDUE)


def test_best_check_is_the_strongest():
    session = _data(_session_8_entries()).sessions[0]
    assert V.best_check(session) == "KDF"
    chacha = _data(_chacha_entries()).sessions[0]
    assert V.best_check(chacha) == "Structure"
    assert V.best_check(V.Session(1, [], [], "-", "-")) == "-"


def test_legend_covers_every_check():
    assert set(V.CHECK_LEGEND) == set(V.CHECK_ORDER)

"""Tests for the SSHKeys overview (vol3plugins/memdiver/ssh_summary.py)."""
import random

from memdiver.vol3plugins.memdiver import ssh_engine as E
from memdiver.vol3plugins.memdiver import ssh_memproof as M
from memdiver.vol3plugins.memdiver import ssh_summary as S
from memdiver.vol3plugins.memdiver import ssh_view as V
from tests.test_vol3plugins_memdiver_ssh_view import AES, CHACHA, HMAC, _bytes, _row, _tier_a

#: (paramiko client pid, peer server pid) of the 8 tier A sessions with a dropbear/openssh peer.
PARAMIKO_DROPBEAR = ((11641, 11648), (11652, 11659), (11663, 11670), (11674, 11681))
PARAMIKO_OPENSSH = ((11698, 11860), (11715, 11861), (11741, 11958), (11773, 11963))
#: (pid, comm, implementation, tier) per endpoint of the 3 chacha20-poly1305 sessions.
CHACHA_SESSIONS = (((10000, "ssh", "openssh", "B"), (10059, "dropbear", "dropbear", "C")),
                   ((10048, "ssh", "openssh", "B"), (10137, "sshd", "openssh", "B")),
                   ((12374, "ssh", "openssh", "B"),))
LIBSSH_PID, PYTHON_PEER_PID = 11595, 11584
KDF_PIDS = {LIBSSH_PID} | {client for client, _ in PARAMIKO_DROPBEAR + PARAMIKO_OPENSSH}
#: Cipher/MAC letters a peer holds: (letter, direction, kind, cipher).
BOUND_LETTERS = (("C", "c2s", "key", AES), ("D", "s2c", "key", AES),
                 ("E", "c2s", "mac", HMAC), ("F", "s2c", "mac", HMAC))
FILES = (S.ExportFile("wireshark", "out/ssh_keys.wireshark-9.log", "10 SHARED_SECRET lines"),
         S.ExportFile("report", "out/ssh_keys.report-2.txt", "full keys and proof details"))

#: The overview of the synthetic scenario (12 sessions in 23 processes, 9 with a KDF proof).
TARGET = """\
Processes: 69 read, 32 analysed, 23 with recovered material
Sessions:  12

ID  Processes                          Cipher             Best check  Unverified  Key log
1   openssh:10000 <-> dropbear:10059   chacha20-poly1305  Structure   0           Keys only
2   openssh:10048 <-> openssh:10137    chacha20-poly1305  Structure   0           Keys only
3   python3:11584 <-> libssh:11595     aes256-ctr         KDF         0           Exported
4   paramiko:11641 <-> dropbear:11648  aes256-ctr         KDF         0           Exported
5   paramiko:11652 <-> dropbear:11659  aes256-ctr         KDF         0           Exported
6   paramiko:11663 <-> dropbear:11670  aes256-ctr         KDF         0           Exported
7   paramiko:11674 <-> dropbear:11681  aes256-ctr         KDF         0           Exported
8   paramiko:11698 <-> openssh:11860   aes256-ctr         KDF         2           Exported
9   paramiko:11715 <-> openssh:11861   aes256-ctr         KDF         2           Exported
10  paramiko:11741 <-> openssh:11958   aes256-ctr         KDF         2           Exported
11  paramiko:11773 <-> openssh:11963   aes256-ctr         KDF         2           Exported
12  openssh:12374                      chacha20-poly1305  Structure   0           Keys only

Material records: 108
  Cipher keys:     46
  MAC keys:        36
  IVs:             26 (8 unverified)

Legend (labels in the Best check column and in --details):
  KDF           Matches keys re-derived from the shared secret K (RFC 4253).
  Peer KDF      Same bytes as material another process proved by KDF.
  Structure     Lies in a known key structure whose fields are consistent.
  Cipher state  Its cipher state (key schedule or key stream) is in memory.
  Unverified    Found, but no check confirmed it; treat it as a candidate.
  Best check: the strongest check any record of the session passed.
  Records can have a weaker check; --details lists each record.

Wireshark:
  Exported:  9 sessions, 10 SHARED_SECRET entries
  Skipped:   3 sessions; no K in memory, traffic keys recovered
  Decrypt keys-only sessions with --export json --export-unverified and memdiver ssh decrypt-pcap, or in Wireshark with memdiver ssh keyfile and memdiver ssh lua-path

Files:
  Key log:   out/ssh_keys.wireshark-9.log
  Report:    out/ssh_keys.report-2.txt"""


# --------------------------------------------------------------------------- scenario

def _keys(seed):
    return {letter: _bytes(seed + i) for i, letter in enumerate("CDEF")}


def _ivs(seed):
    return {"A": _bytes(seed + 4, 16), "B": _bytes(seed + 5, 16)}


def _bound_rows(impl, tier, keys, proven):
    """C/D cipher keys and E/F MAC keys of a peer of a tier A session."""
    return [_row(impl, tier, direction, kind, cipher, keys[letter], proven, letter)
            for letter, direction, kind, cipher in BOUND_LETTERS]


def _paramiko_session(client, server, server_impl, seed):
    """paramiko (tier A, kdf) <-> a dropbear (tier C) or openssh (tier B, unverified IVs) peer
    whose keys are proven by derived state."""
    keys = _keys(seed)
    entries = [(client, "python3", r) for r in _tier_a("python/paramiko", keys, _ivs(seed))]
    tier, comm = ("C", "dropbear") if server_impl == "dropbear" else ("B", "sshd")
    entries += [(server, comm, r) for r in _bound_rows(server_impl, tier, keys, M.PROVEN_DERIVED)]
    if server_impl == "openssh":
        entries += [(server, comm, _row(server_impl, tier, direction, "iv", AES,
                                        _bytes(seed + 6 + i, 16), E.UNVERIFIED))
                    for i, direction in enumerate(("c2s", "s2c"))]
    return entries


def _libssh_session(seed=100):
    """libssh (tier A, kdf) and a python3 process whose keys are bound to libssh's proof."""
    keys = _keys(seed)
    entries = [(LIBSSH_PID, "ssh", r) for r in _tier_a("libssh", keys, _ivs(seed))]
    proven = E.PEER_BOUND + str(LIBSSH_PID)
    return entries + [(PYTHON_PEER_PID, "python3", r)
                      for r in _bound_rows("?", "C", keys, proven)]


def _chacha_session(endpoints, seed):
    halves = {"c2s": _bytes(seed, 64), "s2c": _bytes(seed + 1, 64)}
    return [(pid, comm, _row(impl, tier, direction, "key", CHACHA, value, M.PROVEN_DERIVED))
            for pid, comm, impl, tier in endpoints for direction, value in halves.items()]


def _sample_entries():
    entries = _libssh_session()
    pairs = [(c, s, "dropbear") for c, s in PARAMIKO_DROPBEAR]
    pairs += [(c, s, "openssh") for c, s in PARAMIKO_OPENSSH]
    for number, (client, server, impl) in enumerate(pairs):
        entries += _paramiko_session(client, server, impl, number * 10)
    for number, endpoints in enumerate(CHACHA_SESSIONS):
        entries += _chacha_session(endpoints, 150 + number * 10)
    return entries


def _input(entries=None, exported=KDF_PIDS, no_cookie=frozenset(), files=FILES):
    sessions = V.group_sessions(_sample_entries() if entries is None else entries)
    return S.SummaryInput(sessions, 69, 32, None if exported is None else set(exported),
                          frozenset(no_cookie), files)


def _lines(data=None):
    return S.overview_lines(data or _input())


def _section(lines, heading):
    """The lines of one section (heading excluded) up to the next empty line."""
    start = lines.index(heading) + 1
    end = next((i for i in range(start, len(lines)) if lines[i] == ""), len(lines))
    return lines[start:end]


def _table(lines):
    """The session table rows (header excluded)."""
    start = next(i for i, line in enumerate(lines) if line.startswith("ID  "))
    return _section(lines, lines[start])


def _column(lines, header):
    """The cells of one table column, by the header's start offset."""
    header_line = next(line for line in lines if line.startswith("ID  "))
    start = header_line.index(header)
    return [row[start:].split("  ")[0] for row in _table(lines)]


def _tier_c_session(pid, seed):
    return [(pid, "dropbear", _row("dropbear", "C", d, "key", AES, _bytes(seed + i),
                                   M.PROVEN_DERIVED)) for i, d in enumerate(("c2s", "s2c"))]


# --------------------------------------------------------------------------- whole rendering

def test_sample_renders_the_target():
    assert "\n".join(_lines()) == TARGET


def test_sample_scenario_shape():
    sessions = V.group_sessions(_sample_entries())
    assert len(sessions) == 12
    assert len({e.pid for s in sessions for e in s.endpoints}) == 23
    assert sorted(s.tier for s in sessions) == ["A"] * 9 + ["B"] * 3


def test_no_title_and_no_leading_blank():
    lines = _lines()
    assert lines[0].startswith("Processes: ") and "" not in lines[:2]


def test_output_is_ascii():
    text = "\n".join(_lines() + _lines(_input(exported=None)))
    assert all(ord(char) < 128 for char in text)


def test_deterministic_and_independent_of_entry_order():
    entries = _sample_entries()
    shuffled = list(entries)
    random.Random(7).shuffle(shuffled)
    assert _lines() == _lines()
    assert _lines(_input(shuffled)) == _lines(_input(entries))


# --------------------------------------------------------------------------- table

def test_table_columns_aligned():
    lines = _lines()
    header = next(line for line in lines if line.startswith("ID  "))
    for name in S.TABLE_HEADER[1:]:
        offset = header.index(name)
        assert all(row[offset - 2:offset] == "  " and row[offset] != " "
                   for row in _table(lines)), name


def test_table_lines_widths_and_no_trailing_spaces():
    assert S.table_lines(("A", "Long"), [("xyz", "1"), ("w", "")]) == [
        "A    Long", "xyz  1", "w"]


def test_unverified_counts_per_session():
    assert _column(_lines(), "Unverified") == ["0"] * 7 + ["2"] * 4 + ["0"]


def test_processes_cell_lists_at_most_four_endpoints():
    keys = _bytes(5)
    entries = [(pid, "sshd", _row("openssh", "B", "c2s", "key", AES, keys, M.PROVEN_DERIVED))
               for pid in range(100, 106)]
    cell = _column(_lines(_input(entries)), "Processes")[0]
    assert cell == ("openssh:100 <-> openssh:101 <-> openssh:102 <-> openssh:103 +2 more")


def test_key_log_column_cases():
    no_cookie = {11698}
    data = _input(exported=KDF_PIDS - no_cookie, no_cookie=no_cookie)
    cells = _column(_lines(data), "Key log")
    assert cells[7] == "Skipped" and cells[2] == "Exported" and cells[0] == "Keys only"
    assert set(_column(_lines(_input(exported=None)), "Key log")) == {"-"}


def test_best_check_column():
    assert _column(_lines(), "Best check") == (["Structure"] * 2 + ["KDF"] * 9
                                               + ["Structure"])


# --------------------------------------------------------------------------- material, legend

def test_material_counts_kinds_and_unverified():
    entries = [(7, "sshd", _row("openssh", "B", "c2s", "key", AES, _bytes(1), M.PROVEN_DERIVED)),
               (7, "sshd", _row("openssh", "B", "c2s", "iv", AES, _bytes(2, 16), E.UNVERIFIED)),
               (7, "sshd", _row("openssh", "C", "c2s", "mac", HMAC, _bytes(3), E.UNVERIFIED))]
    assert _section(_lines(_input(entries)), "Material records: 3") == [
        "  Cipher keys:     1", "  MAC keys:        1 (1 unverified)",
        "  IVs:             1 (1 unverified)"]


def test_material_keeps_zero_kinds():
    assert _section(_lines(_input(_tier_c_session(500, 1))), "Material records: 2") == [
        "  Cipher keys:     2", "  MAC keys:        0", "  IVs:             0"]


def test_legend_lists_only_occurring_labels():
    lines = _section(_lines(_input(_tier_c_session(500, 1), exported=None)), "Legend (labels in the Best check column and in --details):")
    assert lines == ["  Cipher state  " + V.CHECK_LEGEND["Cipher state"]] + [
        "  " + note for note in S.VERIFICATION_NOTES]


def test_legend_in_rank_order():
    lines = _section(_lines(), "Legend (labels in the Best check column and in --details):")
    labels = [line.split("  ")[1].strip() for line in lines[:-2]]
    assert labels == ["KDF", "Peer KDF", "Structure", "Cipher state", "Unverified"]


# --------------------------------------------------------------------------- Wireshark

def test_wireshark_not_requested():
    assert _section(_lines(_input(exported=None)), "Wireshark:") == [
        "  Not requested (--export wireshark writes a key log for sessions with a recovered K)"]


def test_wireshark_skipped_grouped_by_reason():
    no_cookie = {11698, 11715}
    data = _input(exported=KDF_PIDS - no_cookie, no_cookie=no_cookie)
    assert _section(_lines(data), "Wireshark:") == [
        "  Exported:  7 sessions, 10 SHARED_SECRET entries",
        "  Skipped:   3 sessions; no K in memory, traffic keys recovered",
        "  Skipped:   2 sessions; KEXINIT cookie not found",
        "  " + S.KEYS_ONLY_HINT]


def test_wireshark_skipped_omitted_when_none():
    data = _input(_libssh_session(), exported={LIBSSH_PID})
    assert _section(_lines(data), "Wireshark:") == [
        "  Exported:  1 session, 10 SHARED_SECRET entries"]


def test_keylog_lines_field_wins_and_singular_entry():
    data = _input(_libssh_session(), exported={LIBSSH_PID})
    data.keylog_lines = 1
    assert "  Exported:  1 session, 1 SHARED_SECRET entry" in _lines(data)


def test_wireshark_entries_omitted_when_unknown():
    data = _input(_libssh_session(), exported={LIBSSH_PID}, files=())
    assert "  Exported:  1 session" in _lines(data)


# --------------------------------------------------------------------------- files, edge cases

def test_files_labels_and_refused_file():
    files = (FILES[0], S.refused_file("pcap", "output exists: /x.pcapng"),
             S.ExportFile("keylog", "out/k.log", "3 lines"), FILES[1])
    assert _section(_lines(_input(files=files)), "Files:") == [
        "  Key log:      out/ssh_keys.wireshark-9.log",
        "  PCAP:         not written (refused: output exists: /x.pcapng)",
        "  NEWKEYS log:  out/k.log",
        "  Report:       out/ssh_keys.report-2.txt"]


def test_files_section_omitted_when_empty():
    lines = _lines(_input(files=()))
    assert "Files:" not in lines and lines[-1] != ""


def test_no_sessions():
    lines = _lines(_input(entries=[], files=FILES[1:]))
    assert lines == ["Processes: 69 read, 32 analysed, 0 with recovered material",
                     "Sessions:  0",
                     "",
                     S.NO_SESSIONS_HINT,
                     "",
                     "Files:",
                     "  Report:    out/ssh_keys.report-2.txt"]


def test_singular_counts():
    data = S.SummaryInput(V.group_sessions(_tier_c_session(500, 1)), 1, 1, set())
    lines = _lines(data)
    assert lines[:2] == ["Processes: 1 read, 1 analysed, 1 with recovered material",
                         "Sessions:  1"]
    assert _section(lines, "Wireshark:") == [
        "  Exported:  0 sessions",
        "  Skipped:   1 session; no K in memory, traffic keys recovered",
        "  " + S.KEYS_ONLY_HINT]


def _no_traffic_key_session(pid):
    """A K-less session with no checked cipher key: MAC keys and an unverified cipher key."""
    rows = [_row("dropbear", "C", "c2s", "mac", HMAC, _bytes(600), M.PROVEN_DERIVED),
            _row("dropbear", "C", "s2c", "key", AES, _bytes(601), E.UNVERIFIED)]
    return [(pid, "dropbear", row) for row in rows]


def test_no_k_without_traffic_keys_keeps_the_not_recovered_reason():
    data = S.SummaryInput(V.group_sessions(_no_traffic_key_session(600)), 1, 1, set())
    lines = _lines(data)
    assert _column(lines, "Key log") == ["Skipped"]
    assert _section(lines, "Wireshark:") == [
        "  Exported:  0 sessions", "  Skipped:   1 session; shared secret K not recovered"]


def test_keys_only_and_no_k_are_separate_reasons():
    entries = _tier_c_session(500, 1) + _no_traffic_key_session(600)
    data = S.SummaryInput(V.group_sessions(entries), 2, 2, set())
    assert [S.session_export_status(s, data) for s in data.sessions] == [
        S.EXPORT_KEYS_ONLY, S.EXPORT_NO_K]
    assert _section(_lines(data), "Wireshark:") == [
        "  Exported:  0 sessions",
        "  Skipped:   1 session; no K in memory, traffic keys recovered",
        "  Skipped:   1 session; shared secret K not recovered",
        "  " + S.KEYS_ONLY_HINT]


def test_has_traffic_keys():
    keys_only, no_keys = V.group_sessions(_tier_c_session(500, 1) + _no_traffic_key_session(600))
    assert S.has_traffic_keys(keys_only) and not S.has_traffic_keys(no_keys)


def test_rejected_key_is_not_a_traffic_key():
    rejected = [(500, "dropbear", _row("dropbear", "C", d, "key", AES, _bytes(1 + i), E.REJECTED))
                for i, d in enumerate(("c2s", "s2c"))]
    data = S.SummaryInput(V.group_sessions(rejected), 1, 1, set())
    assert not S.has_traffic_keys(data.sessions[0])
    assert S.session_export_status(data.sessions[0], data) == S.EXPORT_NO_K
    assert _section(_lines(data), "Wireshark:") == [
        "  Exported:  0 sessions", "  Skipped:   1 session; shared secret K not recovered"]


def test_refused_reason_is_shortened():
    export = S.refused_file("pcap", "x " * 200)
    assert export.path == S.NOT_WRITTEN_PATH and export.detail.endswith("...")
    assert len(export.detail) <= len("refused: ") + S.REASON_MAX
    assert S.refused_file("pcap", "  ").detail == "refused: no reason given"


def test_summary_input_backward_compatible():
    data = S.SummaryInput([], 2, 2, None, frozenset(), ())
    assert data.keylog_lines is None

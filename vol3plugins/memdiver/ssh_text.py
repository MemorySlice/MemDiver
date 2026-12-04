"""Per-session detail blocks of the ``memdiver.ssh.SSHKeys`` human output (pure: no Volatility
I/O).

:func:`detail_lines` follows the overview of :func:`ssh_summary.overview_lines`; every session
block is preceded by a separator (empty line, a rule of :data:`RULE_WIDTH` ``-``, empty line)
and holds:

* ``Session n``, its ``Cipher:`` and (when it has MAC records) ``MAC:`` names;
* a record table -- PID, process, direction, material (``key/C``), value (an ASCII fingerprint,
  or the full hex with *full_keys*), first address and verification
  (:func:`ssh_view.verification_label`), sorted by pid, direction and kind;
* a legend of the abbreviations that occur;
* ``Provenance`` -- per process where its keys were found and whether K was recovered;
* ``Export`` -- whether the session is in the Wireshark key log, and why not.
"""
import re
from typing import List, Sequence

from .ssh_summary import (EXPORT_INCLUDED, EXPORT_KEYS_ONLY, EXPORT_LEFT_OUT, EXPORT_NO_COOKIE,
                          EXPORT_NO_K, EXPORT_NOT_REQUESTED, KEYS_ONLY_HINT, SKIP_REASONS,
                          SummaryInput, exported_pids, has_recovered_k, session_export_status,
                          table_lines)
from .ssh_view import (KNOWN_DIRECTIONS, Endpoint, Session, fingerprint, peer_pids,
                       process_name, short_cipher, verification_label)

RULE_WIDTH = 78
RULE_CHAR = "-"
ITEM_INDENT = "  "
TABLE_HEADER = ("PID", "Process", "Direction", "Material", "Value", "Address", "Verification")
#: Display order of a record's kind inside one pid and direction.
KIND_ORDER = ("key", "mac", "iv")
UNICODE_ELLIPSIS = "…"
ASCII_ELLIPSIS = "..."
NO_ADDRESS = "-"
DIRECTION_LEGEND = "c2s = client to server; s2c = server to client"
LETTER_LEGEND = "A-F = SSH key-derivation labels"
ADDRESS_LEGEND = "- = address not reported"
LEGEND_SEPARATOR = "; "
#: A context ``<structure> 0x<address>`` (``H 0x...``, ``newkeys[] 0x...``) ...
LOCATED_CONTEXT = re.compile(r"^(\S+) (0x[0-9a-fA-F]+)$")
#: ... or a peer-bound one ``peer <pid>[,<pid>] <peer context>``.
PEER_CONTEXT = re.compile(r"^peer ([0-9,]+)\b")
UNKNOWN_LOCATION = "location not recorded"
K_RECOVERED = "shared secret K recovered"
K_NOT_RECOVERED = "shared secret K not recovered"
#: Why a session is not in the key log: the overview's skip reasons, one source of truth.
_SKIP_REASON = dict(SKIP_REASONS)
NOT_IN_KEY_LOG = "Not in the Wireshark key log: "
EXPORT_TEXTS = {
    EXPORT_NOT_REQUESTED: "Wireshark key log not requested.",
    EXPORT_INCLUDED: "Included in Wireshark key log using the verified K from PID %s.",
    EXPORT_NO_COOKIE: NOT_IN_KEY_LOG + "K recovered, %s." % _SKIP_REASON[EXPORT_NO_COOKIE],
    EXPORT_LEFT_OUT: NOT_IN_KEY_LOG + "K recovered, %s." % _SKIP_REASON[EXPORT_LEFT_OUT],
    EXPORT_KEYS_ONLY: NOT_IN_KEY_LOG + "%s. %s." % (_SKIP_REASON[EXPORT_KEYS_ONLY], KEYS_ONLY_HINT),
}
EXPORT_NO_K_TEXT = NOT_IN_KEY_LOG + _SKIP_REASON[EXPORT_NO_K] + "."


# --------------------------------------------------------------------------- record table

def ascii_fingerprint(hex_str: str, full: bool = False) -> str:
    """:func:`ssh_view.fingerprint` with ``...`` in place of the Unicode ellipsis."""
    return fingerprint(hex_str, full).replace(UNICODE_ELLIPSIS, ASCII_ELLIPSIS)


def _order(values: Sequence[str], value: str) -> int:
    return values.index(value) if value in values else len(values)


def _sorted_records(session: Session) -> List[tuple]:
    """``(endpoint, row)`` pairs by pid, then direction (c2s, s2c, other), then kind."""
    pairs = [(endpoint, row) for endpoint in session.endpoints for row in endpoint.rows]
    return sorted(pairs, key=lambda pair: (pair[0].pid,
                                           _order(KNOWN_DIRECTIONS, pair[1].direction),
                                           _order(KIND_ORDER, pair[1].kind)))


def _material(row) -> str:
    return row.kind + ("/" + row.letter if row.letter else "")


def _address(row) -> str:
    return "0x%x" % row.addresses[0] if row.addresses else NO_ADDRESS


def _record_cells(endpoint: Endpoint, row, full_keys: bool) -> List[str]:
    return [str(endpoint.pid), process_name(endpoint), row.direction, _material(row),
            ascii_fingerprint(row.key.hex(), full_keys), _address(row), verification_label(row)]


def _record_table(session: Session, full_keys: bool) -> List[str]:
    rows = [_record_cells(e, r, full_keys) for e, r in _sorted_records(session)]
    return table_lines(TABLE_HEADER, rows)


# --------------------------------------------------------------------------- heading, legend

def _names(rows, kind: str) -> str:
    names = [short_cipher(row.cipher) for row in rows
             if row.kind == kind and row.cipher not in ("?", "", "-")]
    return "/".join(dict.fromkeys(names))


def _heading(session: Session) -> List[str]:
    """``Session n``, ``Cipher: ...`` and, with MAC records, ``MAC:    ...``."""
    ciphers = "/".join(short_cipher(name) for name in session.ciphers) or "-"
    lines = ["Session %d" % session.index, "Cipher: " + ciphers]
    if any(row.kind == "mac" for row in session.rows):
        lines.append("MAC:    " + (_names(session.rows, "mac") or "-"))
    return lines


def _legend(session: Session) -> List[str]:
    """The direction legend, then the letter/address abbreviations that occur."""
    rows = session.rows
    parts = [LETTER_LEGEND] if any(row.letter for row in rows) else []
    parts += [ADDRESS_LEGEND] if any(not row.addresses for row in rows) else []
    return [DIRECTION_LEGEND] + ([LEGEND_SEPARATOR.join(parts)] if parts else [])


# --------------------------------------------------------------------------- provenance, export

def _peer_location(endpoint: Endpoint) -> str:
    """``keys bound to PID n`` from the context or a peer-bound verdict; empty otherwise."""
    match = PEER_CONTEXT.match(endpoint.context)
    pids = match.group(1) if match else next(
        (peer_pids(row.proven) for row in endpoint.rows if peer_pids(row.proven)), "")
    return "keys bound to PID %s" % pids if pids else ""


def location(endpoint: Endpoint) -> str:
    """Where the endpoint's keys were found: ``H at 0x...``, ``newkeys[] at 0x...``,
    ``keys bound to PID n`` or :data:`UNKNOWN_LOCATION`."""
    peer = _peer_location(endpoint)
    if peer:
        return peer
    match = LOCATED_CONTEXT.match(endpoint.context)
    return "%s at %s" % match.groups() if match else UNKNOWN_LOCATION


def _provenance(session: Session) -> List[str]:
    lines = ["Provenance:"]
    for endpoint in session.endpoints:
        k_text = K_RECOVERED if has_recovered_k(endpoint) else K_NOT_RECOVERED
        lines.append("%sPID %d: %s; %s" % (ITEM_INDENT, endpoint.pid, location(endpoint), k_text))
    return lines


def export_text(session: Session, data: SummaryInput) -> str:
    """One sentence: whether the session is in the Wireshark key log, and why not."""
    status = session_export_status(session, data)
    if status == EXPORT_INCLUDED:
        pids = ", ".join(str(pid) for pid in exported_pids(session, data))
        return EXPORT_TEXTS[status] % pids
    return EXPORT_TEXTS.get(status, EXPORT_NO_K_TEXT)


# --------------------------------------------------------------------------- public API

def session_block(session: Session, data: SummaryInput, full_keys: bool = False) -> List[str]:
    """One session's detail block (no separator)."""
    return (_heading(session) + [""] + _record_table(session, full_keys) + [""]
            + _legend(session) + [""] + _provenance(session) + [""]
            + ["Export:", ITEM_INDENT + export_text(session, data)])


def separator() -> List[str]:
    """Empty line, a ``-`` rule of :data:`RULE_WIDTH`, empty line."""
    return ["", RULE_CHAR * RULE_WIDTH, ""]


def detail_lines(sessions: Sequence[Session], data: SummaryInput,
                 full_keys: bool = False) -> List[str]:
    """Every session's block, each preceded by :func:`separator` (so the lines can follow the
    overview directly)."""
    lines: List[str] = []
    for session in sessions:
        lines += separator() + session_block(session, data, full_keys)
    return lines

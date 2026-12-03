"""Human-readable ``ssh_keys.report.txt`` of ``memdiver.ssh.SSHKeys`` (pure: no Volatility I/O).

vol3's terminal renderers cannot indent or align a tree well, so the plugin also writes this
plain-text report next to its other exports. It renders the sessions of
:func:`ssh_view.group_sessions` as fixed-width blocks:

* a header: the title (with the image name), then either the caller's *summary_lines* (the
  plugin's ``ssh_summary`` block) or one line of session/process counts and sessions per best
  tier;
* per session one ``Session #n`` line (ciphers, best tier and proof);
* per endpoint (process) one line (label, pid, tier, locator, ``no resident K``, scope) and its
  key rows, aligned column-wise within the endpoint: direction, kind/letter, cipher, length,
  the FULL key hex, addresses, copies and short proof. A 64-byte ChaCha20-Poly1305 key prints
  as ``K2 <hex>`` / ``K1 <hex>`` on two lines (OpenSSH order: ``K_2 || K_1``);
* per endpoint, each distinct (Proven, Detail) pair once, wrapped with a hanging indent and
  referenced from its rows as ``[n]``;
* trailing ``Exports`` (the caller's footer lines verbatim, wrapped) and ``Legend`` sections.

Nothing of the flat table's Detail/Proven/Scope/Length/Copies/Address columns is lost: every
address is listed (up to :data:`MAX_LISTED_ADDRESSES`, else the first plus ``(+n)`` with the
count in the copies column), the full Proven verdict sits in the endpoint's proof notes, and
the scope is printed on the endpoint line when the caller passes *scopes*.
"""
import textwrap
from typing import Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from .ssh_view import Endpoint, Session, short_proof

REPORT_FILENAME = "ssh_keys.report.txt"
TITLE = "MemDiver SSH session keys"
WIDTH = 100
MAX_LISTED_ADDRESSES = 3
CHACHA_KEY_LENGTH = 64
#: Index of the key-hex cell in a row's cells (see :func:`_row_cells`).
VALUE_COLUMN = 4
COLUMN_GAP = "  "
SESSION_INDENT = ""
ENDPOINT_INDENT = "  "
ROW_INDENT = "    "
NOTE_INDENT = "      "
UNKNOWN_CIPHERS = ("?", "", "-")

LEGEND_LINES = (
    "tier A  KDF consistency: K/H/session_id found in the process and RFC 4253 keys "
    "re-derived from them found in the same memory",
    "tier B  OpenSSH newkeys/sshenc structure validated (struct-consistent)",
    "tier C  cipher state only: a ChaCha20 state pair or an AES key schedule (Dropbear, "
    "libssh2), or a key bound to another process's tier A proof",
    "class D memory-only proof of a tier B/C key: its derived state (AES schedule, HMAC "
    "midstates) or a leftover packet's MAC checks under it; the direction is the structure's",
    "kdf = oracle:ssh-kdf-consistency; state = oracle:derived-state; "
    "residue = oracle:packet-residue; peer:<pid> = peer-bound:<pid> (the key is proven by "
    "tier A in process <pid>); unverified / rejected / exported / written: verbatim",
    "c2s = client to server, s2c = server to client; kind/letter is the RFC 4253 key letter "
    "(A/B IV, C/D cipher key, E/F MAC key)",
    "IVs: OpenSSH keeps the advanced CTR counter in its IV buffer, so an IV may differ from "
    "the peer's IV of the same session",
    "K2/K1: a 64-byte chacha20-poly1305@openssh.com key is K_2 || K_1 (K_2 keys the payload, "
    "K_1 the packet length)",
    "[n] after a proof refers to the endpoint's numbered proof note (full Proven verdict and "
    "detail); @addr lists every copy up to %d, else the first and (+n more)"
    % MAX_LISTED_ADDRESSES,
)


# --------------------------------------------------------------------------- wrapping

def wrap(text: str, indent: str, hanging: Optional[str] = None) -> List[str]:
    """*text* wrapped at :data:`WIDTH` on spaces; long words (hex) stay whole."""
    return textwrap.wrap(text, WIDTH, initial_indent=indent,
                         subsequent_indent=hanging if hanging is not None else indent,
                         break_long_words=False, break_on_hyphens=False) or [indent.rstrip()]


# --------------------------------------------------------------------------- header

def _process_count(sessions: Sequence[Session]) -> int:
    return len({e.pid for s in sessions for e in s.endpoints})


def _tier_counts(sessions: Sequence[Session]) -> str:
    counts: Dict[str, int] = {}
    for session in sessions:
        counts[session.tier] = counts.get(session.tier, 0) + 1
    return " ".join("%s=%d" % (t, counts[t]) for t in sorted(counts)) or "-"


def _header(sessions: Sequence[Session], image_name: Optional[str],
            summary_lines: Optional[Sequence[str]] = None) -> List[str]:
    """The title, then *summary_lines* verbatim when given, else the one-line counts."""
    title = "%s — %s" % (TITLE, image_name) if image_name else TITLE
    if summary_lines is not None:
        return [title] + list(summary_lines)
    summary = "%d session(s), %d process(es); tiers: %s" % (
        len(sessions), _process_count(sessions), _tier_counts(sessions))
    return [title, summary]


# --------------------------------------------------------------------------- session/endpoint

def session_ciphers(session: Session) -> List[str]:
    """Distinct known ciphers of the session: cipher keys first, then MACs (first-seen)."""
    rows = sorted(session.rows, key=lambda r: r.kind != "key")
    names = [r.cipher for r in rows if r.kind in ("key", "mac") and r.cipher not in UNKNOWN_CIPHERS]
    return list(dict.fromkeys(names))


def _session_line(session: Session) -> str:
    ciphers = COLUMN_GAP.join(session_ciphers(session)) or "cipher ?"
    return "%sSession #%d  %s  tier %s (%s)" % (SESSION_INDENT, session.index, ciphers,
                                                 session.tier, session.proof)


def _endpoint_name(endpoint: Endpoint) -> str:
    """``comm/impl`` (just ``comm`` when they agree or the implementation is unknown)."""
    if endpoint.implementation in ("?", "", endpoint.comm):
        return endpoint.comm
    return "%s/%s" % (endpoint.comm, endpoint.implementation)


def _locator(endpoint: Endpoint) -> str:
    """The context, else ``<locator> 0x<first address>`` of the first located row."""
    if endpoint.context:
        return endpoint.context
    row = next((r for r in endpoint.rows if r.locator), None)
    if row is None:
        return ""
    name = row.locator.split(":", 1)[-1]
    return "%s 0x%x" % (name, row.addresses[0]) if row.addresses else name


def _missing_k(endpoint: Endpoint) -> str:
    """``no resident K`` for a tier B/C endpoint without a KDF proof of its own."""
    proofs = {short_proof(r.proven) for r in endpoint.rows}
    return "no resident K" if endpoint.tier in ("B", "C") and "kdf" not in proofs else ""


def _endpoint_line(endpoint: Endpoint, scope: str) -> str:
    parts = [_endpoint_name(endpoint), "pid %d" % endpoint.pid, "tier %s" % endpoint.tier,
             _locator(endpoint), _missing_k(endpoint), ("scope " + scope) if scope else ""]
    return ENDPOINT_INDENT + COLUMN_GAP.join(p for p in parts if p)


# --------------------------------------------------------------------------- key rows

def _proof_notes(endpoint: Endpoint) -> List[Tuple[str, str]]:
    """Distinct ``(proven, detail)`` pairs of the endpoint's rows, first-seen order."""
    return list(dict.fromkeys((r.proven, r.detail or "") for r in endpoint.rows))


def _value_lines(row) -> List[str]:
    """The full key hex; a 64-byte ChaCha key as ``K2 <hex>`` / ``K1 <hex>``."""
    hex_str = row.key.hex() or "-"
    if row.kind == "key" and len(row.key) == CHACHA_KEY_LENGTH:
        half = len(hex_str) // 2
        return ["K2 " + hex_str[:half], "K1 " + hex_str[half:]]
    return [hex_str]


def _addresses(row) -> str:
    if not row.addresses:
        return "-"
    listed = ["@0x%x" % a for a in row.addresses[:MAX_LISTED_ADDRESSES]]
    if len(row.addresses) > MAX_LISTED_ADDRESSES:
        return "%s (+%d more)" % (listed[0], len(row.addresses) - 1)
    return " ".join(listed)


def _proof_cell(row, endpoint: Endpoint, note_numbers: Mapping[Tuple[str, str], int]) -> str:
    cell = short_proof(row.proven)
    if row.tier != endpoint.tier:
        cell += " tier " + row.tier
    if len(note_numbers) > 1:
        cell += " [%d]" % note_numbers[(row.proven, row.detail or "")]
    return cell


def _row_cells(row, endpoint: Endpoint, note_numbers) -> List[str]:
    """direction, kind, cipher, length, value (first line), addresses, copies, proof."""
    kind = row.kind + (("/" + row.letter) if row.letter else "")
    return [row.direction, kind, row.cipher, "%dB" % len(row.key), _value_lines(row)[0],
            _addresses(row), "x%d" % len(row.addresses),
            _proof_cell(row, endpoint, note_numbers)]



def _align(table: List[List[str]]) -> Tuple[List[str], int]:
    """Rows of cells padded to per-column widths; also the value column's text offset."""
    widths = [max(len(cells[i]) for cells in table) for i in range(len(table[0]))]
    lines = [ROW_INDENT + COLUMN_GAP.join(c.ljust(w) for c, w in zip(cells, widths)).rstrip()
             for cells in table]
    offset = len(ROW_INDENT) + sum(w + len(COLUMN_GAP) for w in widths[:VALUE_COLUMN])
    return lines, offset


def _key_lines(endpoint: Endpoint, note_numbers) -> List[str]:
    table = [_row_cells(row, endpoint, note_numbers) for row in endpoint.rows]
    if not table:
        return []
    lines, offset = _align(table)
    out: List[str] = []
    for line, row in zip(lines, endpoint.rows):
        out.append(line)
        out.extend(" " * offset + extra for extra in _value_lines(row)[1:])
    return out


def _note_lines(notes: List[Tuple[str, str]]) -> List[str]:
    out: List[str] = []
    for number, (proven, detail) in enumerate(notes, 1):
        label = ("[%d] " % number) if len(notes) > 1 else ""
        text = "proof %s%s%s" % (label, proven, (": " + detail) if detail else "")
        out.extend(wrap(text, NOTE_INDENT, NOTE_INDENT + "  "))
    return out


def endpoint_block(endpoint: Endpoint, scope: str = "") -> List[str]:
    """The endpoint line, its aligned key rows and its distinct proof notes."""
    notes = _proof_notes(endpoint)
    numbers = {note: number for number, note in enumerate(notes, 1)}
    return ([_endpoint_line(endpoint, scope)] + _key_lines(endpoint, numbers)
            + _note_lines(notes))


def session_block(session: Session, scopes: Mapping[int, str]) -> List[str]:
    lines = [_session_line(session)]
    for endpoint in session.endpoints:
        lines.extend(endpoint_block(endpoint, scopes.get(endpoint.pid, "")))
    return lines


# --------------------------------------------------------------------------- trailing sections

def _section(title: str, texts: Iterable[str]) -> List[str]:
    lines = [title]
    for text in texts:
        lines.extend(wrap(text, "  ", "    "))
    return lines


def render_report(sessions: Iterable[Session], footer_lines: Iterable[str],
                  image_name: Optional[str] = None,
                  scopes: Optional[Mapping[int, str]] = None,
                  summary_lines: Optional[Sequence[str]] = None) -> str:
    """The plain-text report of *sessions* (from :func:`ssh_view.group_sessions`).

    *footer_lines* (the plugin's export/summary notes) are reproduced verbatim (wrapped) under
    ``Exports``; *scopes* optionally maps a pid to its capture scope (the flat Scope column);
    *summary_lines* (the plugin's ``ssh_summary`` block), when given, follow the title verbatim
    in place of the one-line session/process/tier counts."""
    sessions = list(sessions)
    blocks = [_header(sessions, image_name, summary_lines)]
    blocks += [session_block(s, scopes or {}) for s in sessions]
    blocks.append(_section("Exports", list(footer_lines) or ["(none)"]))
    blocks.append(_section("Legend", LEGEND_LINES))
    return "\n\n".join("\n".join(block) for block in blocks) + "\n"

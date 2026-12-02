"""Session-grouped tree view of ``memdiver.ssh.SSHKeys`` rows (pure: no Volatility I/O).

The flat table prints one row per key with full hex and a long detail; this module groups the
rows of one run into SSH sessions and renders them as a three-level tree:

* level 0 -- a session: its endpoints (``paramiko 11641 <-> dropbear 11648``), best tier,
  short cipher names (:func:`short_cipher`) and the best proof;
* level 1 -- an endpoint (one process of the session): tier, proof summary and a short locator;
* level 2 -- a key row: ``Key`` = direction + kind/letter (``c2s key/C``), ``Value`` = a key
  fingerprint, and the first address; its cipher only when it differs from the session's
  single cipher (e.g. a MAC's ``hmac-sha2-256``), else an empty cell.

The ``Key`` column names the row's role (``session``, ``endpoint``, ``c2s key/C``, ``summary``,
``note``). Copy counts are not shown (the full per-key report carries them), keeping the table
around 150-170 characters wide under ``-r pretty``.

A trailing ``summary`` session carries the caller's footer lines and (unless ``legend=False``) a
tier legend, wrapped
into notes of at most :data:`FOOTER_WIDTH` characters (at ``; `` clauses, then words). Cells that
do not apply to a row (the Value/Address of a session, the Cipher of an endpoint, ...) hold the
caller's *absent* value (vol3's ``NotApplicableValue``: ``N/A`` in text, ``null`` in JSON).

Input rows are ``(pid, comm, KeyRow)`` triples: :class:`ssh_engine.KeyRow` carries no pid or
process name (the plugin knows them from its target), and an optional ``context`` attribute
(read with ``getattr``, empty when absent) that names the implementation session a row belongs
to inside its process.

Grouping (:func:`group_sessions`, union-find):

* rows with identical key bytes of kind ``key`` or ``mac`` are one session (both peers of a
  connection hold the same keys) -- never by ``iv``: OpenSSH keeps the advanced CTR counter in
  its IV buffer, so IV bytes differ between the peers of one session;
* rows of one pid with the same non-empty ``context`` are one session; the rows of a pid with
  no context are one session together.
"""
import textwrap
from dataclasses import dataclass, field
from typing import Iterable, Iterator, List, Sequence, Tuple

#: Placeholder type of the ``Address`` column; the plugin maps it to ``format_hints.Hex``.
HEX_ADDRESS = "hex-address"

SESSION_COLUMNS = [("Session", str), ("Endpoint", str), ("Tier", str), ("Key", str),
                   ("Cipher", str), ("Value", str), ("Address", HEX_ADDRESS), ("Proof", str),
                   ("Where", str)]

#: Proven verdict -> short label (ssh_engine.PROVEN, ssh_memproof.PROVEN_DERIVED/_RESIDUE).
SHORT_PROOFS = {"oracle:ssh-kdf-consistency": "kdf",
                "oracle:derived-state": "state",
                "oracle:packet-residue": "residue"}
PEER_BOUND = "peer-bound:"
KDF_PROOF = "kdf"
#: Lower rank = stronger proof; anything unknown ranks after ``peer``.
PROOF_RANK = {"kdf": 0, "state": 1, "residue": 2, "peer": 3, "unverified": 5, "rejected": 6}
UNVERIFIED = "unverified"
#: Display suffix stripped by :func:`short_cipher`.
OPENSSH_SUFFIX = "@openssh.com"
AMBIGUOUS_SEPARATOR = "|"
KNOWN_DIRECTIONS = ("c2s", "s2c")
TIER_ORDER = "ABC"
GROUPING_KINDS = ("key", "mac")
CHACHA_HEX_LENGTH = 128
FINGERPRINT_HEAD = 8
FINGERPRINT_TAIL = 4
#: Head/tail hex digits of each ChaCha20 half (``K2=1111…112a/K1=3333…334b``): two halves
#: share the Value column, so each is shorter than a single key's fingerprint.
CHACHA_FINGERPRINT_HEAD = 4
CHACHA_FINGERPRINT_TAIL = 4
MAX_LISTED_ENDPOINTS = 4
#: Wrap width of a footer/legend note: the Where column's width under ``-r pretty``.
FOOTER_WIDTH = 45
CLAUSE_SEPARATOR = "; "
PATH_SEPARATOR = "/"
LEGEND = ("tier A = KDF re-derived from K/H; B = struct-consistent; "
          "C = key schedule / peer-bound; class D = memory-only proof")
ARROW = " ↔ "


class NotApplicable(object):
    """Default *absent* cell of :func:`session_tree` (pure stand-in for vol3's
    ``renderers.NotApplicableValue``): a column that does not apply to the row."""

    def __str__(self) -> str:
        return "N/A"

    __repr__ = __str__


NOT_APPLICABLE = NotApplicable()


@dataclass(frozen=True)
class _Cells(object):
    """How :func:`session_tree` builds typed cells: the address wrapper and the N/A value."""
    hex_type: object
    absent: object


# --------------------------------------------------------------------------- formatting

def _abbreviate(hex_str: str, head: int = FINGERPRINT_HEAD, tail: int = FINGERPRINT_TAIL) -> str:
    """``first<head>...last<tail>`` of a hex string (unchanged when already that short)."""
    if len(hex_str) <= head + tail + 1:
        return hex_str
    return "%s…%s" % (hex_str[:head], hex_str[-tail:])


def fingerprint(hex_str: str, full: bool = False) -> str:
    """A short, recognisable form of a key's hex.

    A 64-byte ``chacha20-poly1305@openssh.com`` key is ``K_2 || K_1`` in OpenSSH order
    (``cipher-chachapoly.c`` keys the payload cipher with bytes 0..31 and the length cipher
    with bytes 32..63; ``residue_proof.SshChachaKeys``: ``k2, k1 = key[:32], key[32:]``), so
    each half is fingerprinted under its own name."""
    if full or not hex_str or hex_str == "-":
        return hex_str
    if len(hex_str) == CHACHA_HEX_LENGTH:
        half = CHACHA_HEX_LENGTH // 2
        return "K2=%s/K1=%s" % (
            _abbreviate(hex_str[:half], CHACHA_FINGERPRINT_HEAD, CHACHA_FINGERPRINT_TAIL),
            _abbreviate(hex_str[half:], CHACHA_FINGERPRINT_HEAD, CHACHA_FINGERPRINT_TAIL))
    return _abbreviate(hex_str)


def short_proof(proven: str) -> str:
    """``oracle:ssh-kdf-consistency`` -> ``kdf``, ``peer-bound:11595`` -> ``peer:11595``;
    other verdicts (``unverified``, ``rejected``, ``exported``, ``written`` ...) unchanged."""
    if proven in SHORT_PROOFS:
        return SHORT_PROOFS[proven]
    if proven.startswith(PEER_BOUND):
        return "peer:" + proven[len(PEER_BOUND):]
    return proven


def short_cipher(name: str) -> str:
    """Display alias of a cipher name: ``chacha20-poly1305@openssh.com`` ->
    ``chacha20-poly1305``; other names unchanged."""
    if name.endswith(OPENSSH_SUFFIX):
        return name[:-len(OPENSSH_SUFFIX)]
    return name


def cipher_alternatives(name: str) -> List[str]:
    """The concrete names an ambiguous ``|`` cipher stands for: ``aes256-ctr|cbc`` ->
    ``[aes256-ctr, aes256-cbc]`` (each later part replaces the first part's last ``-``
    segment); a plain name is just itself."""
    first, *others = name.split(AMBIGUOUS_SEPARATOR)
    stem = first.rsplit("-", 1)[0] + "-" if "-" in first else ""
    return [first] + [stem + other for other in others]


def cipher_covers(general: str, concrete: str) -> bool:
    """True when *general* is *concrete* or an ambiguous name that includes it."""
    return general == concrete or concrete in cipher_alternatives(general)


def resolve_ciphers(names: Sequence[str]) -> List[str]:
    """*names* without the ambiguous ones another (concrete) name of the list resolves:
    ``[aes256-ctr|cbc, aes256-ctr]`` -> ``[aes256-ctr]``."""
    return [name for name in names
            if not (AMBIGUOUS_SEPARATOR in name
                    and any(other != name and cipher_covers(name, other) for other in names))]


def _proof_rank(short: str) -> int:
    return PROOF_RANK.get(short.split(":", 1)[0], 4)


def _is_proven(short: str) -> bool:
    """kdf/state/residue/peer: a proof stronger than ``unverified``."""
    return _proof_rank(short) <= PROOF_RANK["peer"]


def _tier_rank(tier: str) -> int:
    return TIER_ORDER.index(tier) if tier in TIER_ORDER else len(TIER_ORDER)


def best_tier(tiers: Iterable[str]) -> str:
    """The strongest tier (A < B < C); ``-`` when none is known."""
    known = [t for t in tiers if t in TIER_ORDER]
    return min(known, key=_tier_rank) if known else "-"


def best_proof(proofs: Iterable[str]) -> str:
    """The strongest short proof of *proofs* (raw verdicts); ``-`` when empty."""
    shorts = [short_proof(p) for p in proofs]
    return min(shorts, key=_proof_rank) if shorts else "-"


def proof_summary(proofs: Iterable[str]) -> str:
    """The distinct short proofs, strongest first, joined by ``,``; ``unverified`` is left out
    when a proven kind is present (``state,unverified`` -> ``state``)."""
    shorts = sorted({short_proof(p) for p in proofs}, key=lambda s: (_proof_rank(s), s))
    if any(_is_proven(s) for s in shorts):
        shorts = [s for s in shorts if s != UNVERIFIED]
    return ",".join(shorts) if shorts else "-"


# --------------------------------------------------------------------------- model

@dataclass
class Endpoint(object):
    """The rows one process holds of a session."""
    pid: int
    comm: str
    implementation: str
    tier: str
    context: str
    rows: list = field(default_factory=list)

    @property
    def library(self) -> str:
        """The implementation's last ``/`` part (``python/paramiko`` -> ``paramiko``); empty
        when unknown."""
        if self.implementation in ("?", ""):
            return ""
        return self.implementation.rsplit("/", 1)[-1]

    @property
    def label(self) -> str:
        """``comm/library pid`` (just ``comm pid`` when they agree or the implementation is
        ``?``): ``python3/paramiko 11641``, ``dropbear 11648``."""
        if self.library in ("", self.comm):
            return "%s %s" % (self.comm, self.pid)
        return "%s/%s %s" % (self.comm, self.library, self.pid)

    @property
    def short_name(self) -> str:
        """``library pid`` for the session line (``comm pid`` when the implementation is ``?``)."""
        return "%s %s" % (self.library or self.comm, self.pid)


@dataclass
class Session(object):
    """One SSH session: the endpoints (processes) whose rows share keys or a context."""
    index: int
    ciphers: List[str]
    endpoints: List[Endpoint]
    tier: str
    proof: str

    @property
    def rows(self) -> list:
        return [row for endpoint in self.endpoints for row in endpoint.rows]


# --------------------------------------------------------------------------- grouping

class _UnionFind(object):
    def __init__(self, size: int):
        self.parent = list(range(size))

    def find(self, item: int) -> int:
        while self.parent[item] != item:
            self.parent[item] = self.parent[self.parent[item]]
            item = self.parent[item]
        return item

    def union(self, first: int, second: int) -> None:
        self.parent[self.find(first)] = self.find(second)


def row_context(row) -> str:
    """The row's implementation-session context (empty for rows without one)."""
    return getattr(row, "context", "") or ""


def _join_keys(entries: Sequence[tuple]) -> Iterator[tuple]:
    """Grouping keys of each entry: ``("bytes", key)`` for key/mac rows (never IVs) and
    ``("ctx", pid, context)`` for every row."""
    for index, (pid, _comm, row) in enumerate(entries):
        if row.kind in GROUPING_KINDS and row.key:
            yield index, ("bytes", bytes(row.key))
        yield index, ("ctx", pid, row_context(row))


def _components(entries: Sequence[tuple]) -> List[List[int]]:
    """Entry indices grouped into connected components (first-seen order)."""
    union, first_seen = _UnionFind(len(entries)), {}
    for index, join_key in _join_keys(entries):
        union.union(index, first_seen.setdefault(join_key, index))
    groups = {}
    for index in range(len(entries)):
        groups.setdefault(union.find(index), []).append(index)
    return list(groups.values())


def _implementation(rows: list) -> str:
    """The most frequent known implementation of *rows* (``?`` when none is known)."""
    known = [r.implementation for r in rows if r.implementation not in ("?", "")]
    return max(sorted(set(known)), key=known.count) if known else "?"


def _endpoints(entries: Sequence[tuple], indices: List[int]) -> List[Endpoint]:
    by_pid = {}
    for index in indices:
        pid, comm, row = entries[index]
        by_pid.setdefault((pid, comm), []).append(row)
    endpoints = [Endpoint(pid, comm or "-", _implementation(rows), best_tier(r.tier for r in rows),
                          next((row_context(r) for r in rows if row_context(r)), ""), rows)
                 for (pid, comm), rows in by_pid.items()]
    return sorted(endpoints, key=lambda e: e.pid)


def _ciphers(rows: list) -> List[str]:
    """Distinct known cipher names of the cipher-key rows, in first-seen order."""
    names = [r.cipher for r in rows if r.kind == "key" and r.cipher not in ("?", "", "-")]
    return resolve_ciphers(list(dict.fromkeys(names)))


def _session(indices: List[int], entries: Sequence[tuple]) -> Session:
    endpoints = _endpoints(entries, indices)
    rows = [row for endpoint in endpoints for row in endpoint.rows]
    return Session(0, _ciphers(rows), endpoints, best_tier(r.tier for r in rows),
                   best_proof(r.proven for r in rows))


def group_sessions(entries: Iterable[tuple]) -> List[Session]:
    """``(pid, comm, KeyRow)`` triples -> sessions, sorted by lowest pid, numbered from 1."""
    entries = list(entries)
    sessions = [_session(indices, entries) for indices in _components(entries)]
    sessions.sort(key=lambda s: min(e.pid for e in s.endpoints))
    for number, session in enumerate(sessions, 1):
        session.index = number
    return sessions


# --------------------------------------------------------------------------- tree rows

def _session_label(session: Session) -> str:
    names = [e.short_name for e in session.endpoints]
    extra = len(names) - MAX_LISTED_ENDPOINTS
    shown = ARROW.join(names[:MAX_LISTED_ENDPOINTS])
    return shown + (" +%d more" % extra if extra > 0 else "")


def _missing_k_note(endpoint: Endpoint) -> str:
    """``no resident K`` for a Tier B/C endpoint without a KDF proof of its own."""
    proofs = {short_proof(r.proven) for r in endpoint.rows}
    if endpoint.tier in ("B", "C") and KDF_PROOF not in proofs:
        return "no resident K"
    return ""


def _locator(endpoint: Endpoint) -> str:
    """The context, else ``<locator> 0x<first address>`` of the first located row."""
    if endpoint.context:
        return endpoint.context
    row = next((r for r in endpoint.rows if r.locator), None)
    if row is None:
        return "-"
    name = row.locator.split(":", 1)[-1]
    return "%s 0x%x" % (name, row.addresses[0]) if row.addresses else name


def _where(endpoint: Endpoint) -> str:
    parts = [p for p in (_locator(endpoint), _missing_k_note(endpoint)) if p and p != "-"]
    return "; ".join(parts) or "-"


def _kind_label(row) -> str:
    return row.kind + (("/" + row.letter) if row.letter else "")


def key_label(row) -> str:
    """The ``Key`` cell of a key row: direction + kind/letter (``c2s key/C``, ``s2c mac/F``,
    ``c2s iv``); just the kind when the direction is unknown."""
    kind = _kind_label(row)
    return "%s %s" % (row.direction, kind) if row.direction in KNOWN_DIRECTIONS else kind


def _session_cipher(session: Session) -> str:
    """The one cipher of a single-cipher session; empty when it has none or several."""
    return session.ciphers[0] if len(session.ciphers) == 1 else ""


def _session_row(session: Session, cells: _Cells) -> tuple:
    na = cells.absent
    ciphers = "/".join(short_cipher(c) for c in session.ciphers) or "-"
    return ("#%d" % session.index, _session_label(session), session.tier, "session", ciphers,
            na, na, session.proof, na)


def _endpoint_row(endpoint: Endpoint, cells: _Cells) -> tuple:
    na = cells.absent
    return ("", endpoint.label, endpoint.tier, "endpoint", na, na, na,
            proof_summary(r.proven for r in endpoint.rows), _where(endpoint))


def _key_cipher(row, session_cipher: str) -> str:
    """The row's short cipher, empty when it repeats the session's single cipher (also when
    the row's name is an ambiguous ``|`` name that includes it)."""
    if session_cipher and cipher_covers(row.cipher, session_cipher):
        return ""
    return short_cipher(row.cipher)


def _key_row(row, session_cipher: str, full_keys: bool, cells: _Cells) -> tuple:
    address = cells.hex_type(row.addresses[0]) if row.addresses else cells.absent
    return ("", "", row.tier, key_label(row), _key_cipher(row, session_cipher),
            fingerprint(row.key.hex(), full_keys), address, short_proof(row.proven), "")


def _note_row(text: str, cells: _Cells) -> tuple:
    na = cells.absent
    return ("", "", na, "note", na, na, na, na, text)


def _wrap_words(text: str) -> List[str]:
    """*text* wrapped at :data:`FOOTER_WIDTH` on spaces (not hyphens): a pid or name is split
    only when it alone is longer than the width; a path (a word holding ``/``) never is, so it
    stays copyable from one note."""
    wrapped: List[str] = []
    for line in textwrap.wrap(text, FOOTER_WIDTH, break_on_hyphens=False,
                              break_long_words=False) or [""]:
        if len(line) > FOOTER_WIDTH and PATH_SEPARATOR not in line:
            wrapped.extend(textwrap.wrap(line, FOOTER_WIDTH, break_on_hyphens=False))
        else:
            wrapped.append(line)
    return wrapped


def wrap_note(line: str) -> List[str]:
    """*line* as notes of at most :data:`FOOTER_WIDTH` characters: whole ``; `` clauses are
    packed per note, and a clause longer than the width is wrapped on words."""
    clauses = line.split(CLAUSE_SEPARATOR)
    clauses = [c + CLAUSE_SEPARATOR.rstrip() for c in clauses[:-1]] + clauses[-1:]
    notes: List[str] = []
    for clause in clauses:
        joined = notes[-1] + " " + clause if notes else clause
        if notes and len(joined) <= FOOTER_WIDTH:
            notes[-1] = joined
        else:
            notes.extend(_wrap_words(clause))
    return notes or [""]


def _summary_rows(footer_lines: Iterable[str], cells: _Cells,
                  legend: bool = True) -> Iterator[Tuple[int, tuple]]:
    """The trailing ``summary`` node: footer lines (wrapped) and, when *legend*, the tier
    legend."""
    na = cells.absent
    yield 0, ("summary", na, na, "summary", na, na, na, na, na)
    for line in list(footer_lines) + ([LEGEND] if legend else []):
        for chunk in wrap_note(line):
            yield 1, _note_row(chunk, cells)


def session_tree(sessions: Iterable[Session], footer_lines: Iterable[str] = (),
                 full_keys: bool = False, hex_type=int,
                 absent=NOT_APPLICABLE, legend: bool = True) -> Iterator[Tuple[int, tuple]]:
    """``(level, values)`` rows matching :data:`SESSION_COLUMNS`; *hex_type* wraps addresses
    (the plugin passes ``format_hints.Hex``) and *absent* fills the cells that do not apply
    to a row (the plugin passes ``renderers.NotApplicableValue()``, which vol3 prints as
    ``N/A`` and ``-r json`` as ``null``). *legend* False leaves the tier legend out of the
    summary (the plugin's ``ssh_report`` carries it)."""
    cells = _Cells(hex_type, absent)
    for session in sessions:
        yield 0, _session_row(session, cells)
        session_cipher = _session_cipher(session)
        for endpoint in session.endpoints:
            yield 1, _endpoint_row(endpoint, cells)
            for row in endpoint.rows:
                yield 2, _key_row(row, session_cipher, full_keys, cells)
    yield from _summary_rows(footer_lines, cells, legend)


def session_columns(hex_type) -> List[Tuple[str, type]]:
    """:data:`SESSION_COLUMNS` with the address placeholder mapped to *hex_type*."""
    return [(name, hex_type if kind == HEX_ADDRESS else kind) for name, kind in SESSION_COLUMNS]

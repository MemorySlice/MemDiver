"""SSH sessions of ``memdiver.ssh.SSHKeys`` rows and their display helpers (pure: no Volatility
I/O).

The flat table prints one row per key with full hex and a long detail; this module groups the
rows of one run into SSH sessions (:func:`group_sessions`: sessions -> endpoints -> key rows)
and names what the text output (``ssh_summary``, ``ssh_text``) and the report (``ssh_report``)
show of them: key fingerprints (:func:`fingerprint`), short proofs and ciphers, the best tier,
proof and check of a session (:data:`CHECK_LEGEND`).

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
from dataclasses import dataclass, field
from typing import Iterable, Iterator, List, Sequence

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
#: share one cell, so each is shorter than a single key's fingerprint.
CHACHA_FINGERPRINT_HEAD = 4
CHACHA_FINGERPRINT_TAIL = 4
MAX_LISTED_ENDPOINTS = 4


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


def process_name(endpoint: Endpoint) -> str:
    """The endpoint's display name: its library (``paramiko``), else its comm (``python3``)."""
    return endpoint.library or endpoint.comm


# --------------------------------------------------------------------------- verification

KDF_VERDICT = "oracle:ssh-kdf-consistency"
DERIVED_VERDICT = "oracle:derived-state"
RESIDUE_VERDICT = "oracle:packet-residue"
REJECTED = "rejected"
#: Tier B kinds whose structure check is evidence (an OpenSSH IV holds the advanced CTR
#: counter, so its bytes are not the derived IV and the structure does not vouch for them).
STRUCTURE_KINDS = ("key", "mac")
#: Session-level check names, strongest first (index = rank).
CHECK_ORDER = ("KDF", "Peer KDF", "Structure", "Cipher state", "Packet tag", "Unverified",
               "Rejected")
CHECK_LEGEND = {
    "KDF": "Matches keys re-derived from the shared secret K (RFC 4253).",
    "Peer KDF": "Same bytes as material another process proved by KDF.",
    "Structure": "Lies in a known key structure whose fields are consistent.",
    "Cipher state": "Its cipher state (key schedule or key stream) is in memory.",
    "Packet tag": "A leftover packet's tag verifies under the key.",
    "Unverified": "Found, but no check confirmed it; treat it as a candidate.",
    "Rejected": "A trusted structure contradicts the material.",
}
RECORD_KDF_LABEL = "KDF match"
RECORD_PEER_LABEL = "Peer KDF (PID %s)"


def peer_pids(proven: str) -> str:
    """The pid list of a ``peer-bound:<pid>[,<pid>]`` verdict (``""`` for other verdicts)."""
    return proven[len(PEER_BOUND):] if proven.startswith(PEER_BOUND) else ""


def _memory_check(row) -> str:
    """The check of a row without a KDF/peer/rejected verdict."""
    if row.tier == "B":
        return "Structure" if row.kind in STRUCTURE_KINDS else "Unverified"
    if row.proven == DERIVED_VERDICT:
        return "Cipher state"
    return "Packet tag" if row.proven == RESIDUE_VERDICT else "Unverified"


def check_name(row) -> str:
    """The session-level check name (:data:`CHECK_ORDER`) of one key row."""
    if row.proven == KDF_VERDICT:
        return "KDF"
    if row.proven.startswith(PEER_BOUND):
        return "Peer KDF"
    if row.proven == REJECTED:
        return "Rejected"
    return _memory_check(row)


def verification_label(row) -> str:
    """The record-level verification of a key row: ``KDF match``, ``Peer KDF (PID n)``,
    ``Structure``, ``Cipher state``, ``Packet tag``, ``Unverified`` or ``Rejected``."""
    name = check_name(row)
    if name == "KDF":
        return RECORD_KDF_LABEL
    if name == "Peer KDF":
        return RECORD_PEER_LABEL % peer_pids(row.proven)
    return name


def check_rank(name: str) -> int:
    """Rank of a check name (0 = strongest); unknown names rank last."""
    return CHECK_ORDER.index(name) if name in CHECK_ORDER else len(CHECK_ORDER)


def best_check(session: Session) -> str:
    """The strongest check of the session's rows (:data:`CHECK_ORDER`); ``-`` with no rows."""
    names = [check_name(row) for row in session.rows]
    return min(names, key=check_rank) if names else "-"


def is_unverified(row) -> bool:
    """True when no check applies to the row (its verification label is ``Unverified``)."""
    return verification_label(row) == "Unverified"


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

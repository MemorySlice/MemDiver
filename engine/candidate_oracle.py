"""Candidate sweep: prove a differential's candidate regions with memory-only oracles.

A sibling differential (``app/tools_sibling_diff.sibling_diff_result``) ranks candidate
regions and gives each member's VA of a region's first byte (``candidates[].members[].va``).
This module slides key-sized windows over each region in each member's VA and asks the
memory-only oracles (``derived-state``, optionally ``packet-residue``) whether the window is
a key, searching ONLY the memory of the member the window came from (one ctx per member,
built by :func:`memdiver.engine.oracle_memory.oracle_context`).

Order, from the J0 measurements on v2b (every proof sat at a 16-aligned offset inside its
region): 16-aligned windows first for every chain, the unaligned rest only as an opt-in
second pass. Default chains: ``aes``, ``hmac-sha256``, ``hkdf-sha256`` (derived state);
``chacha20-keystream`` is opt-in (slow, no proofs in J0); ``packet-residue`` (SSH) runs only
when asked, on the top-ranked regions, 32-aligned, windows deduplicated by bytes, with the
member's derived-state-proven keys as its partners.

Residue completion (``residue_complete``, default on): the residue pass stops at
``residue_top`` regions, but the rank of a key among a group's equally random key-sized
regions is chance (Dropbear's ``mac_s2c`` is 4th on v2b and 9th on v2c). So when, after the
pass, the member has proven fewer distinct MAC keys than distinct cipher keys the residue
oracle pairs with one (SSH: every ``aes*-ctr`` direction has its ``hmac`` key; a key and its
word-swapped form count once), a MAC key is missing, and only then are the MAC-length
windows of the regions PAST the cap tried, in rank order, with the same oracle instance
(its decrypted residues are cached) and every proven key as a partner. It stops as soon as
the MAC count reaches the cipher count, skips windows the pass already tried, that overlap
a proven key's bytes or that lie inside a proven cipher key's own encryption / decryption
schedule (:func:`cipher_state`), and spends the same per-member budget. A completion proof is
the oracle's own tag match (stage ``completion``); a protocol without a MAC role
(WireGuard) or a residue chain pinned to ``role=enc`` never completes. The member report's
``residue_completion`` says what ran.

Verdicts: ``undecided`` stays ``unverified`` (never ``rejected``); an exhausted per-member
budget (seconds, the template's ``--oracle-budget`` semantics, with the oracle's
``cost_us`` estimate of what was left) leaves the rest unverified. The budget is a wall-clock
deadline: it is checked before every window, it rides in the oracle ctx (``ctx["deadline"]``)
so an oracle that prepares a whole pass up front stops preparing, and a stage reached after it
counts its windows without reading them. One oracle instance is
reused per (member, chain), so ``derived-state``'s per-pass needle sweep is built once per
pass. Regions without a member VA, not contiguous in the member's VA (``va_last`` when the
row carries it, else a hole in the member's readable memory) or unreadable are skipped and
counted. Key bytes are never reported unless asked (``include_keys``): a proof carries a
``key_id`` (sha256 prefix) instead.

Group confidence (exposed, never filtered): ``agreement.agreed`` -- the same slot (rank,
offset, length, chain) proven in >= 2 members with distinct keys; ``low_entropy`` -- the
window's Shannon entropy is below the template's prefilter floor (the all-zero HKDF salt
key proves in every gocryptfs member). A low-entropy key is reported ONCE per chain, at its
first proven site, with ``copies`` = how many addresses proved it (a zero-filled region
proves the zero key at every aligned offset of every length).

One proof row per (address, key bytes) per member: candidate regions can overlap in a
member's VA (pointer propagation pairs one heap object along several paths, each its own
ranked region), and on the address-aligned grid every overlapping region tries the same
window. A later proof of the same bytes at the same address joins the first row: its
``regions`` lists every ``{rank, offset, chain}`` that proved it (the row's own first), so
the slots (:func:`proof_sites`) stay as they were; it is never a second row or ``copy``.
"""

from __future__ import annotations

import hashlib
import math
import re
import time
from bisect import bisect_right
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, Iterator, List, Mapping, Optional, Sequence, Tuple

from memdiver.engine.candidate_grid import count_region_grid, iter_region_grid
from memdiver.engine.oracle_memory import MemoryVerdict, verdict_outcome, oracle_context
from memdiver.oracles import get_format, verdict_from
from memdiver.vol3plugins.linux.secrets import aes

DERIVED_STATE = "derived-state"
PACKET_RESIDUE = "packet-residue"
DEFAULT_CHAINS: Tuple[str, ...] = ("aes", "hmac-sha256", "hkdf-sha256")
OPT_IN_CHAINS: Tuple[str, ...] = ("chacha20-keystream",)
DEFAULT_ALIGNMENT = 16
RESIDUE_ALIGNMENT = 32
DEFAULT_RESIDUE_TOP = 8
DEFAULT_RESIDUE_PARAMS: Dict[str, Any] = {"protocol": "ssh"}
#: The template's DEFAULT_ORACLE_BUDGET_S (seconds per scan target, here per member).
DEFAULT_BUDGET_S = 120.0
#: The template's PURE_PYTHON_BACKEND / PURE_PYTHON_COST_FACTOR (cost estimate only).
PURE_PYTHON_BACKEND = "pure-python"
PURE_PYTHON_COST_FACTOR = 20
#: The template's PREFILTER_MIN_ENTROPY; here a flag, never a filter.
LOW_ENTROPY_BITS = 3.0
AGREEMENT_MIN_MEMBERS = 2
KEY_ID_HEX = 16
STAGE_ALIGNED, STAGE_UNALIGNED, STAGE_RESIDUE = "aligned", "unaligned", "residue"
STAGE_COMPLETION = "completion"
#: What a proof says a key is: a cipher key, a MAC key, or neither / unknown.
KIND_ENC, KIND_MAC, KIND_KEY = "enc", "mac", "key"
#: A residue proof's role: its verdict's structured ``derived["role"]``, carried on the
#: proof row as ``verdict_role``. A row without one (written before the field existed, or
#: built by hand) falls back to the role its detail names (``...; mac key; ...``).
VERDICT_ROLE = "verdict_role"
_RESIDUE_ROLE = re.compile(r";\s*(enc|mac) key\b")
_CHAIN_KIND = {"aes": KIND_ENC, "hmac": KIND_MAC, "chacha20": KIND_ENC}
#: The residue oracle's role param: ``auto`` plays every role.
ROLE_AUTO = "auto"


@dataclass(frozen=True)
class Chain:
    """One oracle configuration: ``label`` (``ds:aes``), format ``kind`` and its params.

    ``sample`` is the evidence of a sample-based format (e.g. a packed gocryptfs vault);
    empty for the memory-only oracles."""

    label: str
    kind: str
    params: Dict[str, Any]
    sample: bytes = field(default=b"", repr=False, compare=False)


def derived_chain(name: str) -> Chain:
    return Chain("ds:" + name, DERIVED_STATE, {"chain": name})


def residue_chain(params: Optional[Mapping[str, Any]] = None) -> Chain:
    merged = dict(DEFAULT_RESIDUE_PARAMS, **dict(params or {}))
    return Chain("pr:" + str(merged["protocol"]), PACKET_RESIDUE, merged)


#: Residue protocols whose proof needs no partner key: one key authenticates its packet
#: alone (WireGuard mode W: two ChaCha20 blocks and a Poly1305 per header site, ~2 ms a
#: window on a 75 MB wireguard-go slice). Their pass runs over EVERY ranked region, not the
#: ``residue_top`` cap the seconds-per-key SSH pairing (mode C) needs: a Go heap places a
#: transport key at a different address in every process, so under VA alignment its region
#: ranks anywhere (318th and 11963rd of 19579 on the wireguard-go initiator runs).
UNCAPPED_RESIDUE_PROTOCOLS = frozenset({"wireguard"})


def residue_uncapped(chain: Chain) -> bool:
    """Whether *chain*'s residue pass covers every ranked region (:data:`UNCAPPED_RESIDUE_PROTOCOLS`)."""
    return str(chain.params.get("protocol", "")) in UNCAPPED_RESIDUE_PROTOCOLS


@dataclass(frozen=True)
class Region:
    """A candidate region as one member sees it: contiguous at ``va`` in that member."""

    rank: int
    length: int
    va: int


@dataclass(frozen=True)
class Window:
    rank: int
    offset: int
    length: int
    va: int
    key: bytes
    stage: str


@dataclass(frozen=True)
class SweepPlan:
    """What to sweep; validated (and every chain's oracle built once) on construction."""

    chains: Tuple[Chain, ...]
    lengths: Optional[Tuple[int, ...]] = None
    alignment: int = DEFAULT_ALIGNMENT
    unaligned: bool = False
    residue: Optional[Chain] = None
    residue_top: int = DEFAULT_RESIDUE_TOP
    residue_alignment: int = RESIDUE_ALIGNMENT
    budget_s: Optional[float] = DEFAULT_BUDGET_S
    max_regions: Optional[int] = None
    include_keys: bool = False
    residue_complete: bool = True

    def __post_init__(self) -> None:
        if self.alignment < 1 or self.residue_alignment < 1:
            raise ValueError("alignment must be >= 1")
        if self.residue_top < 0 or (self.max_regions is not None and self.max_regions < 0):
            raise ValueError("residue_top / max_regions must be >= 0")
        for chain in self.all_chains():
            build_oracle(chain)  # bad kind / params fail here, before any memory is read

    def all_chains(self) -> Tuple[Chain, ...]:
        return self.chains + ((self.residue,) if self.residue is not None else ())

    def stages(self) -> Tuple[str, ...]:
        return (STAGE_ALIGNED, STAGE_UNALIGNED) if self.unaligned else (STAGE_ALIGNED,)

    def to_dict(self) -> Dict[str, Any]:
        return {"chains": [c.label for c in self.all_chains()], "alignment": self.alignment,
                "unaligned": self.unaligned, "lengths": list(self.lengths or ()) or None,
                "residue_top": self.residue_top if self.residue else None,
                "residue_alignment": self.residue_alignment if self.residue else None,
                "residue_complete": self.residue_complete if self.residue else None,
                "budget_s": self.budget_s, "max_regions": self.max_regions}


# --------------------------------------------------------------------------- oracle


def build_oracle(chain: Chain) -> Any:
    return get_format(chain.kind).build_oracle(dict(chain.params), chain.sample)


def verify_built(oracle: Any, kind: str, key: bytes, ctx: Dict[str, Any], *,
                 offset: Optional[int] = None) -> MemoryVerdict:
    """J1's ``verify_with`` over an ALREADY built oracle (so its pass cache survives)."""
    raw = oracle.verify(bytes(key), dict(ctx, offset=offset, locators=()))
    verdict = verdict_from(raw, kind)
    return MemoryVerdict(verdict, verdict_outcome(kind, verdict, raw))


def cost_us(oracle: Any, kind: str) -> Optional[float]:
    """Microseconds per verify as the template estimates it (x20 on pure Python)."""
    cost = getattr(oracle, "cost_us", None)
    if cost is None:
        cost = getattr(get_format(kind), "COST_US", None)
    try:
        value = float(cost)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None
    return value * (PURE_PYTHON_COST_FACTOR
                    if getattr(oracle, "backend", None) == PURE_PYTHON_BACKEND else 1)


def prefilter_reason(oracle: Any, key: bytes) -> Optional[str]:
    """The oracle's cheap rejection reason, or None (a failing prefilter rejects nothing)."""
    prefilter = getattr(oracle, "prefilter", None)
    if prefilter is None:
        return None
    try:
        return prefilter(key)
    except Exception:  # never let a broken prefilter turn into "rejected"
        return None


def entropy_bits(data: bytes) -> float:
    """Shannon entropy in bits per byte.

    The quantity :func:`memdiver.core.entropy.shannon_entropy` computes, but summed in
    first-occurrence order: the two differ in the last bit on about a fifth of key-sized
    inputs, and this value is pinned by every proof row's ``entropy`` / ``low_entropy``, so it
    does not delegate (``tests/test_candidate_oracle.py``)."""
    if not data:
        return 0.0
    total = len(data)
    return -sum(n / total * math.log2(n / total) for n in Counter(data).values())


def key_id(key: bytes) -> str:
    return hashlib.sha256(key).hexdigest()[:KEY_ID_HEX]


def proof_kind(row: Mapping[str, Any]) -> str:
    """``enc`` / ``mac`` / ``key`` from a proof's chain (a residue proof: its own role)."""
    chain = str(row["chain"])
    if chain.startswith("pr:"):
        return residue_role(row)
    name = chain.split(":", 1)[1] if ":" in chain else chain
    return next((kind for prefix, kind in _CHAIN_KIND.items() if name.startswith(prefix)),
                KIND_KEY)


def residue_role(row: Mapping[str, Any]) -> str:
    """A residue proof's own role: the verdict's ``verdict_role`` when the row carries one,
    else the role its ``detail`` names; ``key`` when neither names one (ssh mode P,
    wireguard: a key proven alone)."""
    role = row.get(VERDICT_ROLE)
    if role in (KIND_ENC, KIND_MAC, KIND_KEY):
        return str(role)
    found = _RESIDUE_ROLE.search(str(row.get("detail") or ""))
    return found.group(1) if found else KIND_KEY


def completion_roles(chain: Chain, oracle: Any
                     ) -> Optional[Tuple[Tuple[int, ...], Tuple[int, ...]]]:
    """``(MAC key lengths, cipher key lengths)`` of a residue chain whose oracle can prove a
    MAC key paired with a cipher key; None otherwise (WireGuard, ``role=enc``)."""
    if str(getattr(oracle, "role", ROLE_AUTO)) not in (ROLE_AUTO, KIND_MAC):
        return None
    mac, enc = role_lengths(chain, KIND_MAC), role_lengths(chain, KIND_ENC)
    return (mac, enc) if mac and enc else None


def word_order_canonical(key: bytes) -> bytes:
    """One form for a key and its 32-bit-word-swapped form (libtomcrypt keeps ``rk[]``)."""
    return min(bytes(key), aes.swap_words(key))


def cipher_state(keys: Iterable[bytes]) -> List[bytes]:
    """Every stored form of each AES key's encryption and decryption schedule (natural or
    word-swapped, of the key or of its word-swapped form): a window inside one is that
    key's own state, never another key."""
    blobs = []
    for key in keys:
        for form in (bytes(key), aes.swap_words(key)):
            for blob in (aes.expand_key(form), aes.kernel_key_dec(form, "little"),
                         aes.kernel_key_dec(form, "big")):
                blobs += [blob, aes.swap_words(blob)]
    return blobs


def role_lengths(chain: Chain, role: str) -> Tuple[int, ...]:
    """The key lengths *chain*'s oracle takes when pinned to *role* (``mac`` / ``enc``);
    empty when its protocol has no such role (``wireguard``: one transport key)."""
    try:
        oracle = build_oracle(Chain(chain.label, chain.kind, dict(chain.params, role=role),
                                    chain.sample))
    except ValueError:
        return ()
    return tuple(sorted(set(getattr(oracle, "candidate_lengths", ()) or ())))


# --------------------------------------------------------------------------- regions


def ranked_rows(differential: Mapping[str, Any],
                max_regions: Optional[int] = None) -> List[Mapping[str, Any]]:
    """The differential's candidate rows in rank order (at most *max_regions*)."""
    rows = sorted(differential.get("candidates") or (), key=lambda row: int(row["rank"]))
    return rows if max_regions is None else rows[:max_regions]


class Segments:
    """The member's readable memory as sorted ``[(start, bytes)]`` runs (merged)."""

    def __init__(self, runs: Sequence[Tuple[int, bytes]]) -> None:
        self.runs = runs
        self.starts = [start for start, _data in runs]

    def containing(self, va: int) -> Optional[Tuple[int, int]]:
        """``(start, end)`` of the run holding *va*, or None."""
        index = bisect_right(self.starts, va) - 1
        if index < 0:
            return None
        start, data = self.runs[index]
        return (start, start + len(data)) if va < start + len(data) else None


def member_regions(pid: int, rows: Iterable[Mapping[str, Any]], segments: Segments,
                   skipped: Counter) -> List[Region]:
    """The rows usable in member *pid*; the others counted in *skipped* by reason."""
    regions = []
    for row in rows:
        reason, region = _member_region(pid, row, segments)
        if region is None:
            skipped[reason] += 1
        else:
            regions.append(region)
    return regions


def _member_region(pid: int, row: Mapping[str, Any],
                   segments: Segments) -> Tuple[str, Optional[Region]]:
    member = next((m for m in row.get("members") or () if int(m["pid"]) == pid), None)
    va, length = None if member is None else member.get("va"), int(row["length"])
    if va is None:
        return "no_va", None
    va_last = member.get("va_last") if member is not None else None
    if va_last is not None and int(va_last) - int(va) != length - 1:
        return "non_contiguous", None
    run = segments.containing(int(va))
    if run is None:
        return "unreadable", None
    if int(va) + length > run[1]:
        return "non_contiguous", None
    return "", Region(int(row["rank"]), length, int(va))


def region_offsets(length: int, sizes: Sequence[int], alignment: int,
                   stage: str, va: int = 0) -> Iterator[Tuple[int, int]]:
    """``(offset in region, size)``: the aligned grid, or every offset off that grid.

    The grid is the region's start (offset 0: a region often begins at its key) plus every
    offset whose ADDRESS ``va + offset`` is *alignment*-aligned. Allocators align keys by
    address, and a differential region's start is byte-precise: a grid relative to it
    missed the gocryptfs master key (region at ``...1fa``, key at ``...220``).
    """
    first = (-va) % alignment
    if stage == STAGE_UNALIGNED:
        grid = iter_region_grid(0, length, sizes, 1, length)
        yield from ((o, s) for o, s in grid if o and (o - first) % alignment)
        return
    if first:
        yield from ((0, s) for s in sizes if s <= length)
    end = va + length
    yield from ((o - va, s) for o, s in iter_region_grid(va, end, sizes, alignment, end))


def region_window_count(length: int, sizes: Sequence[int], alignment: int,
                        stage: str, va: int = 0) -> int:
    """How many pairs :func:`region_offsets` yields, computed without walking them."""
    first = (-va) % alignment
    if stage == STAGE_UNALIGNED:
        return sum(_off_grid_count(length - s, first, alignment) for s in sizes if s <= length)
    head = sum(1 for s in sizes if s <= length) if first else 0
    return head + count_region_grid(va, va + length, sizes, alignment, va + length)


def _off_grid_count(last: int, first: int, alignment: int) -> int:
    """Offsets in ``[1, last]`` not congruent to *first* modulo *alignment*."""
    on_grid = (last - first) // alignment + 1 if first <= last else 0
    return last - (on_grid - (first == 0))


def windows_count(regions: Sequence[Region], sizes: Sequence[int], alignment: int,
                  stage: str) -> int:
    return sum(region_window_count(r.length, sizes, alignment, stage, r.va) for r in regions)


def windows_of(regions: Sequence[Region], sizes: Sequence[int], alignment: int, stage: str,
               read: Any) -> List[Window]:
    """Every window of *regions* (rank order) for one stage, its bytes read from memory."""
    return [Window(r.rank, off, size, r.va + off, read(r.va + off, size), stage)
            for r in regions
            for off, size in region_offsets(r.length, sizes, alignment, stage, r.va)]


def iter_unique_windows(regions: Sequence[Region], sizes: Sequence[int], alignment: int,
                        stage: str, read: Any) -> Iterator[Window]:
    """``unique_windows(windows_of(...))`` lazily: each region read once, its windows
    sliced from those bytes, a window whose key was already seen never built."""
    seen: set = set()
    for r in regions:
        data = read(r.va, r.length)
        for off, size in region_offsets(r.length, sizes, alignment, stage, r.va):
            key = data[off:off + size]
            if key not in seen:
                seen.add(key)
                yield Window(r.rank, off, size, r.va + off, key, stage)


def unique_windows(windows: Iterable[Window]) -> List[Window]:
    seen: set = set()
    kept = []
    for window in windows:
        if window.key not in seen:
            seen.add(window.key)
            kept.append(window)
    return kept


# --------------------------------------------------------------------------- per member


@dataclass
class ChainStats:
    windows: int = 0
    prefilter_rejected: int = 0
    verified: int = 0
    proven: int = 0
    seconds: float = 0.0
    estimate_s: Optional[float] = None
    outcomes: Counter = field(default_factory=Counter)
    by_length: Counter = field(default_factory=Counter)

    def to_dict(self) -> Dict[str, Any]:
        return {"windows": self.windows, "prefilter_rejected": self.prefilter_rejected,
                "verified": self.verified, "proven": self.proven,
                "seconds": round(self.seconds, 3), "estimate_s": self.estimate_s,
                "outcomes": dict(self.outcomes),
                "verified_by_length": {str(k): v for k, v in sorted(self.by_length.items())}}


class MemberSweep:
    """The sweep of ONE member: its memory, its oracles (one per chain), its report."""

    def __init__(self, pid: int, memory: Any, plan: SweepPlan,
                 deadline: Optional[float]) -> None:
        self.pid, self.plan, self.deadline = pid, plan, deadline
        self.ctx = _member_ctx(memory)
        self.segments = Segments(self.ctx["readable"]())
        self.oracles: Dict[str, Any] = {}
        self.stats: Dict[str, ChainStats] = {}
        self.proven: List[Dict[str, Any]] = []
        self.skipped: Counter = Counter()
        self.regions: List[Region] = []
        self.not_verified, self.left_estimate_s = 0, 0.0
        self.budget_exhausted = False
        self.residue_tried: set = set()
        self.completion: Optional[Dict[str, Any]] = None
        #: (chain label, key) -> the first proof row of a LOW-ENTROPY key (see _record)
        self._low_entropy_rows: Dict[Tuple[str, bytes], Dict[str, Any]] = {}
        #: (va, key) -> the proof row at that address, None for a counted low-entropy copy
        self._proven_at: Dict[Tuple[int, bytes], Optional[Dict[str, Any]]] = {}

    def run(self, rows: Sequence[Mapping[str, Any]]) -> None:
        regions = self.regions = member_regions(self.pid, rows, self.segments, self.skipped)
        chains = self._chain_order(regions)
        for stage in self.plan.stages():
            for chain in chains:
                self._run_stage(chain, regions, stage)
        if self.plan.residue is not None:
            self._run_residue(self.plan.residue, regions)
            if self.plan.residue_complete:
                self._complete_residue(self.plan.residue, regions)

    def _chain_order(self, regions: Sequence[Region]) -> Tuple[Chain, ...]:
        """The plan's chains; under a TIGHT budget (the chains' cost estimate exceeds the
        time left) every ``hkdf-*`` chain moves before the first ``hmac-*`` one: an HKDF
        proof names a master key (gocryptfs), an HMAC one mostly the zero salt key."""
        chains = self.plan.chains
        if self.deadline is None or not self._tight(chains, regions):
            return chains
        hkdf: List[Chain] = []
        rest: List[Chain] = []
        for chain in chains:
            (hkdf if _derived_name(chain).startswith("hkdf") else rest).append(chain)
        at = next((i for i, c in enumerate(rest) if _derived_name(c).startswith("hmac")), None)
        if not hkdf or at is None:
            return chains
        return tuple(rest[:at] + hkdf + rest[at:])

    def _tight(self, chains: Sequence[Chain], regions: Sequence[Region]) -> bool:
        left = (self.deadline or 0.0) - time.monotonic()
        need = 0.0
        for chain in chains:
            oracle = self._oracle(chain)
            unit = cost_us(oracle, chain.kind) or 0.0
            need += unit / 1e6 * windows_count(regions, self._sizes(oracle),
                                               self.plan.alignment, STAGE_ALIGNED)
        return need > left

    def _oracle(self, chain: Chain) -> Any:
        if chain.label not in self.oracles:
            self.oracles[chain.label] = build_oracle(chain)
        return self.oracles[chain.label]

    def _sizes(self, oracle: Any) -> Tuple[int, ...]:
        sizes = tuple(sorted(set(getattr(oracle, "candidate_lengths", ()) or ())))
        return tuple(s for s in sizes if s in self.plan.lengths) if self.plan.lengths else sizes

    def _run_stage(self, chain: Chain, regions: Sequence[Region], stage: str) -> None:
        oracle = self._oracle(chain)
        sizes = self._sizes(oracle)
        if self._expired() and getattr(oracle, "prefilter", None) is None:
            self._skip_stage(chain, oracle, regions, sizes, stage)
            return
        windows = windows_of(regions, sizes, self.plan.alignment, stage, self.ctx["read"])
        self._verify_pass(chain, oracle, windows, partners=None)

    def _skip_stage(self, chain: Chain, oracle: Any, regions: Sequence[Region],
                    sizes: Sequence[int], stage: str) -> None:
        """A stage reached after the deadline: its windows counted, not read (an oracle
        without a prefilter would have left every one of them unverified)."""
        left = windows_count(regions, sizes, self.plan.alignment, stage)
        stats = self.stats.setdefault(chain.label, ChainStats())
        unit = cost_us(oracle, chain.kind)
        stats.windows += left
        stats.estimate_s = _add(stats.estimate_s, _estimate(unit, left))
        if left:
            self._exhaust(left, unit)

    def _run_residue(self, chain: Chain, regions: Sequence[Region]) -> None:
        oracle = self._oracle(chain)
        top = list(regions) if residue_uncapped(chain) else list(regions)[:self.plan.residue_top]
        windows = list(iter_unique_windows(top, self._sizes(oracle),
                                           self.plan.residue_alignment, STAGE_RESIDUE,
                                           self.ctx["read"]))
        self.residue_tried = {w.key for w in windows}
        self._verify_pass(chain, oracle, windows, partners=self._partners())

    def _partners(self) -> Tuple[bytes, ...]:
        return tuple(dict.fromkeys(row["_key"] for row in self.proven))

    # -- residue completion (module doc): the MAC keys past residue_top, only when missing

    def _complete_residue(self, chain: Chain, regions: Sequence[Region]) -> None:
        oracle = self._oracle(chain)
        roles = completion_roles(chain, oracle)
        if roles is None:
            return
        mac_lengths, enc_lengths = roles
        missing = self._missing_macs(enc_lengths)
        windows = (self._completion_windows(mac_lengths, enc_lengths, regions)
                   if missing > 0 else [])
        self.completion = {"missing_mac": missing, "windows": len(windows), "verified": 0,
                           "proven": 0}
        self._verify_until_paired(chain, oracle, windows, enc_lengths)
        self.completion["missing_mac_after"] = self._missing_macs(enc_lengths)

    def _verify_until_paired(self, chain: Chain, oracle: Any, windows: Sequence[Window],
                             enc_lengths: Sequence[int]) -> None:
        """One window at a time until no MAC key is missing or the budget runs out."""
        report, partners, unit = self.completion or {}, self._partners(), cost_us(oracle,
                                                                                  chain.kind)
        for index, window in enumerate(windows):
            if self._missing_macs(enc_lengths) <= 0:
                return
            if self._expired():
                self._exhaust(len(windows) - index, unit)
                return
            before = len(self.proven)
            self._verify_pass(chain, oracle, [window], partners=partners)
            report["verified"] += 1
            report["proven"] += len(self.proven) - before

    def _cipher_keys(self, enc_lengths: Sequence[int]) -> List[bytes]:
        """The proven cipher keys a residue pairs (a key and its word-swapped form: once)."""
        keys: Dict[bytes, bytes] = {}
        for row in self.proven:
            if proof_kind(row) == KIND_ENC and row["length"] in enc_lengths:
                keys.setdefault(word_order_canonical(row["_key"]), row["_key"])
        return list(keys.values())

    def _missing_macs(self, enc_lengths: Sequence[int]) -> int:
        """Distinct proven cipher keys minus distinct proven MAC keys."""
        macs = {row["_key"] for row in self.proven if proof_kind(row) == KIND_MAC}
        return len(self._cipher_keys(enc_lengths)) - len(macs)

    def _completion_windows(self, mac_lengths: Sequence[int], enc_lengths: Sequence[int],
                            regions: Sequence[Region]) -> List[Window]:
        """MAC-length windows past ``residue_top`` in rank order; not those the residue pass
        tried, nor those overlapping a proven key or inside a proven cipher key's schedule."""
        sizes = [n for n in mac_lengths if not self.plan.lengths or n in self.plan.lengths]
        windows = iter_unique_windows(list(regions)[self.plan.residue_top:], sizes,
                                      self.plan.residue_alignment, STAGE_COMPLETION,
                                      self.ctx["read"])
        spans = [(row["va"], row["va"] + row["length"]) for row in self.proven]
        known = {row["_key"] for row in self.proven} | self.residue_tried
        state = cipher_state(self._cipher_keys(enc_lengths))
        return [w for w in windows if w.key not in known
                and not any(start < w.va + w.length and w.va < end for start, end in spans)
                and not any(w.key in blob for blob in state)]

    def _expired(self) -> bool:
        return self.deadline is not None and time.monotonic() >= self.deadline

    def _verify_pass(self, chain: Chain, oracle: Any, windows: Sequence[Window],
                     partners: Optional[Tuple[bytes, ...]]) -> None:
        stats = self.stats.setdefault(chain.label, ChainStats())
        pending = self._prefiltered(oracle, windows, stats)
        stats.windows += len(windows)
        unit = cost_us(oracle, chain.kind)
        stats.estimate_s = _add(stats.estimate_s, _estimate(unit, len(pending)))
        keys = partners if partners is not None else tuple(w.key for w in pending)
        # The member's deadline rides in ctx: an oracle that prepares the whole pass up
        # front (derived-state's needles) stops preparing when it passes.
        ctx = dict(self.ctx, found=keys, pending=keys, deadline=self.deadline)
        started = time.monotonic()
        for index, window in enumerate(pending):
            if self._expired():
                self._exhaust(len(pending) - index, unit)
                break
            self._record(chain, window, verify_built(oracle, chain.kind, window.key, ctx,
                                                     offset=window.va), stats)
        stats.seconds += time.monotonic() - started

    @staticmethod
    def _prefiltered(oracle: Any, windows: Sequence[Window],
                     stats: ChainStats) -> List[Window]:
        kept = [w for w in windows if prefilter_reason(oracle, w.key) is None]
        if len(kept) < len(windows):
            stats.prefilter_rejected += len(windows) - len(kept)
            stats.outcomes["rejected"] += len(windows) - len(kept)
        return kept

    def _exhaust(self, left: int, unit: Optional[float]) -> None:
        self.budget_exhausted = True
        self.not_verified += left
        self.left_estimate_s += _estimate(unit, left) or 0.0

    def _record(self, chain: Chain, window: Window, result: MemoryVerdict,
                stats: ChainStats) -> None:
        stats.verified += 1
        stats.by_length[window.length] += 1
        stats.outcomes[result.outcome] += 1
        if result.proven:
            stats.proven += 1
            self._add_proof(_proof_row(chain, window, result))

    def _add_proof(self, row: Dict[str, Any]) -> None:
        """Append *row*, unless its bytes are already proven at its address (module doc:
        one row per (address, key); the site joins that row's ``regions``) or it is a
        LOW-ENTROPY key the chain already proved elsewhere (it counts as a copy).

        A low-entropy key (the all-zero HKDF salt key) proves at every site its bytes fill:
        171,695 rows of 6 keys on one gocryptfs sample. It stays flagged, never dropped,
        but as ONE row per (chain, key) whose ``copies`` counts its proven addresses.
        """
        at = (row["va"], row["_key"])
        if at in self._proven_at:
            _join_site(self._proven_at[at], row)
            return
        if row["low_entropy"]:
            first = self._low_entropy_rows.setdefault((row["chain"], row["_key"]), row)
            if first is not row:
                first["copies"] += 1
                self._proven_at[at] = None
                return
            row["copies"] = 1
        row["regions"] = [_site(row)]
        self._proven_at[at] = row
        self.proven.append(row)

    def report(self, seconds: float) -> Dict[str, Any]:
        by_length: Counter = Counter()
        for stats in self.stats.values():
            by_length.update(stats.by_length)
        return {"pid": self.pid, "memory_bytes": sum(len(d) for _s, d in self.segments.runs),
                "regions_usable": len(self.regions),
                "skipped": {k: self.skipped[k] for k in ("no_va", "non_contiguous",
                                                         "unreadable")},
                "windows_tested_by_length": {str(k): v for k, v in sorted(by_length.items())},
                "chains": {label: s.to_dict() for label, s in self.stats.items()},
                "budget_exhausted": self.budget_exhausted, "not_verified": self.not_verified,
                "not_verified_estimate_s": round(self.left_estimate_s, 3),
                "residue_completion": self.completion,
                "proven": self.proven, "seconds": round(seconds, 3)}


def _derived_name(chain: Chain) -> str:
    """A derived-state chain's name (``hkdf-sha256``), else ``""``."""
    return str(chain.params.get("chain") or "") if chain.kind == DERIVED_STATE else ""


def _member_ctx(memory: Any) -> Dict[str, Any]:
    if hasattr(memory, "iter_ranges"):
        return oracle_context(source=memory)
    return oracle_context(runs=list(memory))


def _estimate(unit: Optional[float], count: int) -> Optional[float]:
    return None if unit is None else round(count * unit / 1e6, 3)


def _add(total: Optional[float], value: Optional[float]) -> Optional[float]:
    return value if total is None else (total if value is None else round(total + value, 3))


def _proof_row(chain: Chain, window: Window, result: MemoryVerdict) -> Dict[str, Any]:
    entropy = entropy_bits(window.key)
    row = {"rank": window.rank, "offset": window.offset, "va": window.va,
           "va_hex": hex(window.va), "length": window.length, "chain": chain.label,
           "kind": chain.kind, "stage": window.stage, "outcome": result.outcome,
           "detail": result.verdict.detail,
           "role": "%s@r%d+%d/%d" % (chain.label, window.rank, window.offset, window.length),
           "key_id": key_id(window.key), "entropy": round(entropy, 3),
           "low_entropy": entropy < LOW_ENTROPY_BITS, "_key": window.key}
    if chain.kind == DERIVED_STATE:
        hits = result.verdict.derived.get("hits")
        if isinstance(hits, dict):
            row["state_hits"] = sum(hits.values())
    role = result.verdict.derived.get("role") if chain.kind == PACKET_RESIDUE else None
    if role is not None:  # additive: ssh modes A / C name the role; mode P, wireguard do not
        row[VERDICT_ROLE] = str(role)
    return row


def _site(row: Mapping[str, Any]) -> Dict[str, Any]:
    """The candidate-region window that proved *row*: ``{rank, offset, chain}``."""
    return {"rank": row["rank"], "offset": row["offset"], "chain": row["chain"]}


def _join_site(same: Optional[Dict[str, Any]], row: Mapping[str, Any]) -> None:
    """*row* proves bytes *same* already holds at the same address: record its region
    window on *same* (None: a low-entropy copy already counted at that address)."""
    if same is not None and _site(row) not in same["regions"]:
        same["regions"].append(_site(row))


def proof_sites(row: Mapping[str, Any]) -> List[Dict[str, Any]]:
    """Every ``{rank, offset, chain}`` window that proved *row* at its address; a row
    without ``regions`` (a keyscan row, an older report) has its own one, if it has a rank."""
    if row.get("regions"):
        return list(row["regions"])
    return [] if row.get("rank") is None else [_site(row)]


# --------------------------------------------------------------------------- group


def slot_agreement(members: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Per proven slot (rank, offset, length, chain): members, distinct keys, ``agreed``.

    A row holds a slot per window that proved it (:func:`proof_sites`). Annotates every
    proof row in place with its own (first) slot's ``agreement``."""
    slots: Dict[Tuple[int, int, int, str], Dict[int, str]] = {}
    for member in members:
        for row in member.get("proven", ()):
            for site in proof_sites(row):
                slot = (site["rank"], site["offset"], row["length"], site["chain"])
                slots.setdefault(slot, {})[member["pid"]] = row["key_id"]
    summary = {slot: _agreement(pids) for slot, pids in slots.items()}
    for member in members:
        for row in member.get("proven", ()):
            row["agreement"] = summary[(row["rank"], row["offset"], row["length"], row["chain"])]
    return [dict(rank=s[0], offset=s[1], length=s[2], chain=s[3], pids=sorted(slots[s]),
                 **summary[s]) for s in sorted(slots)]


def _agreement(pids: Mapping[int, str]) -> Dict[str, Any]:
    distinct = len(set(pids.values()))
    return {"members": len(pids), "distinct_keys": distinct,
            "agreed": len(pids) >= AGREEMENT_MIN_MEMBERS and distinct >= AGREEMENT_MIN_MEMBERS}


# --------------------------------------------------------------------------- entry point


def make_plan(*, chains: Sequence[Any] = DEFAULT_CHAINS, lengths: Optional[Sequence[int]] = None,
              alignment: int = DEFAULT_ALIGNMENT, unaligned: bool = False,
              residue: bool = False, residue_params: Optional[Mapping[str, Any]] = None,
              residue_top: int = DEFAULT_RESIDUE_TOP,
              residue_alignment: int = RESIDUE_ALIGNMENT,
              budget_s: Optional[float] = DEFAULT_BUDGET_S, max_regions: Optional[int] = None,
              include_keys: bool = False, residue_complete: bool = True) -> SweepPlan:
    """Build a sweep plan from chain names or :class:`Chain` objects.

    Use an unlimited budget when *budget_s* is absent, non-positive, or
    infinite. Enable *residue_complete* to check additional ranked regions
    after the initial residue pass.
    """
    unlimited = budget_s is None or budget_s <= 0 or math.isinf(budget_s)
    return SweepPlan(tuple(c if isinstance(c, Chain) else derived_chain(str(c)) for c in chains),
                     tuple(int(n) for n in lengths) if lengths else None, int(alignment),
                     bool(unaligned), residue_chain(residue_params) if residue else None,
                     int(residue_top), int(residue_alignment),
                     None if unlimited else float(budget_s),  # type: ignore[arg-type]
                     max_regions, bool(include_keys), residue_complete=bool(residue_complete))


def candidate_sweep(differential: Mapping[str, Any], memories: Mapping[int, Any],
                    plan: Optional[SweepPlan] = None, *, deadline: Optional[float] = None,
                    **options: Any) -> Dict[str, Any]:
    """Sweep the differential's candidate regions in every member with memory.

    *memories* maps a member pid to its memory: an opened dump source (``iter_ranges()``
    yielding ``(va, length, bytes)``) or ``[(start, bytes)]`` runs. Members without one are
    reported ``skipped: no memory``. *plan* or *options* (:func:`make_plan`'s keywords).
    *deadline* (a ``time.monotonic()`` value) caps every member's sweep, e.g. a per-member
    budget the caller shares with other work on the member; it never extends the plan's.
    Returns ``{"plan", "num_regions", "members": [...], "slot_agreement": [...]}``.
    """
    plan = plan if plan is not None else make_plan(**options)
    rows = ranked_rows(differential, plan.max_regions)
    members = [_sweep_member(int(m["pid"]), memories.get(int(m["pid"])), rows, plan, deadline)
               for m in differential.get("members") or ()]
    agreement = slot_agreement(members)
    for member in members:
        for row in member.get("proven", ()):
            key = row.pop("_key")
            if plan.include_keys:
                row["key_hex"] = key.hex()
    return {"plan": plan.to_dict(), "num_regions": len(rows), "members": members,
            "slot_agreement": agreement}


def _sweep_member(pid: int, memory: Any, rows: Sequence[Mapping[str, Any]],
                  plan: SweepPlan, cap: Optional[float] = None) -> Dict[str, Any]:
    if memory is None:
        return {"pid": pid, "skipped": "no memory", "proven": []}
    started = time.monotonic()
    own = None if plan.budget_s is None else started + plan.budget_s
    deadline = min((d for d in (own, cap) if d is not None), default=None)
    sweep = MemberSweep(pid, memory, plan, deadline)
    sweep.run(rows)
    return sweep.report(time.monotonic() - started)


__all__: Tuple[str, ...] = (
    "Chain", "DEFAULT_ALIGNMENT", "DEFAULT_BUDGET_S", "DEFAULT_CHAINS", "KIND_ENC", "KIND_KEY",
    "KIND_MAC", "LOW_ENTROPY_BITS", "OPT_IN_CHAINS", "RESIDUE_ALIGNMENT", "SweepPlan",
    "candidate_sweep", "cipher_state", "completion_roles", "derived_chain", "entropy_bits", "make_plan",
    "VERDICT_ROLE", "proof_kind", "proof_sites", "residue_chain", "residue_role", "role_lengths",
    "slot_agreement", "verify_built", "word_order_canonical",
)

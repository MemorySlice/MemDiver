"""Order candidate verification by window variance and report an oracle verdict.

Generate candidates with the entropy and alignment filters. Test
those candidates in descending variance order. Report ``RECOVERED``
for a verified candidate in the default floor's set and
``FLOOR_WAS_TOO_HIGH`` for a verified candidate outside that set.
The default floor is the one brute force runs at: an explicit
``reduce_kwargs["min_variance"]`` when the caller set one, else the N-scaled
shipped default (``candidate_pipeline.default_floor_for_n``). It is reported
as ``brute_force_floor`` with ``brute_force_floor_source``.
The default set also includes its density filter.

The sweep stops at the first hit unless *max_hits* asks for more distinct
keys (``None``: every distinct key in the candidate set, still bounded by
*oracle_budget*). *known_keys* (keys another stage already verified) are skipped, so a
continued sweep only reports ADDITIONAL keys. With several hits the single
``verdict`` is ``FLOOR_WAS_TOO_HIGH`` when any hit lies outside the default
floor's set, else ``RECOVERED``; the scalar hit fields describe the hit that
decided it, and ``hits`` lists every hit with its own verdict.

A completed search with no hit can report ``ABSENT`` within the
recorded assumptions. An unmet search precondition or incomplete
coverage can make the result ``INCONCLUSIVE``.
"""
from __future__ import annotations

import logging
import math
from dataclasses import dataclass, field
from typing import Any, List, Optional, Sequence, Tuple

import numpy as np

from memdiver.engine import floor_policy
from memdiver.engine.brute_force import (
    DEFAULT_NEIGHBORHOOD_PAD,
    NEIGHBORHOOD_PAD as _BF_NEIGHBORHOOD_PAD,
)
from memdiver.engine.candidate_pipeline import (
    DEFAULT_ALIGNMENT,
    ORDER_OFFSET,
    resolve_min_variance,
)
# Re-exported so callers/tests keep importing ``_enumerate_candidates`` from
# here after the region->pairs helper moved into floor_policy (Phase 4).
from memdiver.engine.floor_policy import enumerate_candidates as _enumerate_candidates
from memdiver.engine.key_identity import canonical_key, copy_fields, link_copies
from memdiver.engine.oracle import OracleFn
from memdiver.engine.progress import ProgressEvent, ProgressFn, noop_progress, safe_emit
from memdiver.engine.screen_fallback import run_screen_fallback, strongest_first

logger = logging.getLogger("memdiver.engine.auto_floor")

# Population variance of a uniform byte over [0,255]: the ceiling a fresh
# full-entropy key byte approaches as N -> inf.  = (256**2 - 1)/12.
SIGMA_K2 = (256 ** 2 - 1) / 12.0  # 5461.25

# The former fixed default variance floor (== POINTER_MAX / tau_high). The
# shipped default now scales with N (``default_floor_for_n``), and the verdict
# compares against the floor brute force runs at; this constant remains the
# ``compute_phi0`` clamp ceiling and the fallback tier boundary for results
# built without a ``brute_force_floor``.
DEFAULT_FLOOR = 3000.0

VERDICT_RECOVERED = "RECOVERED"
VERDICT_FLOOR_TOO_HIGH = "FLOOR_WAS_TOO_HIGH"
VERDICT_ABSENT = "ABSENT"
VERDICT_INCONCLUSIVE = "INCONCLUSIVE"

EXIT_HIT = 0          # RECOVERED or FLOOR_WAS_TOO_HIGH
EXIT_ABSENT = 2
EXIT_INCONCLUSIVE = 3

#: Re-exported from the canonical home in ``engine.brute_force`` so the two
#: neighborhood slicers can never drift apart (this module used to carry a
#: verbatim ``NEIGHBORHOOD_PAD = 64`` duplicate). Kept as module-level names so
#: anything importing them from here keeps working.
NEIGHBORHOOD_PAD = _BF_NEIGHBORHOOD_PAD
_ORACLE_FALSE_ACCEPT = 2.0 ** -128


# ─────────────────────────────────────────────────────────────────────
# Result dataclasses
# ─────────────────────────────────────────────────────────────────────
@dataclass
class OracleHealth:
    negatives_ok: bool = True
    positive_ok: Optional[bool] = None
    deterministic: bool = True
    healthy: bool = True
    detail: str = ""

    def to_dict(self) -> dict:
        return {
            "negatives_ok": self.negatives_ok,
            "positive_ok": self.positive_ok,
            "deterministic": self.deterministic,
            "healthy": self.healthy,
            "detail": self.detail,
        }


@dataclass
class Phi0Result:
    phi0: float
    method: str
    v_lo: float = 0.0            # lower edge of the high-variance component
    lcb_deflation: float = 1.0   # (1 - z*CV(N)) factor applied
    detail: str = ""

    def to_dict(self) -> dict:
        return {
            "phi0": self.phi0, "method": self.method, "v_lo": self.v_lo,
            "lcb_deflation": self.lcb_deflation, "detail": self.detail,
        }


@dataclass
class FloorPoint:
    phi: float          # variance floor
    candidates: int     # candidate windows with window-variance >= phi
    hit: bool = False

    def to_dict(self) -> dict:
        return {"phi": self.phi, "candidates": self.candidates, "hit": self.hit}


@dataclass
class AutoFloorResult:
    """Report an oracle verdict and the variance floors investigated.

    A negative verdict applies to the search assumptions in this result.
    It does not establish that the capture contains no copy of the key.
    """
    verdict: str
    key_hex: Optional[str] = None
    offset: Optional[int] = None
    phi_star: Optional[float] = None
    phi0: Optional[float] = None
    coverage: Optional[float] = None
    correspondence: Optional[float] = None
    confidence: Optional[float] = None
    tried: int = 0
    maximal_candidates: int = 0
    neighborhood_start: int = 0
    neighborhood_variance: List[float] = field(default_factory=list)
    sweep: List[FloorPoint] = field(default_factory=list)
    oracle_health: Optional[OracleHealth] = None
    phi0_detail: Optional[Phi0Result] = None
    envelope: dict = field(default_factory=dict)
    inconclusive_reason: Optional[str] = None
    # Reachability assumptions a negative verdict is CONDITIONED on (B1): an
    # ABSENT/INCONCLUSIVE means "no key reachable UNDER THESE", never an
    # unconditional "no key resident".
    assumptions: List[str] = field(default_factory=list)
    #: Every verified hit of the sweep in discovery (descending-variance)
    #: order, each with its own ``verdict`` and ``hit_tier``. One entry for the
    #: default ``max_hits=1``, every verified key for ``max_hits=None``; empty
    #: for a negative verdict.
    hits: List[dict] = field(default_factory=list)
    #: Distinct keys the caller had already verified (skipped by the sweep).
    #: A negative verdict with ``known_keys > 0`` means "no ADDITIONAL key".
    known_keys: int = 0
    #: The floor brute force runs at (an explicit ``min_variance``, else the
    #: N-scaled default): the RECOVERED / FLOOR_WAS_TOO_HIGH split and the
    #: ``default`` tier compare against it. ``None`` when no sweep ran.
    brute_force_floor: Optional[float] = None
    #: ``"explicit"`` or ``"auto_n"`` (or ``"classes"``), see
    #: ``candidate_pipeline.resolve_min_variance``.
    brute_force_floor_source: Optional[str] = None
    #: ``MemoryBoundOracle.stats()`` (with its ``screen_fallback`` record) when
    #: the oracle is a memory-proof format oracle bound to the reference.
    memory_context: Optional[dict] = None

    @property
    def exit_code(self) -> int:
        if self.verdict in (VERDICT_RECOVERED, VERDICT_FLOOR_TOO_HIGH):
            return EXIT_HIT
        if self.verdict == VERDICT_ABSENT:
            return EXIT_ABSENT
        return EXIT_INCONCLUSIVE

    def to_dict(self) -> dict:
        return {
            "verdict": self.verdict,
            "key_hex": self.key_hex,
            "offset": self.offset,
            "phi_star": self.phi_star,
            "phi0": self.phi0,
            "coverage": self.coverage,
            "correspondence": self.correspondence,
            "confidence": self.confidence,
            "tried": self.tried,
            "maximal_candidates": self.maximal_candidates,
            "neighborhood_start": self.neighborhood_start,
            "neighborhood_variance": list(self.neighborhood_variance),
            "sweep": [p.to_dict() for p in self.sweep],
            "oracle_health": self.oracle_health.to_dict() if self.oracle_health else None,
            "phi0_detail": self.phi0_detail.to_dict() if self.phi0_detail else None,
            "envelope": dict(self.envelope),
            "inconclusive_reason": self.inconclusive_reason,
            "assumptions": list(self.assumptions),
            "hits": [dict(h) for h in self.hits],
            "known_keys": int(self.known_keys),
            "brute_force_floor": self.brute_force_floor,
            "brute_force_floor_source": self.brute_force_floor_source,
            "exit_code": self.exit_code,
            **({"memory_context": dict(self.memory_context)}
               if self.memory_context is not None else {}),
        }


def hit_tier(result: "AutoFloorResult") -> Optional[str]:
    """Map an escalation verdict to the floor tier its hit came from.

    ``None`` for any negative verdict (ABSENT / INCONCLUSIVE) so a
    conditional-absence claim never carries a fabricated tier. Keyed on
    ``phi_star`` thresholds (robust to the density-gate edge case where a
    ``phi_star >= default_floor`` window is excluded from the default_set):

        phi_star >= default_floor   -> "default"    (the shipped floor's band)
        phi0 <= phi_star < default  -> "phi0"       (data-driven floor band)
        phi_star < phi0             -> "below_phi0"

    ``default_floor`` is the result's ``brute_force_floor``; a result built
    without it falls back to :data:`DEFAULT_FLOOR`.
    """
    if result.verdict not in (VERDICT_RECOVERED, VERDICT_FLOOR_TOO_HIGH):
        return None
    return _tier(result.phi_star, result.phi0, result.brute_force_floor)


def _tier(phi: Optional[float], phi0: Optional[float],
          default_floor: Optional[float] = None) -> Optional[str]:
    """The floor band ``phi`` falls in (see :func:`hit_tier`)."""
    if phi is None:
        return None
    if phi >= (DEFAULT_FLOOR if default_floor is None else default_floor):
        return "default"
    if phi0 is not None and phi >= phi0:
        return "phi0"
    return "below_phi0"


def escalation_verdict(result: "AutoFloorResult") -> dict:
    """The canonical escalation payload: the verdict dict plus its hit tier.

    Single source of truth for the ``escalation`` envelope shape emitted by both
    the pipeline escalation stage and the n-sweep terminal-N fall-through.
    """
    return {**result.to_dict(), "hit_tier": hit_tier(result)}


# ─────────────────────────────────────────────────────────────────────
# Diagnostics
# ─────────────────────────────────────────────────────────────────────
def oracle_self_test(
    oracle: OracleFn,
    reference_data: bytes,
    *,
    key_size: int = 32,
    trials: int = 8,
    positive_control: Optional[bytes] = None,
) -> OracleHealth:
    """Gate a misconfigured oracle before trusting any no-hit result.

    Feeds random buffers (expect all-reject), checks determinism, and — if a
    caller-controlled known key is supplied — checks the accept path. An oracle
    that always-accepts, always-rejects a known key, or is nondeterministic is
    unhealthy: every downstream ABSENT would be meaningless.
    """
    health = OracleHealth()
    # Deterministic pseudo-random probes (no Math.random / os.urandom so the
    # self-test is reproducible across resume): derive from the reference bytes.
    seed = int.from_bytes((reference_data[:8] or b"\x00" * 8), "little") ^ 0x9E3779B97F4A7C15
    rng = np.random.default_rng(seed)
    negatives_ok = True
    for _ in range(max(1, trials)):
        buf = bytes(rng.integers(0, 256, size=key_size, dtype=np.uint8).tolist())
        try:
            if oracle(buf):  # a random 32-byte buffer must not verify
                negatives_ok = False
                break
        except Exception as exc:
            health.detail = f"oracle raised on random input: {exc}"
            health.negatives_ok = False
            health.healthy = False
            return health
    health.negatives_ok = negatives_ok

    # Determinism: same input twice → same answer.
    probe = bytes(rng.integers(0, 256, size=key_size, dtype=np.uint8).tolist())
    try:
        health.deterministic = bool(oracle(probe)) == bool(oracle(probe))
    except Exception:
        health.deterministic = False

    if positive_control is not None:
        try:
            health.positive_ok = bool(oracle(positive_control))
        except Exception as exc:
            health.positive_ok = False
            health.detail = f"oracle raised on positive control: {exc}"

    health.healthy = (
        health.negatives_ok
        and health.deterministic
        and (health.positive_ok is not False)
    )
    if not health.detail:
        if not health.negatives_ok:
            health.detail = "oracle accepts random input (always-True?)"
        elif not health.deterministic:
            health.detail = "oracle is nondeterministic"
        elif health.positive_ok is False:
            health.detail = "oracle rejects the known positive control (misconfigured?)"
    return health


def _reject_on_raise(oracle: OracleFn) -> OracleFn:
    """Wrap ``oracle`` so an exception reads as a rejection.

    That is exactly how the brute-force sweep treats a raising oracle (both
    its serial and parallel loops log and record ``ok = False``), so the
    pre-sweep self-test judges the oracle by the semantics it will run under.
    """
    def _guarded(candidate: bytes) -> bool:
        try:
            return bool(oracle(candidate))
        except Exception as exc:  # noqa: BLE001 - mirror the sweep's own guard
            logger.debug("oracle raised during the pre-sweep self-test: %s", exc)
            return False
    return _guarded


def sweep_oracle_self_test(
    oracle: OracleFn,
    reference_data: bytes,
    *,
    key_size: int = 32,
    trials: int = 8,
) -> OracleHealth:
    """Self-test an oracle before a brute-force sweep trusts any of its hits.

    Reuses :func:`oracle_self_test` (same deterministic probes, same cost:
    ``trials`` random negatives + 2 determinism probes) with the sweep's
    raise-means-reject semantics, so an oracle that raises on a wrong key —
    which the sweep has always tolerated — still passes. It catches an oracle
    that accepts random input (always-True) or answers nondeterministically;
    with no positive control it cannot catch an always-reject oracle.
    """
    return oracle_self_test(
        _reject_on_raise(oracle), reference_data, key_size=key_size, trials=trials,
    )


def oracle_inconclusive_result(health: OracleHealth) -> "AutoFloorResult":
    """The escalation verdict for an oracle that already failed its self-test.

    Identical in shape to the stage-0 early return of :func:`run_auto_floor`,
    so a caller holding a failed pre-sweep self-test can report the escalation
    verdict without calling the oracle again.
    """
    return AutoFloorResult(
        verdict=VERDICT_INCONCLUSIVE, inconclusive_reason="oracle",
        oracle_health=health,
    )


def _otsu_threshold(values: np.ndarray, bins: int = 256) -> float:
    """Otsu's between-class-variance threshold on a 1-D sample."""
    hist, edges = np.histogram(values, bins=bins)
    hist = hist.astype(np.float64)
    total = hist.sum()
    if total == 0:
        return float(edges[-1])
    p = hist / total
    centers = 0.5 * (edges[:-1] + edges[1:])
    omega = np.cumsum(p)
    mu = np.cumsum(p * centers)
    mu_t = mu[-1]
    denom = omega * (1.0 - omega)
    with np.errstate(divide="ignore", invalid="ignore"):
        sigma_b = (mu_t * omega - mu) ** 2 / denom
    sigma_b[~np.isfinite(sigma_b)] = -1.0
    return float(centers[int(np.argmax(sigma_b))])


def compute_phi0(
    variance: np.ndarray,
    *,
    method: str = "otsu",
    num_dumps: Optional[int] = None,
    z: float = 1.645,
    clamp: Tuple[float, float] = (0.0, DEFAULT_FLOOR),
) -> Phi0Result:
    """Data-driven recommended variance floor from the variance distribution.

    Fits Otsu's break on log-variance over the nonzero offsets to locate the
    boundary below the high-variance component, then deflates by the finite-N
    sampling error of the sample variance (CV(N) ≈ 0.894/sqrt(N)) so a truly
    diluted key byte still survives with ~1-alpha confidence.  On the gocryptfs
    consensus this lands near ~1500, reproducing the manual floor.
    """
    variance = np.asarray(variance, dtype=np.float64)
    nz = variance[variance > 0.0]
    if nz.size == 0:
        return Phi0Result(phi0=float(clamp[0]), method=method, detail="no nonzero variance")
    y = np.log(nz)
    # Otsu splits the log-variance into a low bulk and a high (crypto) tail; the
    # break is the ANTIMODE. The recommended floor is the LOWER EDGE of the high
    # component (5th percentile of values above the break), deflated by the
    # finite-N sampling error so a diluted key at that edge still survives.
    t_y = _otsu_threshold(y)
    break_v = float(math.exp(t_y))
    high = np.sort(nz[nz >= break_v])
    if high.size >= 20:
        # Isolate the crypto component: if there is a dominant spectral gap in
        # log-space above the antimode (bulk upper-edge -> crypto lower-edge),
        # cut there so the structural remnant just above the break is excluded.
        logh = np.log(high)
        gaps = np.diff(logh)
        if gaps.size:
            gi = int(np.argmax(gaps))
            med = float(np.median(gaps[gaps > 0])) if np.any(gaps > 0) else 0.0
            if med > 0 and gaps[gi] > 5.0 * med:
                high = high[gi + 1:]
        v_lo = float(np.percentile(high, 5)) if high.size else break_v
    else:
        v_lo = break_v
    deflation = 1.0
    if num_dumps and num_dumps > 1:
        cv = 0.894 / math.sqrt(num_dumps)
        deflation = max(0.1, 1.0 - z * cv)
    phi0 = v_lo * deflation
    phi0 = float(min(max(phi0, clamp[0]), clamp[1]))
    return Phi0Result(
        phi0=phi0, method=method, v_lo=v_lo, lcb_deflation=deflation,
        detail=(f"otsu(log-var) antimode exp={break_v:.1f}; high-component lower "
                f"edge (p5)={v_lo:.1f}; CV-deflated x{deflation:.3f}"),
    )


def _sigma_k2_interior(
    variance: np.ndarray, offsets: np.ndarray, sizes: np.ndarray,
    *, min_bytes: int = 50,
) -> Optional[float]:
    """P90 of interior (least-diluted) candidate byte variances, clamped to
    [0.5*ceiling, ceiling].  Interior bytes have p_i -> 1, so their variance
    approximates sigma_k^2.  Returns None when too few interior bytes exist.
    """
    var = np.asarray(variance, dtype=np.float64)
    vals: List[float] = []
    for off, size in zip(np.asarray(offsets).tolist(), np.asarray(sizes).tolist()):
        pad = max(0, int(size) // 4)
        seg = var[int(off) + pad:int(off) + int(size) - pad]
        vals.extend(seg[seg > 0].tolist())
    if len(vals) < min_bytes:
        return None
    return float(min(max(np.percentile(vals, 90), 0.5 * SIGMA_K2), SIGMA_K2))


def compute_phi_from_pmin(
    variance: np.ndarray,
    offsets: np.ndarray,
    sizes: np.ndarray,
    *,
    p_min: float = 0.35,
    num_dumps: Optional[int] = None,
    key_size: int = 32,
    k_presence: int = 5,
) -> Phi0Result:
    """Policy-parameterized floor ``phi = p_min * sigma_k^2`` (deterministic).

    Instead of fitting a valley in the variance marginal (unstable — the diluted
    key sits in the bulk, not a separable mode), the analyst picks a retention
    policy ``p_min`` ("retain keys whose per-run correspondence >= p_min") and
    the floor follows.  ``sigma_k^2`` is estimated from the least-diluted
    interior of candidate windows, else the uniform-byte ceiling ``SIGMA_K2``.

    This is a search-ordering RECOMMENDATION, not a correctness gate: under an
    exhaustive best-first oracle sweep it changes zero oracle calls; the oracle
    still arbitrates.  Reported so the analyst never has to guess a floor.
    """
    p_min = float(max(0.0, min(1.0, p_min)))
    n_needed = math.ceil(k_presence / p_min) if p_min > 0 else 0
    enough_n = num_dumps is not None and num_dumps >= n_needed
    sigma = _sigma_k2_interior(variance, offsets, sizes) if enough_n else None
    used_ceiling = sigma is None
    if sigma is None:
        sigma = float(SIGMA_K2)
    phi = float(p_min * sigma)
    detail = (
        f"phi = p_min*sigma_k2: p_min={p_min:.2f}, "
        f"sigma_k2_hat={sigma:.1f}{' (ceiling fallback)' if used_ceiling else ''} "
        f"(ceiling {SIGMA_K2:.1f}); need N>={n_needed} (have {num_dumps}); "
        f"phi={phi:.1f}. Search-ordering recommendation; oracle arbitrates."
    )
    return Phi0Result(phi0=phi, method="pmin", v_lo=sigma, lcb_deflation=1.0,
                      detail=detail)


def recall_lower_bound(successes: int, trials: int, alpha: float = 0.05) -> float:
    """Conservative LOWER bound on the filter-recall proportion (C3).

    ``successes`` known/synthetic keys survived the entropy+alignment gates out
    of ``trials``.  We report the (1-alpha) LOWER confidence bound, not the
    point estimate, so the ABSENT confidence can only ever be *lowered* vs the
    old hardcoded 0.95 — never inflated.  Clopper-Pearson (exact) when scipy is
    present, else the Wilson score lower bound (closed-form).
    """
    if trials <= 0:
        return 0.0
    successes = max(0, min(int(successes), int(trials)))
    if successes == 0:
        return 0.0
    try:
        from scipy.stats import beta  # exact Clopper-Pearson lower bound
        return float(beta.ppf(alpha / 2.0, successes, trials - successes + 1))
    except Exception:
        # Wilson score interval lower bound (no scipy dependency).
        from math import sqrt
        z = 1.959963984540054  # ~alpha=0.05 two-sided
        phat = successes / trials
        denom = 1.0 + z * z / trials
        centre = phat + z * z / (2 * trials)
        margin = z * sqrt((phat * (1 - phat) + z * z / (4 * trials)) / trials)
        return float(max(0.0, (centre - margin) / denom))


def absence_confidence(
    coverage: Optional[float],
    filter_recall: Optional[float],
) -> Optional[float]:
    """Absence confidence = coverage * filter_recall (both in [0,1]).

    Honest bound: you can only be as confident in absence as the fraction of
    the plausible region actually captured across all N runs (coverage) times
    the probability a resident key survives the entropy/alignment pre-filters
    (recall). ``filter_recall`` should be a LOWER bound (see
    :func:`recall_lower_bound`), so this confidence is conservative — it can
    only be lowered, never inflated. Returns None when coverage is unknown.
    """
    if coverage is None:
        return None
    r = 1.0 if filter_recall is None else float(filter_recall)
    return float(max(0.0, min(1.0, coverage)) * max(0.0, min(1.0, r)))


# ─────────────────────────────────────────────────────────────────────
# Core: maximal candidate set + best-first oracle sweep
# ─────────────────────────────────────────────────────────────────────
def _maximal_candidates(
    variance: np.ndarray,
    reference_data: bytes,
    num_dumps: int,
    reduce_kwargs: dict,
    key_sizes: Sequence[int],
    stride: int,
    default_floor: float,
    regions_sink: Optional[List[Any]] = None,
) -> Tuple[np.ndarray, np.ndarray, np.ndarray, floor_policy.PairMembership]:
    """Return (offsets, sizes, window_variance, default_set).

    A *regions_sink* list receives the maximal set's regions (with their rank
    ``score``), which order the screen fallback.

    A thin composition over :func:`floor_policy.enumerate_maximal` (the single
    shared enumeration core). The maximal set is entropy+alignment only
    (variance floor disabled), i.e. every candidate the oracle could ever be
    asked about; window_variance is the mean per-byte variance over each window
    (used only to RANK). ``default_set`` is the (offset,size) membership set
    (a :class:`floor_policy.PairMembership`, set-equivalent for ``in``) the
    brute-force floor (search-reduce at ``default_floor``: the explicit floor,
    else the N-scaled default, incl. its density gate) would test — used to decide RECOVERED vs
    FLOOR_WAS_TOO_HIGH. Kept as a SECOND enumeration at ``default_floor`` for
    bit-exact parity with the default's nonlinear density gate (a
    wvar>=default_floor threshold would drift the verdict label at
    density-gated region edges). A zero default floor IS the maximal set, so
    that pass is skipped.

    Already reconciled / minimal: the second pass runs in cheap mode
    (``compute_wvar=False``, no window-variance cumsum). The density gate keys
    off the per-byte ``variance >= min_variance`` mask, so its variance mask,
    alignment/density filter and region extraction MUST re-run at the default
    floor regardless -- they cannot be recovered from the min_variance=0.0 output. The
    only cost the two passes share is enumeration over the in-memory variance
    array, not I/O -- and the min_variance-independent entropy profile is now
    computed ONCE and reused by the second pass via ``entropy_cache``.
    """
    # ONE entropy profile for BOTH passes: it is a pure function of
    # reference_data + entropy_window + alignment, none of which change with
    # min_variance, so the default-floor pass reuses the phi=0 pass's profile.
    # Purely a cost saving -- the reduced region sets stay byte-identical.
    shared_kwargs = {**reduce_kwargs, "entropy_cache": {}}
    offsets, sizes, wvar = floor_policy.enumerate_maximal(
        variance, reference_data, num_dumps, shared_kwargs, key_sizes, stride,
        min_variance=0.0, regions_sink=regions_sink)
    if default_floor <= 0.0:
        return offsets, sizes, wvar, floor_policy.PairMembership(offsets, sizes)
    d_off, d_sz, _ = floor_policy.enumerate_maximal(
        variance, reference_data, num_dumps, shared_kwargs, key_sizes, stride,
        min_variance=default_floor, compute_wvar=False)
    # PairMembership, not set(zip(...)): identical ``(off, size) in ...``
    # answers (lossless integer encoding + searchsorted, nothing hashed or
    # bounded) at ~1/16 the memory -- the tuple set cost ~90 MB at the 700k
    # candidates a stride-1 sweep reaches. See tools/bench_auto_floor_memory.py.
    default_set = floor_policy.PairMembership(d_off, d_sz)
    return offsets, sizes, wvar, default_set


def _absence_assumptions(*, stride: int, coverage: Optional[float],
                         entropy_threshold: float) -> List[str]:
    """The reachability preconditions any negative verdict is CONDITIONED on.

    Stated explicitly so an ABSENT is never read as an unconditional "no key
    resident" — the failure modes it cannot see (secret-sharing, off-grid
    headers, derive-on-use, uncaptured regions) are named here.
    """
    cov = "unverified" if coverage is None else f"{coverage:.3f}"
    assumptions = [
        "target process resident in all N captures",
        "key stored contiguously (not secret-shared / boolean-masked)",
        "key materialized in memory (not derived-on-use / wiped before capture)",
    ]
    # At stride=1 every offset inside the maximal set was enumerated, so there is
    # no grid to miss the key: stating the caveat anyway would pad the strongest
    # verdict this tool emits with a non-caveat and dilute the real ones.
    if stride > 1:
        assumptions.append(
            f"key aligned to the stride={stride} grid (off-grid keys, e.g. behind "
            f"object headers, are not enumerated)")
    assumptions += [
        f"key window passes entropy>= {entropy_threshold} + alignment/density gates",
        f"key lies within captured coverage (C_intersection={cov})",
        "offset correspondence established across captures",
    ]
    return assumptions


def _sweep_curve(wvar: np.ndarray, phi0: float, hit_phi: Optional[float],
                 default_floor: float, steps: int = 20) -> List[FloorPoint]:
    """Candidate-count-vs-floor curve C(phi) for the report (monotone)."""
    if wvar.size == 0:
        return []
    lo, hi = 0.0, float(max(default_floor, wvar.max()))
    grid = sorted({round(float(x), 3) for x in np.linspace(hi, lo, steps)}
                  | {float(default_floor), float(phi0)}, reverse=True)
    pts = []
    for phi in grid:
        c = int((wvar >= phi).sum())
        pts.append(FloorPoint(phi=float(phi), candidates=c,
                              hit=bool(hit_phi is not None and hit_phi >= phi)))
    return pts


def _hit_record(idx: int, offsets: np.ndarray, sizes: np.ndarray, wvar: np.ndarray,
                variance: np.ndarray, reference_data: bytes,
                default_set: floor_policy.PairMembership, phi0: Optional[float],
                default_floor: float, pad: int) -> dict:
    """One verified sweep hit: location, key bytes, per-hit verdict and tier."""
    off = int(offsets[idx]); size = int(sizes[idx])
    phi_star = float(wvar[idx])
    start = max(0, off - pad)
    end = min(variance.size, off + size + pad)
    return {
        "offset": off, "length": size,
        "key_hex": reference_data[off:off + size].hex(),
        "phi_star": phi_star,
        "verdict": (VERDICT_RECOVERED if (off, size) in default_set
                    else VERDICT_FLOOR_TOO_HIGH),
        "hit_tier": _tier(phi_star, phi0, default_floor),
        "neighborhood_start": start,
        "neighborhood_variance": variance[start:end].astype(np.float32).tolist(),
    }


def _mark_copies(hits: List[dict], oracle: OracleFn) -> List[dict]:
    """Mark the hits holding a stored copy of their key (``engine.key_identity``)."""
    for hit in hits:
        window = bytes.fromhex(hit["key_hex"])
        hit.update(copy_fields(window, canonical_key(oracle, window)))
    link_copies(hits)
    return hits


def _adds_hit(oracle: OracleFn, window: bytes, known_ids: set, new_ids: set) -> bool:
    """A verified window is a hit unless it holds a copy of an already-known key."""
    identity = canonical_key(oracle, window)
    if identity in known_ids:
        return False
    new_ids.add(identity)
    return True


def _region_scores_of(windows: np.ndarray, regions: Sequence[Any]) -> np.ndarray:
    """The rank ``score`` of the region each window offset lies in (0 outside any)."""
    if not regions or windows.size == 0:
        return np.zeros(windows.size, dtype=np.float64)
    ordered = sorted(regions, key=lambda r: int(r.offset))
    starts = np.array([int(r.offset) for r in ordered], dtype=np.int64)
    ends = np.array([int(r.offset) + int(r.length) for r in ordered], dtype=np.int64)
    scores = np.array([float(r.score) for r in ordered], dtype=np.float64)
    at = np.searchsorted(starts, windows, side="right") - 1
    inside = (at >= 0) & (windows < ends[np.clip(at, 0, None)])
    return np.where(inside, scores[np.clip(at, 0, None)], 0.0)


def _strongest_screened(screened: List[int], offsets: np.ndarray, wvar: np.ndarray,
                        regions: Sequence[Any]) -> List[int]:
    """*screened* candidate indices strongest first.

    Region score first, then (inside one region) window variance, then offset.
    """
    picked = np.asarray(screened, dtype=np.int64)
    windows = offsets[picked]
    strengths = wvar[picked].tolist() if wvar.size else None
    order = strongest_first(_region_scores_of(windows, regions).tolist(), windows.tolist(),
                            strengths)
    return [screened[i] for i in order]


def _screen_fallback(oracle: OracleFn, screened: List[int], offsets: np.ndarray,
                     sizes: np.ndarray, reference_data: bytes, known_ids: set,
                     new_ids: set, *, expected_keys: Optional[int],
                     budget: Optional[int], stop_at_first: bool,
                     regions: Sequence[Any] = (),
                     wvar: Optional[np.ndarray] = None) -> Tuple[List[int], bool]:
    """Re-test the screen-dropped windows unscreened, strongest region first.

    Returns the new hits and whether the budget cut the re-test short.
    """
    if not callable(getattr(oracle, "fallback_rejects", None)):
        return [], False
    screened = _strongest_screened(
        screened, offsets, np.empty(0) if wvar is None else wvar, regions)

    def window(idx: int) -> bytes:
        off = int(offsets[idx])
        return reference_data[off:off + int(sizes[idx])]

    proven, record = run_screen_fallback(
        (i for i in screened if oracle.fallback_rejects([window(i)])[0]),  # type: ignore[attr-defined]
        window, oracle, known_keys=known_ids | new_ids, expected_keys=expected_keys,
        budget=budget, stop_at_first=stop_at_first)
    hits = [i for i in proven if _adds_hit(oracle, window(i), known_ids, new_ids)]
    return hits, record.truncated


def run_auto_floor(
    variance: np.ndarray,
    reference_data: bytes,
    num_dumps: int,
    oracle: OracleFn,
    *,
    reduce_kwargs: Optional[dict] = None,
    key_sizes: Sequence[int] = (32,),
    stride: int = 1,
    coverage: Optional[float] = None,
    correspondence: Optional[float] = None,
    filter_recall: Optional[float] = None,
    min_coverage: float = 0.80,
    positive_control: Optional[bytes] = None,
    phi0_method: str = "pmin",
    p_min: float = 0.35,
    exhaustive_absent: bool = True,
    self_test_trials: int = 8,
    oracle_budget: Optional[int] = None,
    alignment_quality: Optional[float] = None,
    min_alignment: float = 0.5,
    managed_region: bool = False,
    neighborhood_pad: int = DEFAULT_NEIGHBORHOOD_PAD,
    known_keys: Sequence[bytes] = (),
    max_hits: Optional[int] = 1,
    expected_keys: Optional[int] = None,
    progress_callback: ProgressFn = noop_progress,
) -> AutoFloorResult:
    """Automated oracle-arbitrated floor selection → single verdict.

    coverage/correspondence/filter_recall are optional diagnostics; when
    ``coverage`` is None the ABSENT verdict is reported as unqualified (the
    caller could not verify what was captured).

    A no-hit is only ABSENT when the maximal set was FULLY swept under
    established preconditions; otherwise it degrades to INCONCLUSIVE (B1):
      - ``oracle_budget`` exhausted before the sweep completes → reason ``cost``
        (never a false ABSENT for expensive/one-shot oracles);
      - ``alignment_quality < min_alignment`` → reason ``alignment`` (offsets
        not reliably comparable across captures);
      - ``managed_region`` (moving-GC / off-grid object headers) → reason
        ``regime`` (the stride grid may not have enumerated the key).
    Byte-identical candidate windows are de-duplicated before the oracle sees
    them (B3): identical bytes give identical results, so testing once is free.

    ``neighborhood_pad`` (default :data:`DEFAULT_NEIGHBORHOOD_PAD`, imported
    from ``engine.brute_force``) is the per-side context width attached to a
    recovered hit; it reaches every emitted vol3/YARA artifact, so its default
    is pinned rather than nudged.

    ``known_keys`` are key bytes already verified elsewhere (the pipeline's
    brute-force hits): the sweep treats them as seen, so it never re-tests or
    re-reports them. ``max_hits`` is how many NEW distinct keys to collect
    before stopping (default 1, the historical first-hit sweep); ``None``
    collects every distinct key the sweep verifies, so the whole candidate set
    is tested (``oracle_budget`` still caps the oracle calls).

    ``known_keys`` are key IDENTITIES (``engine.key_identity``): a verified
    window whose identity is known (a stored copy of a known key) is not an
    additional key. A memory-proof oracle's screen is a locator, so when the
    sweep ends with fewer distinct keys (known + new) than ``expected_keys``
    (none, when unset) the windows a non-exact screen dropped are re-tested
    unscreened (``engine.screen_fallback``) within what is left of
    ``oracle_budget`` (its default cap when unset); a fallback cut short by
    that budget leaves a no-hit INCONCLUSIVE (``cost``), never ABSENT.
    """
    if max_hits is not None and int(max_hits) < 1:
        raise ValueError(f"max_hits must be >= 1 or None, got {max_hits}")
    variance = np.asarray(variance, dtype=np.float64)
    reduce_kwargs = dict(reduce_kwargs or {})

    # ---- Stage 0: diagnostics (fail fast) ----
    health = oracle_self_test(
        oracle, reference_data, key_size=int(key_sizes[0]),
        trials=self_test_trials, positive_control=positive_control,
    )
    # Oracle calls the self-test consumed (B4): `trials` negatives + 2
    # determinism probes + one optional positive control.
    self_test_cost = max(1, self_test_trials) + 2 + (1 if positive_control else 0)
    if not health.healthy:
        result = oracle_inconclusive_result(health)
        result.coverage, result.correspondence = coverage, correspondence
        return result
    if coverage is not None and coverage < min_coverage:
        return AutoFloorResult(
            verdict=VERDICT_INCONCLUSIVE, inconclusive_reason="coverage",
            oracle_health=health, coverage=coverage, correspondence=correspondence,
        )

    # ---- Stage 2: maximal set (phi=0) — computed before phi0 so the ----
    # data-driven floor is fit on the CANDIDATE window variances (the
    # high-entropy regions where keys live), not the low-variance background
    # glut that would mass-bias Otsu.
    # The floor brute force ran at: the caller's explicit min_variance, else
    # the N-scaled default. ``order`` is deliberately NOT applied (a variance
    # order zeroes reduce's floor; the verdict must not depend on order).
    default_floor, floor_source = resolve_min_variance(
        reduce_kwargs.get("min_variance"), num_dumps=num_dumps,
        classes=reduce_kwargs.get("classes"), order=ORDER_OFFSET)
    maximal_regions: List[Any] = []
    offsets, sizes, wvar, default_set = _maximal_candidates(
        variance, reference_data, num_dumps, reduce_kwargs, key_sizes, stride,
        default_floor, regions_sink=maximal_regions,
    )
    maximal = int(offsets.size)

    # ---- Stage 1 (reported): recommended floor phi0 ----
    # Default 'pmin' = deterministic policy floor phi = p_min*sigma_k^2; 'otsu'
    # keeps the legacy data-driven valley fit for comparison/back-compat.
    if phi0_method == "pmin":
        phi0_res = compute_phi_from_pmin(
            variance, offsets, sizes, p_min=p_min,
            num_dumps=num_dumps, key_size=int(key_sizes[0]))
    else:
        phi0_sample = wvar[wvar > 0] if wvar.size else variance[variance > 0]
        phi0_res = compute_phi0(phi0_sample, method=phi0_method, num_dumps=num_dumps)
    safe_emit(progress_callback, ProgressEvent(
        stage="auto_floor:maximal", pct=0.0, msg=f"maximal candidates={maximal}",
        extra={"maximal_candidates": maximal}))

    order = np.argsort(-wvar, kind="stable")  # descending window variance
    budget_left = (None if oracle_budget is None
                   else max(0, int(oracle_budget) - self_test_cost))
    # B3: skip byte-identical windows. Seeded with the already-verified keys so
    # a continued sweep reports only ADDITIONAL distinct keys.
    seen: set = {bytes(k) for k in known_keys}
    known_ids = set(seen)
    known_count = len(seen)
    new_ids: set = set()       # identities of the keys this sweep added
    tried = 0                  # actual oracle calls in the sweep
    found: List[int] = []      # candidate indices the oracle accepted
    screened: List[int] = []   # candidate indices the oracle's screen dropped
    truncated = False          # B4: budget ran out before the set was exhausted
    for rank, idx in enumerate(order):
        off = int(offsets[idx]); size = int(sizes[idx])
        win = reference_data[off:off + size]
        if win in seen:
            continue           # duplicate content → same oracle answer
        seen.add(win)
        if budget_left is not None and budget_left <= 0:
            truncated = True
            break
        tried += 1
        if budget_left is not None:
            budget_left -= 1
        try:
            ok = bool(oracle(win))
        except Exception as exc:
            logger.debug("oracle raised at 0x%x: %s", off, exc)
            ok = False
        if not ok and getattr(oracle, "last_admitted", True) is False:
            screened.append(int(idx))
        if ok and _adds_hit(oracle, win, known_ids, new_ids):
            found.append(int(idx))
            if max_hits is not None and len(new_ids) >= int(max_hits):
                break
        if tried % 4096 == 0:
            safe_emit(progress_callback, ProgressEvent(
                stage="auto_floor:sweep", pct=tried / max(1, maximal),
                msg=f"tried={tried}/{maximal}", extra={"tried": tried}))
        if not exhaustive_absent and tried >= maximal:
            break

    if not truncated and (max_hits is None or len(new_ids) < int(max_hits)):
        extra, fallback_truncated = _screen_fallback(
            oracle, screened, offsets, sizes, reference_data, known_ids, new_ids,
            expected_keys=expected_keys, budget=budget_left,
            stop_at_first=max_hits is not None, regions=maximal_regions, wvar=wvar)
        found += extra
        truncated = fallback_truncated and not found
    memory_context = oracle.stats() if callable(getattr(oracle, "stats", None)) else None

    envelope = {
        "entropy_threshold": reduce_kwargs.get("entropy_threshold", 4.5),
        # Fall back to reduce_search_space's OWN default, not ``stride``: the
        # old ``stride`` fallback only coincided while both defaulted to 8.
        # With --stride now defaulting to 1, it recorded "alignment: 1" for a
        # run that in fact filtered on 8 (reduce_kwargs legitimately omits
        # "alignment" on the MCP and pipeline paths, which pass no overrides).
        "alignment": reduce_kwargs.get("alignment", DEFAULT_ALIGNMENT),
        "phi_min": 0.0, "stride": stride, "key_sizes": list(key_sizes),
    }

    if found:
        hits = _mark_copies([_hit_record(i, offsets, sizes, wvar, variance, reference_data,
                                         default_set, phi0_res.phi0, default_floor,
                                         neighborhood_pad)
                             for i in found], oracle)
        # RECOVERED iff the brute-force floor (with its density gate) would
        # itself have tested every hit; else the default MISSED at least one
        # key and only the lowered/oracle-arbitrated search found it
        # (footnote-2). The scalar fields describe the deciding hit.
        primary = next((h for h in hits if h["verdict"] == VERDICT_FLOOR_TOO_HIGH),
                       hits[0])
        return AutoFloorResult(
            verdict=primary["verdict"], key_hex=primary["key_hex"],
            offset=primary["offset"], phi_star=primary["phi_star"],
            phi0=phi0_res.phi0,
            coverage=coverage, correspondence=correspondence,
            tried=tried, maximal_candidates=maximal,
            neighborhood_start=primary["neighborhood_start"],
            neighborhood_variance=list(primary["neighborhood_variance"]),
            sweep=_sweep_curve(wvar, phi0_res.phi0, primary["phi_star"],
                               default_floor),
            oracle_health=health, phi0_detail=phi0_res, envelope=envelope,
            hits=hits, known_keys=known_count, brute_force_floor=default_floor,
            brute_force_floor_source=floor_source, memory_context=memory_context,
        )

    # ---- Stage 3: no hit — the reachability assumptions a negative rests on ----
    assumptions = _absence_assumptions(
        stride=stride, coverage=coverage,
        entropy_threshold=reduce_kwargs.get("entropy_threshold", 4.5),
    )
    common = dict(
        phi0=phi0_res.phi0, coverage=coverage, correspondence=correspondence,
        tried=tried, maximal_candidates=maximal,
        sweep=_sweep_curve(wvar, phi0_res.phi0, None, default_floor),
        oracle_health=health, phi0_detail=phi0_res, envelope=envelope,
        assumptions=assumptions, known_keys=known_count,
        brute_force_floor=default_floor, brute_force_floor_source=floor_source,
        memory_context=memory_context,
    )
    # B1/B2/B4 forbidden gates: a no-hit is ABSENT only when the maximal set was
    # FULLY swept under established preconditions; else it is INCONCLUSIVE.
    reason = None
    if truncated:
        reason = "cost"            # budget exhausted before exhausting the set
    elif alignment_quality is not None and alignment_quality < min_alignment:
        reason = "alignment"       # offsets not reliably comparable
    elif managed_region:
        reason = "regime"          # off-grid header / moving-GC risk
    if reason is not None:
        return AutoFloorResult(verdict=VERDICT_INCONCLUSIVE,
                               inconclusive_reason=reason, **common)

    # ---- Absence: oracle rejected the ENTIRE maximal set, preconditions met ----
    conf = absence_confidence(coverage, filter_recall)
    return AutoFloorResult(verdict=VERDICT_ABSENT, confidence=conf, **common)

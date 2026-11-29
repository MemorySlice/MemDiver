"""Reduce an aligned comparison to regions for verification.

Filter a byte comparison by variance, alignment, entropy, and heap roles
when available. Report the score components with every region so a reader
can inspect why it ranks where it does.
"""

from __future__ import annotations

import logging
import math
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Sequence, Tuple

import numpy as np

from memdiver.core.entropy import (
    compute_entropy_profile,
    shannon_entropy,
    window_entropies,
)
from memdiver.core.variance import (
    ByteClass,
    VarianceThresholds,
    class_mask,
    classify_variance,
    find_contiguous_runs,
    normalize_byte_classes,
)
from memdiver.engine.progress import (
    ProgressEvent,
    ProgressFn,
    noop_progress,
    safe_emit,
)

if TYPE_CHECKING:  # runtime import would pull the heap layer into every reduce
    from memdiver.engine.consensus_heap import HeapChunkIndex, HeapRoleRuns

logger = logging.getLogger("memdiver.engine.candidate_pipeline")

MIN_N_FOR_VARIANCE = 3

# The historical fixed raw-variance floor. It is no longer the default (the
# default now scales with N, see ``default_floor_for_n``); it is kept as a named
# constant for callers that pin the old cut. Its value is exactly
# ``core.variance.POINTER_MAX``, the KEY_CANDIDATE lower bound.
DEFAULT_MIN_VARIANCE = 3000.0


# Default scan step of the block-density gate (``_aligned_mask``): the stride
# at which candidate blocks are tested for density, NOT the candidate
# enumeration grid (that is ``--stride``, see engine/candidate_grid.py). A byte
# is never discarded merely for being unaligned to it. Exported so any surface
# that reports the reduce envelope names the same number reduce actually ran
# with, instead of guessing a coincidental default.
DEFAULT_ALIGNMENT = 8


#: The two orderings :func:`reduce_search_space` can return its region list in.
ORDER_OFFSET = "offset"
ORDER_RANK = "rank"
ORDER_VARIANCE = "variance"
ORDERS = (ORDER_OFFSET, ORDER_RANK, ORDER_VARIANCE)
#: The order every user-facing surface (web UI, REST, MCP, CLI and the app
#: producers) defaults to: the shipped floor stays in force and the strongest
#: candidates are listed (and brute-forced) first. :func:`reduce_search_space`
#: itself keeps ``offset`` as its engine default because the floor-policy
#: enumerations it serves rely on an offset-ordered listing.
DEFAULT_CANDIDATE_ORDER = ORDER_RANK

#: Whether a floor-free escalation runs by default after a miss: the pipeline
#: run (no key, or fewer than ``expected_keys``) and the standalone n-sweep (no
#: checkpoint hit). Re-exported as ``app.vocabulary.DEFAULT_ESCALATE``; every
#: surface keeps an explicit way to turn it off.
DEFAULT_ESCALATE = True

#: The default variance floor as a function of the dump count N, as
#: ``(N, floor)`` points interpolated linearly and clamped at both ends.
#: search-reduce keeps a window only if every byte passes the floor, and the
#: lowest per-byte variance of a proven key grows with N, not with the
#: allocator. Measured minima of proven keys (ptmalloc2 TLS, golang
#: gocryptfs): N<=5 ~1-340, N=10 ~708-1171, N=20 ~1998-2431, N=30 ~2775,
#: N=40 ~2115, N=50 ~3185. Each point sits below the measured minimum for its
#: N; the old fixed 3000 missed proven keys below N~50. The N=40 point holds
#: the floor at 2000: interpolating 30->50 gave 2250 there and missed the
#: gocryptfs N=40 key whose weakest byte varies by 2115.
DEFAULT_FLOOR_BY_N: Tuple[Tuple[int, float], ...] = (
    (5, 0.0), (10, 500.0), (20, 1500.0), (30, 2000.0), (40, 2000.0), (50, 2500.0),
)

#: Where the floor :func:`reduce_search_space` applied came from.
FLOOR_SOURCE_EXPLICIT = "explicit"   # the caller passed ``min_variance``
FLOOR_SOURCE_AUTO_N = "auto_n"       # derived from N by default_floor_for_n
FLOOR_SOURCE_CLASSES = "classes"     # no floor because classes were named
FLOOR_SOURCE_ORDER = "order"         # ``order="variance"`` forces the floor to 0
FLOOR_SOURCES = (FLOOR_SOURCE_EXPLICIT, FLOOR_SOURCE_AUTO_N,
                 FLOOR_SOURCE_CLASSES, FLOOR_SOURCE_ORDER)


def default_floor_for_n(num_dumps: int) -> float:
    """Return the default variance floor for *num_dumps* dumps.

    Interpolates :data:`DEFAULT_FLOOR_BY_N` linearly: N<=5 gives 0, N=30 to
    N=40 give 2000, N=45 gives 2250, and N>=50 gives 2500.
    """
    points_n = [n for n, _ in DEFAULT_FLOOR_BY_N]
    points_floor = [floor for _, floor in DEFAULT_FLOOR_BY_N]
    return float(np.interp(float(num_dumps), points_n, points_floor))


def resolve_min_variance(
    min_variance: Optional[float],
    *,
    num_dumps: int,
    classes: Optional[Sequence[Any]] = None,
    order: str = ORDER_OFFSET,
) -> Tuple[float, str]:
    """Return ``(floor, source)`` for a requested *min_variance*.

    ``order="variance"`` forces 0. An explicit number wins otherwise. With no
    number, naming *classes* gives 0 (the class query is the cut) and naming
    none derives the floor from *num_dumps*.
    """
    if order == ORDER_VARIANCE:
        return 0.0, FLOOR_SOURCE_ORDER
    if min_variance is not None:
        return float(min_variance), FLOOR_SOURCE_EXPLICIT
    if classes:
        return 0.0, FLOOR_SOURCE_CLASSES
    return default_floor_for_n(num_dumps), FLOOR_SOURCE_AUTO_N


#: What :func:`reduce_search_space` does with consensus heap roles; see
#: :mod:`memdiver.engine.candidate_heap`. Without heap runs every policy is
#: ``"off"``.
HEAP_POLICY_OFF = "off"
HEAP_POLICY_ANNOTATE = "annotate"
HEAP_POLICY_MASK = "mask"
HEAP_POLICY_USER_DATA = "user_data"
HEAP_POLICIES = (HEAP_POLICY_OFF, HEAP_POLICY_ANNOTATE, HEAP_POLICY_MASK,
                 HEAP_POLICY_USER_DATA)

#: ``entropy_from`` values: whose bytes the entropy gate and score read.
#: ``"first"`` (default) = ``reference_data`` alone, the historical behaviour;
#: ``"all"`` = every member's bytes (``member_data``): the gate keeps a window
#: when ANY member's copy is high-entropy (max), the score uses the members'
#: mean region entropy, so a rank no longer depends on which dump is first.
ENTROPY_FROM_FIRST = "first"
ENTROPY_FROM_ALL = "all"
ENTROPY_FROM_CHOICES = (ENTROPY_FROM_FIRST, ENTROPY_FROM_ALL)

#: Key-likeness weight of each ByteClass, indexed by its integer code. Evenly
#: spaced over [0, 1] so a region's composition mean is a plain average: an
#: INVARIANT byte contributes nothing, a KEY_CANDIDATE byte contributes fully.
CLASS_WEIGHTS = (0.0, 1.0 / 3.0, 2.0 / 3.0, 1.0)

#: Variance of a uniformly-distributed byte, (256**2 - 1) / 12 = 5461.25. Key
#: material is indistinguishable from uniform random, so this — not the
#: arithmetic maximum 255**2 / 4 a two-valued byte reaches — is where the
#: variance sub-score saturates. A byte that only ever flips between 0x00 and
#: 0xff has three times this variance and is LESS key-like, not more.
UNIFORM_BYTE_VARIANCE = (256.0 ** 2 - 1.0) / 12.0

#: Plateau of byte lengths that plausibly hold key material — AES-128 at the
#: bottom, a TLS 1.2 48-byte master secret in the middle, a 512-bit key at the
#: top. Inside it the length sub-score is 1.0; below it it falls off linearly,
#: above it logarithmically (never to zero: a long run may still hold a key).
KEY_LENGTH_MIN = 16
KEY_LENGTH_MAX = 64

#: Weight of each :class:`CandidateScore` sub-score in the total. They sum to
#: 1.0, so ``CandidateRegion.score`` is itself in [0, 1]. The order of
#: importance is the differential workflow's own: what the classifier said
#: about the bytes first, then how hard they varied across dumps, then how
#: random they look, then whether they are the size of a key.
SCORE_WEIGHTS = {
    "byte_class": 0.30,
    "variance": 0.25,
    "entropy": 0.25,
    "length": 0.20,
}


@dataclass
class CandidateScore:
    """The four normalized sub-scores behind :attr:`CandidateRegion.score`.

    Each is in [0, 1] and each answers one question about the region:

    * ``byte_class`` — what the variance classifier made of its bytes, blended
      across the region's whole composition (:func:`_class_subscore`).
    * ``variance`` — how close its mean cross-dump variance comes to that of a
      uniformly random byte (:data:`UNIFORM_BYTE_VARIANCE`).
    * ``entropy`` — its own byte entropy against the most a region of that
      length could reach.
    * ``length`` — how plausible its length is for key material.

    :attr:`total` is ``sum(SCORE_WEIGHTS[k] * component[k])`` and nothing else,
    so a reader holding the row plus :data:`SCORE_WEIGHTS` (reported alongside
    it in ``ReductionResult.thresholds['score_weights']``) can recompute any
    rank by hand rather than taking a bare float on trust.
    """

    byte_class: float = 0.0
    variance: float = 0.0
    entropy: float = 0.0
    length: float = 0.0
    # Additive heap adjustment, set only under ``heap_policy="mask"``
    # (:func:`memdiver.engine.candidate_heap.heap_score_adjustment`). ``None``
    # means "not applied": it then neither enters :attr:`total` nor appears
    # in :meth:`to_dict`, so every other policy is byte-identical to before.
    heap: Optional[float] = None

    @property
    def total(self) -> float:
        weighted = float(sum(SCORE_WEIGHTS[name] * float(getattr(self, name))
                             for name in SCORE_WEIGHTS))
        return weighted if self.heap is None else weighted + float(self.heap)

    def to_dict(self) -> dict:
        out = {name: float(getattr(self, name)) for name in SCORE_WEIGHTS}
        if self.heap is not None:
            out["heap"] = float(self.heap)
        return out


@dataclass
class CandidateRegion:
    offset: int
    length: int
    mean_entropy: float
    mean_variance: float
    # Shannon entropy of the region's OWN bytes, in bits/byte. Deliberately
    # distinct from ``mean_entropy``, which averages fixed-width sliding
    # windows whose tails reach past the region: a 48-byte key sitting in
    # otherwise-zeroed heap reads low there and near-maximal here. Kept as a
    # raw value beside the normalized ``score_components.entropy`` it feeds.
    region_entropy: float = 0.0
    # Per-ByteClass byte counts inside the region, keyed by lower-cased class
    # name. Empty in the entropy-only fallback, where the pipeline has already
    # declared the variance unusable and refuses to classify against it.
    class_counts: Dict[str, int] = field(default_factory=dict)
    score: float = 0.0
    score_components: CandidateScore = field(default_factory=CandidateScore)
    # 1-based position in the selected ranking, ties broken by offset.
    rank: int = 0
    # Heap context (``heap_policy`` "annotate"/"mask" with heap runs):
    # ``{role_counts, chunk, residual, agreement}``, see
    # :func:`memdiver.engine.candidate_heap.region_heap_annotation`. ``None``
    # otherwise, and then absent from :meth:`to_dict`.
    heap: Optional[Dict[str, Any]] = None
    # Pointer-propagated object rows the region overlaps (``object_rows``
    # given): ``[{path, depth, state, extent_source, object_offset, overlap}]``,
    # see :class:`memdiver.engine.consensus_propagation.ObjectRowIndex`.
    # ``None`` otherwise, and then absent from :meth:`to_dict`.
    propagation: Optional[List[Dict[str, Any]]] = None

    def to_dict(self) -> dict:
        out = {
            "offset": int(self.offset),
            "length": int(self.length),
            "mean_entropy": float(self.mean_entropy),
            "mean_variance": float(self.mean_variance),
            "region_entropy": float(self.region_entropy),
            "class_counts": dict(self.class_counts),
            "rank": int(self.rank),
            "score": float(self.score),
            "score_components": self.score_components.to_dict(),
        }
        if self.heap is not None:
            out["heap"] = self.heap
        if self.propagation is not None:
            out["propagation"] = self.propagation
        return out


@dataclass
class StageCounts:
    total_bytes: int = 0
    variance: int = 0
    # Survivors of the optional ByteClass filter. With no ``classes`` query
    # the stage is a pass-through and mirrors ``variance``, so the funnel
    # still reads top-to-bottom without a hole in it.
    byte_class: int = 0
    aligned: int = 0
    high_entropy: int = 0
    # Variance survivors REMOVED by the ``heap_policy="mask"`` gate (allocator
    # metadata). ``None`` when the gate did not run; then absent from
    # :meth:`to_dict`, so the funnel of every other policy is unchanged.
    heap_masked: Optional[int] = None
    # Variance survivors REMOVED by the ``heap_policy="user_data"`` filter
    # (every byte outside chunk user data). ``None`` when the filter did not
    # run; then absent from :meth:`to_dict`, like ``heap_masked``.
    heap_outside_user_data: Optional[int] = None

    def to_dict(self) -> dict:
        out = {
            "total_bytes": self.total_bytes,
            "variance": self.variance,
            "byte_class": self.byte_class,
            "aligned": self.aligned,
            "high_entropy": self.high_entropy,
        }
        if self.heap_masked is not None:
            out["heap_masked"] = self.heap_masked
        if self.heap_outside_user_data is not None:
            out["heap_outside_user_data"] = self.heap_outside_user_data
        return out


@dataclass
class ReductionResult:
    regions: List[CandidateRegion] = field(default_factory=list)
    stages: StageCounts = field(default_factory=StageCounts)
    thresholds: dict = field(default_factory=dict)
    num_dumps: int = 0

    @property
    def fallback_entropy_only(self) -> bool:
        return self.num_dumps < MIN_N_FOR_VARIANCE

    def to_dict(self) -> dict:
        return {
            "N": self.num_dumps,
            "stages": self.stages.to_dict(),
            "thresholds": dict(self.thresholds),
            "fallback_entropy_only": self.fallback_entropy_only,
            "regions": [r.to_dict() for r in self.regions],
        }


def _variance_mask(variance: np.ndarray, min_variance: float) -> np.ndarray:
    """Purely threshold-based candidate mask.

    The global KEY_CANDIDATE enum threshold (3000) is a reasonable
    default for synthetic data, but real crypto keys on real datasets
    have per-byte variance that swings widely across runs — sometimes
    dipping to ~2000 even for bytes that DO change every run. We let
    ``--min-variance`` be the single tunable cutoff so the caller can
    match observed variance distributions without recompiling the enum.
    """
    return variance >= min_variance


def _aligned_mask(
    candidate_mask: np.ndarray,
    block_size: int,
    alignment: int,
    density_threshold: float,
) -> np.ndarray:
    """Vectorized alignment filter over a bool mask.

    Byte ``i`` survives iff it's a candidate AND is inside at least one
    ``alignment``-aligned, ``block_size``-wide block whose candidate
    density ≥ ``density_threshold``.
    """
    total = len(candidate_mask)
    if total < block_size or not candidate_mask.any():
        return np.zeros(total, dtype=bool)
    cum = np.concatenate([[0], np.cumsum(candidate_mask.astype(np.int32))])
    starts = np.arange(0, total - block_size + 1, alignment, dtype=np.int64)
    counts = cum[starts + block_size] - cum[starts]
    min_count = int(block_size * density_threshold)
    kept_starts = starts[counts >= min_count]
    if kept_starts.size == 0:
        return np.zeros(total, dtype=bool)
    events = np.zeros(total + 1, dtype=np.int32)
    np.add.at(events, kept_starts, 1)
    np.add.at(events, np.minimum(kept_starts + block_size, total), -1)
    in_kept_block = np.cumsum(events)[:total] > 0
    return candidate_mask & in_kept_block


def _entropy_profile_array(
    reference_data: bytes,
    window: int,
    step: int,
) -> np.ndarray:
    """Sliding-window entropy sampled every ``step`` bytes as a float32 array.

    Element ``k`` is the entropy of the window starting at ``k*step``.
    """
    profile = compute_entropy_profile(reference_data, window=window, step=step)
    _, values = profile.as_arrays()
    # float64 -> float32 cast rounds exactly like the former per-item fromiter.
    return values.astype(np.float32)


def _entropy_coverage_mask(
    profile_arr: np.ndarray,
    total_size: int,
    window: int,
    step: int,
    threshold: float,
) -> np.ndarray:
    """Bool mask marking every byte covered by a high-entropy window."""
    mask = np.zeros(total_size, dtype=bool)
    if profile_arr.size == 0:
        return mask
    high_windows = np.flatnonzero(profile_arr >= threshold)
    if high_windows.size == 0:
        return mask
    return _window_coverage(high_windows.astype(np.int64) * step, window, total_size)


#: Gaps of the entropy sampling grid refined per batch in
#: :func:`_off_grid_entropy_coverage` (bounds its scratch to a few MiB).
_REFINE_GAPS_PER_BATCH = 1 << 16

#: Absolute tolerance for the Lipschitz pre-filter: the grid profile is float32,
#: so a bound computed from it may sit an ulp below the float64 truth.
_LIPSCHITZ_SLACK = 1e-4


def _entropy_slide_bound(window: int) -> float:
    """Most a *window*-byte window's entropy can change when it slides one byte.

    One byte leaves and one enters; the largest swing is a window holding one
    value *window* times losing a copy to a fresh value, i.e.
    ``(w*log2(w) - (w-1)*log2(w-1)) / w`` bits (~0.20 for ``w=32``).
    """
    if window < 2:
        return 8.0
    return (window * math.log2(window)
            - (window - 1) * math.log2(window - 1)) / window


def _gaps_touching(wanted: np.ndarray, step: int, window: int) -> np.ndarray:
    """Per grid gap ``k``: could a window starting in ``(k*step, (k+1)*step)``
    cover a *wanted* byte? (A block-granular superset, never a false negative.)"""
    total = wanted.size
    blocks = -(-total // step)
    padded = np.zeros(blocks * step, dtype=bool)
    padded[:total] = wanted
    cum = np.concatenate([[0], np.cumsum(padded.reshape(blocks, step).any(axis=1))])
    first = np.arange(blocks, dtype=np.int64)
    last = np.minimum(first + (step + window - 2) // step + 1, blocks)
    return (cum[last] - cum[first]) > 0


def _off_grid_entropy_coverage(
    datas: Sequence[bytes],
    profile_arr: np.ndarray,
    wanted: np.ndarray,
    window: int,
    step: int,
    threshold: float,
) -> np.ndarray:
    """Coverage of the qualifying windows that start BETWEEN grid samples.

    The gate samples window entropy every ``step`` bytes, so a key that starts
    ``r`` bytes past a grid point is only ever measured diluted by ``r`` (or
    ``step - r``) neighbour bytes: its trailing (or leading) bytes are covered
    by no qualifying sample and the full key never forms one region. Evaluated
    here are exactly the off-grid windows that (a) could cover a *wanted* byte
    and (b) are not ruled out by the slide bound from both neighbouring grid
    samples, so the result equals a step-1 gate over *wanted* bytes at a small
    fraction of its cost.
    """
    total = wanted.size
    mask = np.zeros(total, dtype=bool)
    last_start = total - window
    samples = int(profile_arr.size)
    if step <= 1 or samples == 0 or last_start <= 0 or not wanted.any():
        return mask
    bound = _entropy_slide_bound(window)
    reach = threshold - (step - 1) * bound - _LIPSCHITZ_SLACK
    left = profile_arr.astype(np.float64)
    right = np.append(left[1:], np.inf)  # past the last sample: no right bound
    touching = _gaps_touching(wanted, step, window)[:samples]
    gaps = np.flatnonzero((left >= reach) & (right >= reach) & touching)
    offsets_in_gap = np.arange(1, step, dtype=np.int64)
    arrays = [np.frombuffer(d, dtype=np.uint8, count=total) for d in datas]
    for lo in range(0, gaps.size, _REFINE_GAPS_PER_BATCH):
        batch = gaps[lo:lo + _REFINE_GAPS_PER_BATCH]
        starts = (batch[:, None] * step + offsets_in_gap[None, :]).ravel()
        upper = np.minimum(
            left[batch][:, None] + offsets_in_gap[None, :] * bound,
            right[batch][:, None] + (step - offsets_in_gap)[None, :] * bound,
        ).ravel()
        keep = (upper >= threshold - _LIPSCHITZ_SLACK) & (starts <= last_start)
        starts = starts[keep]
        if starts.size == 0:
            continue
        entropy = np.maximum.reduce(
            [window_entropies(a, starts, window) for a in arrays]
        ).astype(np.float32)
        mask |= _window_coverage(starts[entropy >= threshold], window, total)
    return mask


def _window_coverage(starts: np.ndarray, window: int, total_size: int) -> np.ndarray:
    """Bool mask of every byte inside ``[s, s + window)`` for any start ``s``."""
    events = np.zeros(total_size + 1, dtype=np.int32)
    np.add.at(events, starts, 1)
    np.add.at(events, np.minimum(starts + window, total_size), -1)
    return np.cumsum(events)[:total_size] > 0


def _runs_from_mask(mask: np.ndarray) -> List[tuple[int, int]]:
    """Contiguous (start, end) runs of True values in a bool mask."""
    return find_contiguous_runs(mask.astype(np.uint8), 1)


def _entropy_inputs(
    reference_data: bytes,
    member_data: Optional[Sequence[bytes]],
    entropy_from: str,
    total_size: int,
) -> List[bytes]:
    """The byte streams the entropy gate and score read (see ``entropy_from``)."""
    if entropy_from not in ENTROPY_FROM_CHOICES:
        raise ValueError(
            f"entropy_from={entropy_from!r} is not one of {ENTROPY_FROM_CHOICES}")
    if entropy_from == ENTROPY_FROM_FIRST:
        return [reference_data]
    if not member_data:
        raise ValueError('entropy_from="all" needs member_data (one slab per member)')
    short = [len(d) for d in member_data if len(d) < total_size]
    if short:
        raise ValueError(
            f"member_data shorter than the variance array ({short[0]} < {total_size})")
    return list(member_data)


def _max_entropy_profile(
    datas: Sequence[bytes], total_size: int, window: int, step: int,
) -> np.ndarray:
    """Per-sample max of every stream's sliding-window entropy profile."""
    profiles = [_entropy_profile_array(d[:total_size], window, step) for d in datas]
    return profiles[0] if len(profiles) == 1 else np.maximum.reduce(profiles)


def _region_entropy(datas: Sequence[bytes], start: int, end: int) -> float:
    """Mean Shannon entropy of ``[start, end)`` over *datas* (order-independent).

    The mean, not the max: on v2b dropbear (VA, 4 sessions) the max let
    regions whose entropy differs by a sampling wobble in one member overtake
    the MAC key (rank 16 -> 18); the mean ranks it 12. ``math.fsum`` keeps the
    value exact whatever the member order. One stream returns its own value.
    """
    values = [float(shannon_entropy(d[start:end])) for d in datas]
    return values[0] if len(values) == 1 else math.fsum(values) / len(values)


def _object_row_index(object_rows: Optional[Sequence[Any]]):
    """An ``ObjectRowIndex`` over *object_rows*, or ``None`` when there are none."""
    if not object_rows:
        return None
    from memdiver.engine.consensus_propagation import ObjectRowIndex
    return ObjectRowIndex(object_rows)


def _region_mean_entropy(
    start: int,
    end: int,
    profile_arr: np.ndarray,
    step: int,
    window: int,
    reference_data: bytes,
) -> float:
    """Mean entropy over window samples whose start offset falls in [start, end)."""
    lo_k = (start + step - 1) // step
    hi_k = end // step
    lo_k = max(0, lo_k)
    hi_k = min(int(profile_arr.size), hi_k)
    if hi_k > lo_k:
        return float(profile_arr[lo_k:hi_k].mean())
    # Region shorter than one window sample — fall back to direct entropy.
    return float(shannon_entropy(reference_data[start:end]))


def _one_byte_class(value: object) -> ByteClass:
    """Coerce a single class token — name, integer code or enum — to ByteClass."""
    if isinstance(value, int):
        return ByteClass(int(value))
    name = str(value).strip().lower()
    try:
        return ByteClass[name.upper()]
    except KeyError:
        raise ValueError(
            f"unknown byte class {value!r}; expected one of "
            + ", ".join(c.name.lower() for c in ByteClass)
        ) from None


def resolve_byte_classes(spec: object) -> Tuple[ByteClass, ...]:
    """Coerce a surface-level class query into a ByteClass tuple.

    ``core.variance.normalize_byte_classes`` already accepts enums and integer
    codes; the surfaces speak NAMES ("key_candidate"), because that is what
    ``ReductionResult.thresholds['classes']`` reports back and therefore what
    round-trips through JSON, a CLI flag and an MCP argument. This is the one
    place that translation lives, so the CLI, the MCP tool and the library API
    reject the same typos with the same message.
    """
    if isinstance(spec, (str, int)):
        items: List[object] = [spec]
    else:
        items = list(spec)  # type: ignore[call-overload]
    if not items:
        raise ValueError("at least one ByteClass is required")
    return normalize_byte_classes([_one_byte_class(v) for v in items])


def _class_counts(
    variance_slice: np.ndarray,
    thresholds: Optional[VarianceThresholds],
) -> Dict[str, int]:
    """Per-ByteClass byte counts for one region, keyed by lower-cased name.

    Classified per region rather than once over the whole array: the surviving
    regions are a few kilobytes even on a multi-GB dump, whereas classifying
    the full variance vector would allocate several dump-sized temporaries for
    a number only the kept regions ever need.
    """
    codes = classify_variance(variance_slice, thresholds)
    counts = np.bincount(codes, minlength=len(ByteClass))
    return {c.name.lower(): int(counts[int(c)]) for c in ByteClass}


def _class_subscore(class_counts: Dict[str, int]) -> float:
    """Blend a region's MEAN class weight with its PEAK class weight.

    Real key material is class-MIXED: measured on the reference corpus, the
    48-byte TLS 1.2 master secret classifies as 22 KEY_CANDIDATE + 18 POINTER
    + 8 STRUCTURAL bytes. Scoring on the dominant class alone would bury it
    under any shorter uniformly-KEY_CANDIDATE run; scoring on the mean alone
    would punish it for the pointer-ish bytes that are part of what a live key
    in a heap actually looks like. Half of each keeps a mixed region
    competitive without letting a run that is merely STRUCTURAL throughout —
    peak and mean both low — climb past one that touches KEY_CANDIDATE.
    """
    total = sum(class_counts.values())
    if total <= 0:
        return 0.0
    weights = {c.name.lower(): CLASS_WEIGHTS[int(c)] for c in ByteClass}
    mean = sum(weights[name] * n for name, n in class_counts.items()) / total
    peak = max((weights[name] for name, n in class_counts.items() if n),
               default=0.0)
    return 0.5 * mean + 0.5 * peak


def _entropy_subscore(region_entropy: float, length: int) -> float:
    """Region entropy against the most a region of that length could reach.

    A 16-byte region can never exceed log2(16) = 4 bits/byte however random it
    is, so normalizing by a flat 8 would rank every short region below every
    long one — the opposite of what key material needs.
    """
    ceiling = math.log2(min(length, 256)) if length > 1 else 0.0
    if ceiling <= 0.0:
        return 0.0
    return min(1.0, max(0.0, region_entropy) / ceiling)


def _length_subscore(length: int) -> float:
    """Plausibility of ``length`` as a key length; see KEY_LENGTH_MIN/MAX.

    Explicitly NOT monotonic in length: a 4 KB run is far more likely to be a
    buffer than a key, and the 48-byte master secret this pipeline exists to
    find must not lose to it on size alone. The long tail decays with log2 and
    never reaches zero, so a long region is demoted, never excluded.
    """
    if length <= 0:
        return 0.0
    if length < KEY_LENGTH_MIN:
        return length / KEY_LENGTH_MIN
    if length <= KEY_LENGTH_MAX:
        return 1.0
    return 1.0 / (1.0 + math.log2(length / KEY_LENGTH_MAX))


def _score_region(
    length: int,
    mean_variance: float,
    region_entropy: float,
    class_counts: Dict[str, int],
) -> CandidateScore:
    """Build the four sub-scores of one region. See :class:`CandidateScore`."""
    return CandidateScore(
        byte_class=_class_subscore(class_counts),
        variance=min(1.0, max(0.0, mean_variance) / UNIFORM_BYTE_VARIANCE),
        entropy=_entropy_subscore(region_entropy, length),
        length=_length_subscore(length),
    )


def _rank_regions(
    regions: List[CandidateRegion], order: str
) -> List[CandidateRegion]:
    """Assign a one-based rank by descending score or mean variance.

    Break ties by region offset. For offset order, add the score-based rank
    to each entry and return the list in its existing order.
    """
    if order == ORDER_VARIANCE:
        ranked = sorted(regions, key=lambda r: (-r.mean_variance, r.offset))
    else:
        ranked = sorted(regions, key=lambda r: (-r.score, r.offset))
    for position, region in enumerate(ranked, start=1):
        region.rank = position
    return regions if order == ORDER_OFFSET else ranked


def _validate_heap_policy(heap_policy: str) -> None:
    if heap_policy not in HEAP_POLICIES:
        raise ValueError(
            f"heap_policy={heap_policy!r} is not one of {HEAP_POLICIES}"
        )


def _apply_heap_mask(
    variance_mask: np.ndarray, heap_runs: "HeapRoleRuns", stages: StageCounts,
) -> np.ndarray:
    """AND out allocator-metadata bytes; record how many survivors that cost."""
    from memdiver.engine.candidate_heap import metadata_mask

    kept = variance_mask & ~metadata_mask(heap_runs, int(variance_mask.size))
    stages.heap_masked = int(variance_mask.sum()) - int(kept.sum())
    return kept


def _apply_heap_user_data(
    variance_mask: np.ndarray, heap_runs: "HeapRoleRuns", stages: StageCounts,
) -> np.ndarray:
    """Keep only chunk user-data bytes; record how many survivors that cost."""
    from memdiver.engine.candidate_heap import user_data_mask

    kept = variance_mask & user_data_mask(heap_runs, int(variance_mask.size))
    stages.heap_outside_user_data = int(variance_mask.sum()) - int(kept.sum())
    return kept


def _heap_annotation(
    heap_runs: "HeapRoleRuns",
    heap_chunks: Optional["HeapChunkIndex"],
    heap_policy: str,
    start: int,
    length: int,
    components: CandidateScore,
) -> Dict[str, Any]:
    """Annotate one region; under ``"mask"`` also set ``components.heap``.

    ``"user_data"`` adds the overlapping ``chunks`` and the ``freed`` flag.
    """
    from memdiver.engine.candidate_heap import (
        heap_score_adjustment,
        region_heap_annotation,
        user_data_annotation,
    )

    if heap_policy == HEAP_POLICY_USER_DATA:
        return user_data_annotation(heap_runs, heap_chunks, start, length)
    annotation = region_heap_annotation(heap_runs, heap_chunks, start, length)
    if heap_policy == HEAP_POLICY_MASK:
        components.heap = heap_score_adjustment(annotation, length)
    return annotation


def reduce_search_space(
    variance: np.ndarray,
    reference_data: bytes,
    num_dumps: int,
    *,
    alignment: int = DEFAULT_ALIGNMENT,
    block_size: int = 32,
    density_threshold: float = 0.5,
    min_variance: Optional[float] = None,
    classes: Optional[Sequence[ByteClass]] = None,
    class_thresholds: Optional[VarianceThresholds] = None,
    entropy_window: int = 32,
    entropy_threshold: float = 4.5,
    min_region: int = 16,
    max_region: int = 0,
    order: str = ORDER_OFFSET,
    entropy_cache: dict | None = None,
    progress_callback: ProgressFn = noop_progress,
    heap_runs: Optional["HeapRoleRuns"] = None,
    heap_chunks: Optional["HeapChunkIndex"] = None,
    heap_policy: str = HEAP_POLICY_ANNOTATE,
    entropy_from: str = ENTROPY_FROM_FIRST,
    member_data: Optional[Sequence[bytes]] = None,
    object_rows: Optional[Sequence[Any]] = None,
) -> ReductionResult:
    """Filter aligned bytes and return scored candidate regions.

    Pass *variance* and *reference_data* in the same coordinates. A run
    with fewer than three dumps skips the variance, class, and alignment
    gates. It can still apply heap and entropy filters.

    With at least three dumps, *min_variance* and *classes* both apply
    when supplied. Without an explicit floor, the floor is
    ``default_floor_for_n(num_dumps)`` when no classes are named and zero
    when classes are named. Set *class_thresholds* to change the class boundaries.
    The result records the effective floor. *min_region* and *max_region*
    reject regions outside the requested byte lengths. A maximum of zero
    permits any length.

    Set *order* to ``offset`` for ascending offsets, ``rank`` for score
    order, or ``variance`` for descending mean variance. Variance order
    sets the floor to zero. Every order reports score, rank, and score
    components.

    Supply *heap_runs* and *heap_chunks* in the same coordinates as
    *variance*. The ``annotate`` policy reports heap context. The
    ``mask`` policy also excludes allocator metadata and adds a heap
    score component. The ``user_data`` policy keeps payload bytes,
    including flagged freed slots. The ``off`` policy skips heap
    processing. Without *heap_runs*, heap processing is disabled.

    With ``entropy_from="first"``, entropy uses *reference_data*.
    With ``entropy_from="all"``, supply aligned bytes for every member
    in *member_data*. The window gate uses the highest window entropy
    across members. The region score uses the mean of the members'
    region entropies. To share the profile across calls, reuse
    *entropy_cache* and keep the same byte buffers alive while it is in use.

    Supply *object_rows* to add pointer propagation details to overlapping
    regions.
    """
    _validate_heap_policy(heap_policy)
    heap_active = heap_runs is not None and heap_policy != HEAP_POLICY_OFF
    if order not in ORDERS:
        raise ValueError(
            f"order={order!r} is not one of {ORDERS}"
        )
    if entropy_threshold > math.log2(entropy_window):
        raise ValueError(
            f"entropy_threshold={entropy_threshold} exceeds log2(window)"
            f"={math.log2(entropy_window):.2f}; pick a smaller threshold "
            f"or a larger window"
        )

    variance = np.asarray(variance)
    total_size = int(variance.size) if variance.size > 0 else len(reference_data)
    if variance.size > 0 and len(reference_data) < total_size:
        raise ValueError(
            f"reference dump shorter than variance array "
            f"({len(reference_data)} < {total_size})"
        )

    stages = StageCounts(total_bytes=total_size)
    # See the docstring: a default floor left standing under an explicit class
    # query would silently undo that query. Resolve it here, once, and publish
    # the resolved value (and where it came from) rather than the sentinel.
    min_variance, floor_source = resolve_min_variance(
        min_variance, num_dumps=num_dumps, classes=classes, order=order)
    thresholds = {
        "alignment": alignment,
        "block_size": block_size,
        "density_threshold": density_threshold,
        "min_variance": min_variance,
        "min_variance_source": floor_source,
        "entropy_window": entropy_window,
        "entropy_threshold": entropy_threshold,
        "min_region": min_region,
        "max_region": max_region,
        "order": order,
        # Reported so a consumer can recompute any ``score`` from the
        # ``score_components`` on the row without importing this module.
        "score_weights": dict(SCORE_WEIGHTS),
        "classes": (
            [ByteClass(int(c)).name.lower() for c in normalize_byte_classes(classes)]
            if classes else None
        ),
    }
    if heap_active:
        thresholds["heap_policy"] = heap_policy
    entropy_datas = _entropy_inputs(reference_data, member_data, entropy_from,
                                    total_size)
    if entropy_from != ENTROPY_FROM_FIRST:
        thresholds["entropy_from"] = entropy_from

    safe_emit(
        progress_callback,
        ProgressEvent(
            stage="search_reduce:start",
            pct=0.0,
            msg=f"total={total_size}",
            extra={"total_bytes": total_size, "num_dumps": num_dumps},
        ),
    )

    fallback = num_dumps < MIN_N_FOR_VARIANCE
    if fallback:
        logger.warning(
            "N=%d < %d; variance is unreliable, falling back to entropy-only",
            num_dumps, MIN_N_FOR_VARIANCE,
        )
        variance_mask = np.ones(total_size, dtype=bool)
    else:
        variance_mask = _variance_mask(variance, min_variance)
    stages.variance = int(variance_mask.sum())
    if heap_active and heap_policy == HEAP_POLICY_MASK:
        assert heap_runs is not None  # nosec B101 - implied by heap_active
        variance_mask = _apply_heap_mask(variance_mask, heap_runs, stages)
    elif heap_active and heap_policy == HEAP_POLICY_USER_DATA:
        assert heap_runs is not None  # nosec B101 - implied by heap_active
        variance_mask = _apply_heap_user_data(variance_mask, heap_runs, stages)
    safe_emit(
        progress_callback,
        ProgressEvent(
            stage="search_reduce:variance",
            pct=0.25,
            msg=f"variance survivors={stages.variance}",
            extra={"survivor_bytes": stages.variance, "input_bytes": total_size},
        ),
    )

    # Class gate. Skipped in the fallback for the same reason the variance
    # gate is: at N < MIN_N_FOR_VARIANCE every byte classifies INVARIANT, so
    # any class query would empty the result rather than narrow it.
    if fallback or not classes:
        class_mask_survivors = variance_mask
    else:
        wanted = normalize_byte_classes(classes)
        class_mask_survivors = variance_mask & class_mask(
            classify_variance(variance, class_thresholds), wanted
        )
        safe_emit(
            progress_callback,
            ProgressEvent(
                stage="search_reduce:class",
                pct=0.35,
                msg=f"class survivors={int(class_mask_survivors.sum())}",
                extra={"survivor_bytes": int(class_mask_survivors.sum()),
                       "input_bytes": stages.variance},
            ),
        )
    stages.byte_class = int(class_mask_survivors.sum())

    if fallback:
        aligned_mask = class_mask_survivors
    else:
        aligned_mask = _aligned_mask(
            class_mask_survivors, block_size, alignment, density_threshold
        )
    stages.aligned = int(aligned_mask.sum())
    safe_emit(
        progress_callback,
        ProgressEvent(
            stage="search_reduce:aligned",
            pct=0.5,
            msg=f"aligned survivors={stages.aligned}",
            extra={"survivor_bytes": stages.aligned,
                   "input_bytes": stages.byte_class},
        ),
    )

    entropy_step = alignment
    cache_key: Tuple[Any, ...] = (
        id(reference_data), total_size, entropy_window, entropy_step)
    if entropy_from != ENTROPY_FROM_FIRST:
        cache_key += (entropy_from, tuple(id(d) for d in entropy_datas))
    if entropy_cache is not None and entropy_cache.get("key") == cache_key:
        profile_arr = entropy_cache["profile"]
    else:
        profile_arr = _max_entropy_profile(
            entropy_datas, total_size, entropy_window, entropy_step
        )
        if entropy_cache is not None:
            entropy_cache["key"] = cache_key
            entropy_cache["profile"] = profile_arr
    entropy_mask = _entropy_coverage_mask(
        profile_arr, total_size, entropy_window, entropy_step, entropy_threshold
    )
    # The grid above only samples every ``entropy_step`` bytes; complete it
    # with the qualifying off-grid windows so an unaligned key is covered end
    # to end (a key 1-2 bytes past the grid otherwise lost its tail bytes).
    entropy_mask |= _off_grid_entropy_coverage(
        entropy_datas, profile_arr, aligned_mask & ~entropy_mask,
        entropy_window, entropy_step, entropy_threshold,
    )
    surviving_mask = aligned_mask & entropy_mask
    stages.high_entropy = int(surviving_mask.sum())
    safe_emit(
        progress_callback,
        ProgressEvent(
            stage="search_reduce:entropy",
            pct=0.75,
            msg=f"high-entropy survivors={stages.high_entropy}",
            extra={"survivor_bytes": stages.high_entropy, "input_bytes": stages.aligned},
        ),
    )

    row_index = _object_row_index(object_rows)
    regions: List[CandidateRegion] = []
    for start, end in _runs_from_mask(surviving_mask):
        if end - start < min_region:
            continue
        if max_region and end - start > max_region:
            continue
        mean_entropy = max(
            _region_mean_entropy(
                start, end, profile_arr, entropy_step, entropy_window, data
            )
            for data in entropy_datas
        )
        has_variance = not fallback and variance.size >= end
        mean_variance = (
            float(variance[start:end].mean()) if variance.size >= end else 0.0
        )
        region_entropy = _region_entropy(entropy_datas, start, end)
        # No class counts in the fallback: the pipeline has already declared
        # the variance unusable at this N, so reporting "invariant everywhere"
        # would be a classification it does not stand behind.
        class_counts = (
            _class_counts(variance[start:end], class_thresholds)
            if has_variance else {}
        )
        components = _score_region(
            end - start, mean_variance, region_entropy, class_counts
        )
        heap = None
        if heap_active:
            assert heap_runs is not None  # nosec B101 - implied by heap_active
            heap = _heap_annotation(heap_runs, heap_chunks, heap_policy,
                                    start, end - start, components)
        regions.append(
            CandidateRegion(
                offset=int(start),
                length=int(end - start),
                mean_entropy=mean_entropy,
                mean_variance=mean_variance,
                region_entropy=region_entropy,
                class_counts=class_counts,
                score=components.total,
                score_components=components,
                heap=heap,
                propagation=(row_index.annotate(int(start), int(end - start))
                             if row_index is not None else None),
            )
        )
    regions = _rank_regions(regions, order)

    result = ReductionResult(
        regions=regions,
        stages=stages,
        thresholds=thresholds,
        num_dumps=num_dumps,
    )
    safe_emit(
        progress_callback,
        ProgressEvent(
            stage="search_reduce:regions",
            pct=1.0,
            msg=f"{len(regions)} regions",
            extra={"num_regions": len(regions)},
        ),
    )
    return result

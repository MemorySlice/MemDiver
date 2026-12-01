"""User-facing N-scaling harness for the consensus → oracle pipeline.

Drives the ``memdiver n-sweep`` CLI: builds one incremental Welford
accumulator, adds dumps one at a time, runs the
``candidate_pipeline.reduce_search_space`` chain at every N checkpoint,
and invokes a user oracle against the surviving candidates, returning a
pure ``NSweepResult`` describing how the survivor count shrinks per stage
as N grows. The headline-first report artifacts (json + markdown + plotly
HTML) are rendered by the app-layer writer
(``memdiver.app.reports.write_nsweep_artifacts``), keeping this engine
module free of any presentation dependency.

Split from ``engine/convergence.py`` so the legacy ground-truth sweep
stays small and the new harness owns its own dataclasses.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from typing import Callable, List, Optional

from memdiver.core.slab_variance import sliceable_flat_size
from memdiver.core.variance import WelfordVariance
from memdiver.engine.candidate_pipeline import DEFAULT_ESCALATE
from memdiver.engine.oracle_memory_screen import shared_memory_index
from memdiver.engine.progress import (
    ProgressEvent,
    ProgressFn,
    check_cancel,
    noop_progress,
    safe_emit,
)

logger = logging.getLogger("memdiver.engine.nsweep")


@dataclass
class StageTiming:
    consensus_ms: float = 0.0
    reduce_ms: float = 0.0
    brute_force_ms: float = 0.0


@dataclass
class NSweepPoint:
    n: int
    stages: dict
    candidates_tried: int
    hits: int
    hit_offset: Optional[int]
    timing: StageTiming
    fallback_entropy_only: bool = False
    #: The variance floor reduce applied at this N and where it came from
    #: (``explicit`` / ``auto_n`` / ...): an unset floor scales with N.
    min_variance: Optional[float] = None
    min_variance_source: Optional[str] = None
    #: The checkpoint's ``memory_context["screen_fallback"]`` (a memory-proof
    #: oracle's unscreened re-test, ``engine.screen_fallback``), else None.
    screen_fallback: Optional[dict] = None

    def to_dict(self) -> dict:
        extra = ({"screen_fallback": dict(self.screen_fallback)}
                 if self.screen_fallback is not None else {})
        return {
            "n": self.n,
            "stages": dict(self.stages),
            "candidates_tried": self.candidates_tried,
            "hits": self.hits,
            "hit_offset": self.hit_offset,
            "timing_ms": {
                "consensus": round(self.timing.consensus_ms, 2),
                "reduce": round(self.timing.reduce_ms, 2),
                "brute_force": round(self.timing.brute_force_ms, 2),
            },
            "fallback_entropy_only": self.fallback_entropy_only,
            "min_variance": self.min_variance,
            "min_variance_source": self.min_variance_source,
            **extra,
        }


@dataclass
class NSweepResult:
    points: List[NSweepPoint] = field(default_factory=list)
    first_hit_n: Optional[int] = None
    first_hit_offset: Optional[int] = None
    first_hit_time_ms: Optional[float] = None
    total_dumps: int = 0
    # Floor-free escalation verdict (auto_floor.to_dict + hit_tier),
    # populated only when escalate is on (the default) and no checkpoint found a hit.
    escalation: Optional[dict] = None
    # Region view filter the sweep folded through (``to_note()`` string), or
    # None. When set, every offset in the result is a filtered-view offset.
    region_filter: Optional[str] = None
    # Set only when the oracle failed its pre-sweep self-test: no checkpoint
    # ran (``engine.auto_floor.sweep_oracle_self_test``).
    oracle_health: Optional[dict] = None
    inconclusive_reason: Optional[str] = None

    def to_dict(self) -> dict:
        # Pure data only — the presentation ``headline`` is injected by the
        # app-layer writer (memdiver.app.reports.write_nsweep_artifacts) so the
        # engine never imports up into presentation.
        d: dict = {
            "total_dumps": self.total_dumps,
            "first_hit_n": self.first_hit_n,
            "first_hit_offset": self.first_hit_offset,
            "points": [p.to_dict() for p in self.points],
        }
        # Additive: absent when escalation was not requested / not reached, so
        # the default report stays byte-identical.
        if self.escalation is not None:
            d["escalation"] = self.escalation
        if self.region_filter is not None:
            d["region_filter"] = self.region_filter
        if self.inconclusive_reason is not None:
            d["verdict"] = "INCONCLUSIVE"
            d["inconclusive_reason"] = self.inconclusive_reason
            d["oracle_health"] = self.oracle_health
        return d


def _apply_sources_filter(sources: List, region_filter) -> Optional[str]:
    """Set *region_filter* on filter-capable sources; return the active note."""
    from memdiver.core.region_view_filter import region_filter_note
    from memdiver.engine.consensus import sources_region_filter_note

    if region_filter is not None:
        for src in sources:
            setter = getattr(src, "set_region_filter", None)
            if callable(setter):
                setter(region_filter)
        note = region_filter_note(region_filter)
        if note is not None:
            return note
    return sources_region_filter_note(sources)


def _fold_until(
    welford: WelfordVariance,
    sources: List,
    already_folded: int,
    target_n: int,
) -> int:
    for idx in range(already_folded, target_n):
        data = sources[idx].read_all()
        if len(data) < welford.size:
            raise ValueError(
                f"source {idx} shorter than welford size "
                f"({len(data)} < {welford.size}); pre-compute min size"
            )
        welford.add_dump(data[: welford.size])
    return target_n


def _source_flat_length(src) -> int:
    """Length of ``src.read_all()`` without reading it, when provable.

    ``size`` equals the ``read_all`` length for raw dumps and for ``.msl``
    sources whose captured runs are all complete (see
    ``core.slab_variance.as_slab_reader``). Anything else -- plain buffers,
    plugin sources, truncated containers -- is measured the old way.
    """
    known = sliceable_flat_size(src)
    if known is not None:
        return known
    data = src if isinstance(src, (bytes, bytearray, memoryview)) else src.read_all()
    return len(data)


def _probe_min_size(sources: List) -> int:
    """Return the minimum ``read_all`` length across all sources.

    n-sweep must pick a Welford width that every source can satisfy,
    otherwise later folds raise. Uses each source's ``size`` where that is
    provably the ``read_all`` length, so probing no longer reads every dump
    whole up front.
    """
    min_size = None
    for src in sources:
        length = _source_flat_length(src)
        if min_size is None or length < min_size:
            min_size = length
    return int(min_size or 0)


def _refuse_unhealthy_oracle(result: NSweepResult, oracle: Callable[[bytes], bool],
                             reference: bytes, key_sizes, escalate: bool) -> bool:
    """Self-test the oracle once before any checkpoint; record a refusal on failure.

    Same gate as ``engine.brute_force.run_brute_force``: an oracle that accepts
    random input would report a "first hit" at the smallest N. A refused sweep
    keeps no points; an enabled escalation reports the identical INCONCLUSIVE
    (``oracle``) verdict without calling the oracle again.
    """
    from memdiver.engine.auto_floor import (
        escalation_verdict,
        oracle_inconclusive_result,
        sweep_oracle_self_test,
    )

    key_size = int(key_sizes[0]) if len(key_sizes) else 32
    health = sweep_oracle_self_test(oracle, reference, key_size=key_size)
    if health.healthy:
        return False
    result.oracle_health = health.to_dict()
    result.inconclusive_reason = "oracle"
    if escalate:
        result.escalation = escalation_verdict(oracle_inconclusive_result(health))
    return True


# Every checkpoint (and the escalation) binds a fresh memory-proof oracle to the
# same reference bytes: the scope lets them share its screen index instead of
# rebuilding it per bind. Verdicts and stats stay per oracle.
@shared_memory_index()
def run_nsweep(
    sources: List,
    *,
    n_values: List[int],
    reduce_kwargs: dict,
    oracle: Callable[[bytes], bool],
    key_sizes=(32,),
    stride: int = 1,
    exhaustive: bool = True,
    escalate: bool = DEFAULT_ESCALATE,
    escalate_oracle_budget: Optional[int] = None,
    progress_callback: ProgressFn = noop_progress,
    cancel_event: Optional[object] = None,
    region_filter: Optional[object] = None,
) -> NSweepResult:
    """Measure consensus, reduction, and verification at each checkpoint in *n_values*.

    Reuse one Welford accumulator through the largest requested checkpoint.
    The caller supplies the oracle. Each checkpoint verifies candidates
    against the reference dump and records its timing and result.

    Apply *region_filter* to sources that support it before reading bytes.
    With no filter argument, keep the active filters on the opened sources.

    With *escalate* (on by default, ``DEFAULT_ESCALATE``; pass ``False`` to
    turn it off), reuse the last checkpoint's variance for one floor-free
    sweep if no checkpoint found a hit. Store its result on
    ``NSweepResult.escalation``.
    """
    from memdiver.engine.brute_force import brute_force_with_oracle
    from memdiver.engine.candidate_pipeline import reduce_search_space
    from memdiver.engine.memory_bound_oracle import bind_memory_context

    note = _apply_sources_filter(sources, region_filter)
    if not sources or not n_values:
        return NSweepResult(total_dumps=len(sources), region_filter=note)

    max_n = min(max(n_values), len(sources))
    n_values = sorted({n for n in n_values if 1 <= n <= max_n})
    size = _probe_min_size(sources[:max_n])
    welford = WelfordVariance(size)
    first = sources[0].read_all()[:size]
    welford.add_dump(first)
    reference = first
    folded = 1

    result = NSweepResult(total_dumps=len(sources), region_filter=note)
    if _refuse_unhealthy_oracle(result, oracle, reference, key_sizes, escalate):
        return result
    safe_emit(
        progress_callback,
        ProgressEvent(
            stage="nsweep:start",
            pct=0.0,
            msg=f"N values: {n_values}",
            extra={"n_values": list(n_values), "total_sources": len(sources)},
        ),
    )
    for idx, n in enumerate(n_values):
        check_cancel(cancel_event)
        safe_emit(
            progress_callback,
            ProgressEvent(
                stage="nsweep:n_start",
                pct=idx / len(n_values),
                msg=f"N={n}",
                extra={"n": n, "n_index": idx, "n_total": len(n_values)},
            ),
        )
        timing = StageTiming()
        t0 = time.monotonic()
        folded = _fold_until(welford, sources, folded, n)
        variance = welford.variance()
        timing.consensus_ms = (time.monotonic() - t0) * 1000

        t1 = time.monotonic()
        reduction = reduce_search_space(
            variance, reference, num_dumps=n,
            progress_callback=progress_callback,
            **reduce_kwargs,
        )
        timing.reduce_ms = (time.monotonic() - t1) * 1000

        regions_as_dicts = [r.to_dict() for r in reduction.regions]
        t2 = time.monotonic()
        bf = brute_force_with_oracle(
            regions_as_dicts, reference, oracle,
            key_sizes=key_sizes, stride=stride, exhaustive=exhaustive,
            fallback_budget=escalate_oracle_budget,
            progress_callback=progress_callback,
            cancel_event=cancel_event,
        )
        timing.brute_force_ms = (time.monotonic() - t2) * 1000

        hit_offset = bf.hits[0].offset if bf.hits else None
        point = NSweepPoint(
            n=n,
            stages=reduction.stages.to_dict(),
            candidates_tried=bf.total_candidates,
            hits=bf.verified_count,
            hit_offset=hit_offset,
            timing=timing,
            fallback_entropy_only=reduction.fallback_entropy_only,
            min_variance=reduction.thresholds.get("min_variance"),
            min_variance_source=reduction.thresholds.get("min_variance_source"),
            screen_fallback=(bf.memory_context or {}).get("screen_fallback"),
        )
        result.points.append(point)
        safe_emit(
            progress_callback,
            ProgressEvent(
                stage="nsweep:point",
                pct=(idx + 1) / len(n_values),
                msg=f"N={n} tried={bf.total_candidates} hits={bf.verified_count}",
                extra={
                    "n": n,
                    "stages": reduction.stages.to_dict(),
                    "candidates_tried": bf.total_candidates,
                    "hits": bf.verified_count,
                    "hit_offset": hit_offset,
                    "timing_ms": {
                        "consensus": round(timing.consensus_ms, 2),
                        "reduce": round(timing.reduce_ms, 2),
                        "brute_force": round(timing.brute_force_ms, 2),
                    },
                },
            ),
        )
        if result.first_hit_n is None and bf.hits:
            result.first_hit_n = n
            result.first_hit_offset = hit_offset
            result.first_hit_time_ms = timing.brute_force_ms

    # Floor-free fall-through (on by default): only when no checkpoint found a hit. The
    # terminal checkpoint's ``variance`` is still in memory here, so the Welford
    # fold never re-runs. Delegates to the same run_auto_floor as the CLI
    # auto-floor / pipeline escalation (single source of truth).
    if escalate and result.first_hit_n is None and result.points:
        from memdiver.engine.auto_floor import escalation_verdict, run_auto_floor

        safe_emit(
            progress_callback,
            ProgressEvent(
                stage="nsweep:escalate",
                pct=1.0,
                msg=f"floor-free descending-variance sweep at terminal N={n}",
                extra={"n": n},
            ),
        )
        # A memory-proof oracle searches the reference (each checkpoint's
        # brute force binds its own); unbound it had no memory to search.
        af = run_auto_floor(
            variance, reference, n, bind_memory_context(oracle, reference),
            reduce_kwargs=dict(reduce_kwargs),
            key_sizes=key_sizes,
            stride=stride,
            oracle_budget=escalate_oracle_budget,
            progress_callback=progress_callback,
        )
        result.escalation = escalation_verdict(af)
    return result

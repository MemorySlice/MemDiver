"""Verify candidates from a reduced set of dump regions.

Generate candidates by offset and key length. Verify them in the
current process or in batches sent to a worker pool. When requested,
read the hit neighborhood from Welford state for plugin export.
"""

from __future__ import annotations

import json
import logging
import os
from concurrent.futures import FIRST_COMPLETED, ProcessPoolExecutor, wait
from dataclasses import dataclass, field
from multiprocessing import get_context
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Sequence, Tuple

import numpy as np

from memdiver.core.process_guard import install_parent_death_watchdog
from memdiver.engine.candidate_grid import count_region_grid, iter_region_grid
from memdiver.engine.key_identity import canonical_key, copy_fields, link_copies
from memdiver.engine.memory_bound_oracle import MemoryBoundOracle, bind_memory_context
from memdiver.engine.oracle import (
    OracleFn,
    load_oracle,
    load_oracle_config,
    match_info,
    validate_oracle_sandboxed,
)
from memdiver.engine.screen_fallback import run_screen_fallback, strongest_first
from memdiver.engine.progress import (
    Cancelled,
    ProgressEvent,
    ProgressFn,
    check_cancel,
    noop_progress,
    safe_emit,
)

logger = logging.getLogger("memdiver.engine.brute_force")

_PROGRESS_EVERY = 256

# How many candidates travel per pool submission on the parallel path.
#
# IPC amortisation: one Future per candidate means one pickle round-trip
# (task envelope + the candidate's own bytes + the result tuple) for a unit of
# work whose oracle call can be of comparable cost. At the stride-1 default a
# single region window already yields ~700k candidates, so per-candidate
# dispatch spends most of its wall-clock in the queue machinery rather than in
# the oracle — a naive jobs>1 run can end up SLOWER than serial. Batching
# amortises that fixed overhead over ``_CHUNK`` candidates, which is large
# enough to make dispatch cost negligible yet small enough that the in-flight
# window stays a fine-grained back-pressure valve (see ``max_in_flight``).
# Purely a throughput knob: it must never change which hits are found.
#
# 1024 is measured, not guessed. Against the first-party tls-pcap oracle
# (173.4 us/candidate, timed on tests/e2e/fixtures/pcap/session_tls13.pcap)
# over 700k candidates at jobs=4: chunk=1 is 337x SLOWER than serial, chunk=256
# is 2.74x faster, chunk=1024 is 3.53x. See tools/bench_brute_force_parallel.py.
# The cost of a larger batch is bounded and small: peak resident candidate bytes
# are jobs*4*chunk*key_size (~512 KiB at defaults), and cancellation is observed
# per completed batch rather than per candidate — ~177 ms at this oracle cost.
_CHUNK = 1024

EXIT_HIT = 0
EXIT_CRASH = 1
EXIT_NO_HIT = 2
#: The oracle failed its pre-sweep self-test, so no candidate was tested. Same
#: value as ``engine.auto_floor.EXIT_INCONCLUSIVE``: an unusable oracle is an
#: inconclusive run on every surface, never a "no hit".
EXIT_ORACLE_UNHEALTHY = 3
#: ``BruteForceResult.inconclusive_reason`` for a refused sweep; the same reason
#: string ``engine.auto_floor`` records for an escalation the oracle failed.
INCONCLUSIVE_REASON_ORACLE = "oracle"
#: The verdict a refused sweep reports (``engine.auto_floor.VERDICT_INCONCLUSIVE``).
VERDICT_INCONCLUSIVE = "INCONCLUSIVE"

#: Bytes of context sliced on EACH side of a hit when the Welford neighborhood
#: variance is attached (so the emitted window is ``pad + key_length + pad`` —
#: 160 bytes for a 32-byte key at this default). This is the canonical home:
#: ``engine.auto_floor``, ``api.routers.pipeline`` and ``app.tools_pipeline``
#: all import it instead of redeclaring a literal.
#:
#: Changing this default rewrites every artifact the tool emits downstream —
#: ``Hit.neighborhood_start`` / ``.neighborhood_variance`` feed
#: ``engine.vol3_emit``, which turns them into ``PATTERN_LENGTH``,
#: ``KEY_OFFSET``, the hex/wildcard pattern, ``static_ratio``, ``VTYPES``,
#: ``NEEDLE`` and the YARA ``$key`` string. So it is a *parameter*
#: (``neighborhood_pad=``, ``--neighborhood-pad``) with a pinned default rather
#: than a value anyone is free to nudge; ``tests/test_vol3_emit_golden.py``
#: holds the golden that goes red when it moves.
DEFAULT_NEIGHBORHOOD_PAD = 64

#: Historical name, kept as an alias so existing importers keep working.
NEIGHBORHOOD_PAD = DEFAULT_NEIGHBORHOOD_PAD

#: Below this many candidates ``resolve_jobs`` auto-selects serial. Spawning a
#: pool costs a process launch plus one oracle import per worker (the
#: first-party pcap oracle re-parses the whole capture in each), which a short
#: sweep never earns back.
PARALLEL_MIN_CANDIDATES = 20_000

#: Upper bound on auto-selected workers. Measured (see
#: ``tools/bench_brute_force_parallel.py``) the chunked pool saturates well
#: before this on a realistic oracle, and capping it leaves headroom for the
#: rest of the machine.
PARALLEL_MAX_JOBS = 4


def resolve_jobs(jobs: int, total_candidates: int, *, exhaustive: bool) -> int:
    """Resolve a ``jobs`` setting into an actual worker count.

    ``jobs`` semantics:

    * any explicit positive value is honoured **verbatim** — a user who asked
      for ``--jobs 1`` gets serial, and ``--jobs 16`` gets 16, no second-guessing;
    * ``0`` (and any non-positive value) means *auto*, resolved as below.

    Auto returns 1 (serial) when either:

    * ``exhaustive`` is False, or
    * ``total_candidates < PARALLEL_MIN_CANDIDATES``;

    otherwise ``max(1, min(PARALLEL_MAX_JOBS, cpu_count - 1))``.

    **Auto must never return > 1 for a non-exhaustive run.** This is a
    correctness constraint, not a performance one. ``_run_parallel`` reacts to
    the first hit by ceasing to feed new candidates and then *draining* the
    in-flight window, so how many candidates were consumed before the run
    stopped depends on worker scheduling — it is timing-dependent. That number
    is not internal: it lands in ``hits.json`` as ``total_candidates``,
    ``candidates_tested`` and ``coverage_fraction``. A first-hit run must
    therefore stay serial so the emitted artifact is byte-for-byte reproducible
    across runs. A user who explicitly passes ``--jobs N`` with ``--first-hit``
    is knowingly trading that reproducibility away; auto never makes that
    trade on their behalf.
    """
    if jobs > 0:
        return int(jobs)
    if not exhaustive:
        return 1
    if total_candidates < PARALLEL_MIN_CANDIDATES:
        return 1
    return max(1, min(PARALLEL_MAX_JOBS, (os.cpu_count() or 2) - 1))


@dataclass
class Hit:
    offset: int
    length: int
    key_hex: str
    region_index: int
    neighborhood_variance: List[float] = field(default_factory=list)
    neighborhood_start: int = 0
    #: ``engine.key_identity.copy_fields`` for a window holding a stored copy
    #: of its key (``encoding`` / ``canonical_key_hex``); empty otherwise.
    key_copy: dict = field(default_factory=dict)
    #: What the oracle says this hit matched (``describe_match()``, read through
    #: :func:`~memdiver.engine.oracle.match_info`), e.g. the pcap oracle's
    #: ``client_random``. ``None`` for an oracle that does not describe matches;
    #: the key is then left out of ``to_dict`` so such output stays unchanged.
    match: Optional[dict] = None

    def to_dict(self) -> dict:
        out = {
            "offset": int(self.offset),
            "length": int(self.length),
            "key_hex": self.key_hex,
            "region_index": int(self.region_index),
            "neighborhood_start": int(self.neighborhood_start),
            "neighborhood_variance": list(self.neighborhood_variance),
            **self.key_copy,
        }
        if self.match is not None:
            out["match"] = dict(self.match)
        return out


@dataclass
class TopKEntry:
    offset: int
    length: int
    mean_variance: float
    mean_entropy: float

    def to_dict(self) -> dict:
        return {
            "offset": int(self.offset),
            "length": int(self.length),
            "mean_variance": float(self.mean_variance),
            "mean_entropy": float(self.mean_entropy),
        }


@dataclass
class BruteForceResult:
    hits: List[Hit] = field(default_factory=list)
    total_candidates: int = 0
    verified_count: int = 0
    exhaustive: bool = True
    top_k: List[TopKEntry] = field(default_factory=list)
    #: Windows a stride-1 grid would have tested over the same regions and key
    #: sizes — the denominator of :attr:`coverage_fraction`. ``0`` means "not
    #: computed", which reads as full coverage.
    candidates_possible: int = 0
    #: The stride the grid actually stepped by. ``1`` is exhaustive.
    stride: int = 1
    #: ``OracleHealth.to_dict()`` of the pre-sweep self-test, or ``None`` when
    #: no self-test ran (``brute_force_with_oracle`` callers gate themselves).
    oracle_health: Optional[dict] = None
    #: ``"oracle"`` when the self-test failed and the sweep was refused.
    inconclusive_reason: Optional[str] = None
    #: ``MemoryBoundOracle.stats()`` when a memory-proof format oracle was given
    #: the reference memory (see :mod:`memdiver.engine.memory_bound_oracle`).
    memory_context: Optional[dict] = None

    @property
    def refused(self) -> bool:
        """True when the oracle failed its self-test and nothing was tested."""
        return self.inconclusive_reason is not None

    @property
    def exit_code(self) -> int:
        if self.refused:
            return EXIT_ORACLE_UNHEALTHY
        return EXIT_HIT if self.hits else EXIT_NO_HIT

    @property
    def candidates_tested(self) -> int:
        """Alias for :attr:`total_candidates`, named against ``candidates_possible``."""
        return self.total_candidates

    @property
    def coverage_fraction(self) -> float:
        """Fraction of the stride-1 candidate space this run actually tested.

        ``1.0`` when nothing was countable (``candidates_possible == 0``), so an
        un-instrumented result never reads as a partial search.
        """
        if self.candidates_possible <= 0:
            return 1.0
        return self.total_candidates / self.candidates_possible

    def to_dict(self) -> dict:
        hits = [h.to_dict() for h in self.hits]
        link_copies(hits)
        return {
            "hits": hits,
            "total_candidates": self.total_candidates,
            "verified_count": self.verified_count,
            "exhaustive": self.exhaustive,
            "top_k": [t.to_dict() for t in self.top_k],
            "candidates_tested": self.candidates_tested,
            "candidates_possible": int(self.candidates_possible),
            "stride": int(self.stride),
            "coverage_fraction": self.coverage_fraction,
            **self._oracle_gate_fields(),
            **({"memory_context": dict(self.memory_context)}
               if self.memory_context is not None else {}),
        }

    def _oracle_gate_fields(self) -> dict:
        """Additive self-test keys: absent when no self-test ran."""
        out: dict = {}
        if self.oracle_health is not None:
            out["oracle_health"] = dict(self.oracle_health)
        if self.refused:
            out["verdict"] = VERDICT_INCONCLUSIVE
            out["inconclusive_reason"] = self.inconclusive_reason
        return out


def load_candidates(path: Path) -> dict:
    """Load a candidates.json produced by ``memdiver search-reduce``."""
    return json.loads(Path(path).read_text())


def iter_candidate_slices(
    regions: Sequence[dict],
    reference_data: bytes,
    key_sizes: Sequence[int],
    stride: int,
) -> Iterator[Tuple[int, int, int, bytes]]:
    """Yield ``(region_index, offset, size, candidate_bytes)`` tuples.

    The iteration grid is snapped up to the first multiple of ``stride``
    ≥ the region start, so that when stride == alignment the candidate
    offsets align with the same grid the alignment filter used to keep
    the region. Regions whose first kept byte is slightly unaligned
    (common when the aligned filter keeps block-edge bytes) still get
    their aligned interior offsets tested.
    """
    if stride <= 0:
        raise ValueError("stride must be positive")
    dump_len = len(reference_data)
    for ridx, region in enumerate(regions):
        r_start = int(region["offset"])
        r_end = r_start + int(region["length"])
        for offset, size in iter_region_grid(r_start, r_end, key_sizes, stride, dump_len):
            yield ridx, offset, size, reference_data[offset:offset + size]


def count_candidate_slices(
    regions: Sequence[dict],
    reference_data: bytes,
    key_sizes: Sequence[int],
    stride: int,
) -> int:
    """Count candidates without materialising — or even enumerating — them.

    Exactly ``sum(1 for _ in iter_candidate_slices(...))``, but O(regions *
    key_sizes) instead of O(candidates): every region delegates to the
    closed-form :func:`count_region_grid` rather than stepping the grid.

    Why that matters: this runs once before every sweep purely to produce the
    progress denominator, and at the ``stride=1`` default a real corpus grid
    holds on the order of 700,000 windows. Counting them by iteration meant a
    full discard pass over the whole candidate space — hundreds of thousands of
    generator steps whose only product was a single integer — before the oracle
    saw its first candidate. The closed form returns the same integer for free.

    ``count_region_grid`` and ``iter_region_grid`` agree for every input this
    function can reach; they diverge only for ``stride < 0``, which the guard
    below rejects on the same terms :func:`iter_candidate_slices` does.
    """
    if stride <= 0:
        raise ValueError("stride must be positive")
    dump_len = len(reference_data)
    total = 0
    for region in regions:
        r_start = int(region["offset"])
        r_end = r_start + int(region["length"])
        total += count_region_grid(r_start, r_end, key_sizes, stride, dump_len)
    return total


def count_possible_candidates(
    regions: Sequence[dict],
    reference_data: bytes,
    key_sizes: Sequence[int],
) -> int:
    """Count the windows a fully exhaustive (stride-1) grid would test.

    The denominator for ``coverage_fraction``: how many ``(offset, size)``
    windows exist at all over these regions and key sizes. Coverage is NOT
    ``1 / stride`` — regions are short and the grid snaps to absolute multiples
    of the stride — so the honest ratio has to be counted, not derived.

    Delegates to :func:`count_candidate_slices` at ``stride=1`` so the
    denominator is produced by the very function that produces the numerator:
    the two can never drift apart under a future change to the grid math.
    """
    return count_candidate_slices(regions, reference_data, key_sizes, 1)


def _load_neighborhood_variance(
    state_path: Path,
    offset: int,
    length: int,
    *,
    neighborhood_pad: int = DEFAULT_NEIGHBORHOOD_PAD,
) -> Tuple[int, List[float]]:
    """Slice the hit's neighborhood variance from a mmap'd m2.npy.

    ``neighborhood_pad`` bytes of context are taken on each side of the hit;
    the default is :data:`DEFAULT_NEIGHBORHOOD_PAD`.
    """
    state = json.loads(Path(state_path).read_text())
    n = int(state.get("num_dumps", 0))
    if n == 0:
        return offset, []
    m2 = np.load(state["m2_path"], mmap_mode="r")
    try:
        start = max(0, offset - neighborhood_pad)
        end = min(len(m2), offset + length + neighborhood_pad)
        # ``.astype`` materializes an independent copy, so the mapping can be
        # released immediately below.
        slice_variance = (m2[start:end].astype(np.float32) / float(n))
    finally:
        # Release the mmap fd now — this runs once per hit; leaving it to GC
        # accumulates open mappings across an exhaustive many-hit run.
        mm = getattr(m2, "_mmap", None)
        if mm is not None:
            mm.close()
    return start, slice_variance.tolist()


def _build_top_k(regions: Sequence[dict], k: int) -> List[TopKEntry]:
    ranked = sorted(
        regions,
        key=lambda r: (float(r.get("mean_variance", 0.0)), float(r.get("mean_entropy", 0.0))),
        reverse=True,
    )
    return [
        TopKEntry(
            offset=int(r["offset"]),
            length=int(r["length"]),
            mean_variance=float(r.get("mean_variance", 0.0)),
            mean_entropy=float(r.get("mean_entropy", 0.0)),
        )
        for r in ranked[:k]
    ]


_WORKER_ORACLE: Optional[OracleFn] = None


def _worker_init(oracle_path: str, oracle_config: dict) -> None:
    global _WORKER_ORACLE
    # First, before any work: this pool can be nested two deep (a pipeline
    # worker runs the sweep, and these are its children). A SIGKILL of the
    # server leaves those grandchildren orphaned on a candidate sweep, holding
    # every core they were given, so they need the same watchdog the
    # TaskManager arms on its own pool and Manager.
    install_parent_death_watchdog()
    # sandbox=False: run_brute_force() validates the oracle exactly once in the
    # parent (validate_oracle_sandboxed, before the serial/parallel split), so
    # this invariant is genuinely established for BOTH branches. The W pool
    # workers must NOT each re-spawn a redundant validation subprocess on this
    # hot startup path.
    # audited=True: the parent logged this file's sha256 when it loaded it; the
    # workers (no logging setup: Python's last-resort handler) log it at DEBUG.
    _WORKER_ORACLE = load_oracle(Path(oracle_path), oracle_config, sandbox=False,
                                 audited=True)


#: ``(region_index, offset, size)`` -> the oracle's ``match_info`` for that hit.
MatchMap = Dict[Tuple[int, int, int], dict]


def _verify_one(
    oracle: OracleFn, offset: int, candidate: bytes,
) -> Tuple[bool, Optional[dict]]:
    """One oracle call: ``(ok, match_info)``. The oracle must not kill the loop."""
    try:
        ok = bool(oracle(candidate))
    except Exception as exc:
        logger.debug("oracle raised at offset 0x%x: %s", offset, exc)
        return False, None
    # Read right after the call that matched, while the oracle still holds it.
    return ok, (match_info(oracle) if ok else None)


def _worker_verify(
    job: Tuple[int, int, int, bytes],
) -> Tuple[int, int, int, bool, Optional[dict]]:
    ridx, offset, size, candidate = job
    ok, match = _verify_one(_WORKER_ORACLE, offset, candidate)  # type: ignore[arg-type]
    return ridx, offset, size, ok, match


def _worker_verify_chunk(
    jobs: List[Tuple[int, int, int, bytes]],
) -> List[Tuple[int, int, int, bool, Optional[dict]]]:
    """Verify a batch of candidates in one pool round-trip.

    Semantically identical to calling ``_worker_verify`` once per element —
    same per-candidate try/except -> ``ok = False`` fallback, same debug log —
    it only amortises the IPC cost over the batch. Results are returned in
    submission order so the caller can emit hits/progress deterministically.
    """
    return [_worker_verify(job) for job in jobs]


def _record_hit(
    hits: List[Tuple[int, int, int]],
    matches: Optional[MatchMap],
    ridx: int, offset: int, size: int, match: Optional[dict],
    progress_callback: ProgressFn,
) -> None:
    """Append one confirmed hit and announce it (shared by serial and parallel)."""
    hits.append((ridx, offset, size))
    extra = {"offset": int(offset), "size": int(size), "region_index": int(ridx)}
    if match is not None:
        extra["match"] = match
        if matches is not None:
            matches[(ridx, offset, size)] = match
    safe_emit(
        progress_callback,
        ProgressEvent(
            stage="brute_force:hit",
            pct=-1.0,
            msg=f"hit @ 0x{offset:x} size={size}",
            extra=extra,
        ),
    )


def _take_chunk(
    jobs_iter: Iterator[Tuple[int, int, int, bytes]], chunk: int
) -> List[Tuple[int, int, int, bytes]]:
    """Pull at most ``chunk`` candidates off the generator (lazily, no drain)."""
    batch: List[Tuple[int, int, int, bytes]] = []
    for job in jobs_iter:
        batch.append(job)
        if len(batch) >= chunk:
            break
    return batch


def _run_serial(
    jobs: Iterator[Tuple[int, int, int, bytes]],
    oracle: OracleFn,
    exhaustive: bool,
    *,
    total_estimate: int = 0,
    progress_callback: ProgressFn = noop_progress,
    cancel_event: Optional[object] = None,
    matches: Optional[MatchMap] = None,
) -> Tuple[List[Tuple[int, int, int]], int]:
    """Verify *jobs* in-process. ``matches`` (optional) collects ``match_info``."""
    hits: List[Tuple[int, int, int]] = []
    total = 0
    for (ridx, offset, size, candidate), verify in _screened_jobs(jobs, oracle):
        if total % _PROGRESS_EVERY == 0:
            check_cancel(cancel_event)
        total += 1
        if verify is None:  # screened out by the oracle's prescreen
            ok, match = False, None
        else:
            ok, match = _verify_one(verify, offset, candidate)
        if ok:
            _record_hit(hits, matches, ridx, offset, size, match, progress_callback)
            if not exhaustive:
                break
        if total % _PROGRESS_EVERY == 0:
            pct = (total / total_estimate) if total_estimate > 0 else -1.0
            safe_emit(
                progress_callback,
                ProgressEvent(
                    stage="brute_force:progress",
                    pct=pct,
                    msg=f"tried={total} hits={len(hits)}",
                    extra={"tried": total, "hits": len(hits),
                           "total": total_estimate},
                ),
            )
    return hits, total


#: Candidates screened per batch by an oracle exposing ``prescreen`` (a
#: :class:`memdiver.engine.memory_bound_oracle.MemoryBoundOracle`). Large enough
#: for numpy to amortise, small enough that cancellation stays prompt.
_SCREEN_CHUNK = 16384


def _screened_jobs(
    jobs: Iterator[Tuple[int, int, int, bytes]], oracle: OracleFn,
) -> Iterator[Tuple[Tuple[int, int, int, bytes], Optional[OracleFn]]]:
    """Pair each job with the callable that verifies it, ``None`` when screened out.

    An oracle without ``prescreen`` verifies every job itself; one with it
    screens a batch at once and verifies only what it admitted.
    """
    prescreen = getattr(oracle, "prescreen", None)
    if not callable(prescreen):
        for job in jobs:
            yield job, oracle
        return
    verify = oracle.verify_admitted  # type: ignore[attr-defined]
    while True:
        batch = _take_chunk(jobs, _SCREEN_CHUNK)
        if not batch:
            return
        for job, admitted in zip(batch, prescreen([job[3] for job in batch])):
            yield job, verify if admitted else None


def _rejected_jobs(
    jobs: Iterator[Tuple[int, int, int, bytes]], oracle: MemoryBoundOracle,
) -> Iterator[Tuple[int, int, int, bytes]]:
    """The jobs a non-exact screen dropped, re-decided batch by batch (uncounted)."""
    while True:
        batch = _take_chunk(jobs, _SCREEN_CHUNK)
        if not batch:
            return
        for job, rejected in zip(batch, oracle.fallback_rejects([job[3] for job in batch])):
            if rejected:
                yield job


def _rank_ordered_slices(
    regions: Sequence[dict], reference_data: bytes, key_sizes: Sequence[int], stride: int,
) -> Iterator[Tuple[int, int, int, bytes]]:
    """:func:`iter_candidate_slices` with the regions in rank order (strongest first).

    Region indices stay those of *regions*; within a region, windows keep
    their offset order. A region without a ``score`` scores 0.
    """
    order = strongest_first([float(r.get("score") or 0.0) for r in regions],
                            [int(r["offset"]) for r in regions])
    dump_len = len(reference_data)
    for ridx in order:
        r_start = int(regions[ridx]["offset"])
        r_end = r_start + int(regions[ridx]["length"])
        for offset, size in iter_region_grid(r_start, r_end, key_sizes, stride, dump_len):
            yield ridx, offset, size, reference_data[offset:offset + size]


def _screen_fallback_hits(
    regions: Sequence[dict], reference_data: bytes, oracle: OracleFn,
    raw_hits: List[Tuple[int, int, int]], *, key_sizes: Sequence[int], stride: int,
    exhaustive: bool, expected_keys: Optional[int], fallback_budget: Optional[int],
    cancel_event: Optional[object],
) -> List[Tuple[int, int, int]]:
    """Hits the unscreened fallback (``engine.screen_fallback``) adds to a screened sweep.

    The rejects are re-tested strongest region first (:func:`_rank_ordered_slices`).
    """
    if not isinstance(oracle, MemoryBoundOracle):
        return []
    known = {canonical_key(oracle, reference_data[off:off + size]) for _, off, size in raw_hits}
    proven, _ = run_screen_fallback(
        _rejected_jobs(_rank_ordered_slices(regions, reference_data, key_sizes, stride), oracle),
        lambda job: job[3], oracle, known_keys=known, expected_keys=expected_keys,
        budget=fallback_budget, stop_at_first=not exhaustive, cancel_event=cancel_event)
    return [(ridx, off, size) for ridx, off, size, _ in proven]


def _key_copy(oracle: OracleFn, window: bytes) -> dict:
    """The copy marking of a verified window (``engine.key_identity``)."""
    return copy_fields(window, canonical_key(oracle, window))


def _run_parallel(
    jobs_iter: Iterator[Tuple[int, int, int, bytes]],
    oracle_path: Path,
    oracle_config: dict,
    jobs: int,
    exhaustive: bool,
    *,
    total_estimate: int = 0,
    progress_callback: ProgressFn = noop_progress,
    cancel_event: Optional[object] = None,
    chunk: int = _CHUNK,
    matches: Optional[MatchMap] = None,
) -> Tuple[List[Tuple[int, int, int]], int]:
    """Stream candidates through a process pool with bounded back-pressure.

    ``matches`` (optional) collects each hit's ``match_info``, which the
    workers read right after the matching call and send back with the result.

    Rather than eagerly submitting one Future per candidate (which would
    pickle the entire candidate space — each job carries its candidate
    bytes — into the pool at once), this keeps at most ``max_in_flight``
    Futures outstanding: it primes the window, then submits the next
    batch only as an earlier one completes. Memory therefore stays
    bounded like the serial path. ``total_estimate`` is only used for the
    progress percentage. Hit *ordering* is normalized by the caller (sorted by
    offset), so the non-deterministic completion order no longer leaks into the
    result; on the first non-exhaustive hit this path stops feeding new
    candidates and drains the current in-flight window (rather than cancelling
    immediately), so the caller can pick the lowest-offset hit deterministically.

    ``chunk`` candidates travel per Future (see ``_CHUNK``). It is a pure
    throughput knob: batching changes neither the set of candidates verified in
    exhaustive mode nor the sorted hit list the caller produces.
    """
    hits: List[Tuple[int, int, int]] = []
    completed = 0
    total = total_estimate
    chunk = max(1, int(chunk))
    # A small multiple of the worker count keeps every worker fed while
    # capping how many candidate-byte payloads are resident at once. NOTE: the
    # window now counts CHUNKS, not candidates, so peak resident candidate bytes
    # are jobs * 4 * chunk * key_size — larger than the pre-chunking
    # jobs * 4 * key_size, but still a constant bound independent of the
    # candidate-space size (e.g. 4 jobs * 4 * 256 * 32B ≈ 128 KiB).
    max_in_flight = max(1, jobs * 4)
    ctx = get_context("spawn")
    with ProcessPoolExecutor(
        max_workers=jobs,
        mp_context=ctx,
        initializer=_worker_init,
        initargs=(str(oracle_path), oracle_config),
    ) as pool:
        in_flight = set()
        draining = False  # set on the first non-exhaustive hit
        try:
            # Prime the in-flight window, one batch per slot.
            while len(in_flight) < max_in_flight:
                batch = _take_chunk(jobs_iter, chunk)
                if not batch:
                    break
                in_flight.add(pool.submit(_worker_verify_chunk, batch))

            while in_flight:
                done, in_flight = wait(in_flight, return_when=FIRST_COMPLETED)
                for fut in done:
                    check_cancel(cancel_event)
                    results = fut.result()
                    completed += len(results)
                    # Walk the batch in submission order so hit and progress
                    # events keep the same sequence a per-candidate dispatch
                    # would have produced within the batch.
                    for ridx, offset, size, ok, match in results:
                        if not ok:
                            continue
                        _record_hit(hits, matches, ridx, offset, size, match,
                                    progress_callback)
                        # Non-exhaustive: stop feeding new candidates but let the
                        # current in-flight window finish, so the caller can pick
                        # the lowest-offset hit deterministically instead of
                        # whichever future happened to complete first.
                        if not exhaustive:
                            draining = True
                    if completed % _PROGRESS_EVERY < len(results):
                        pct = (completed / total) if total > 0 else -1.0
                        safe_emit(
                            progress_callback,
                            ProgressEvent(
                                stage="brute_force:progress",
                                pct=pct,
                                msg=f"tried={completed}/{total} hits={len(hits)}",
                                extra={"tried": completed, "hits": len(hits),
                                       "total": total},
                            ),
                        )
                if not draining:
                    # Refill the window: submit one new batch per slot freed
                    # by the just-completed Futures.
                    while len(in_flight) < max_in_flight:
                        batch = _take_chunk(jobs_iter, chunk)
                        if not batch:
                            break
                        in_flight.add(pool.submit(_worker_verify_chunk, batch))
        except Cancelled:
            for pending in in_flight:
                pending.cancel()
            raise
        # best-effort cancel: already-running workers will finish, but
        # queued-but-unstarted futures drop without invoking the oracle.
        for pending in in_flight:
            pending.cancel()
    return hits, completed


def brute_force_with_oracle(
    regions: Sequence[dict],
    reference_data: bytes,
    oracle: OracleFn,
    *,
    key_sizes: Sequence[int] = (32,),
    stride: int = 1,
    exhaustive: bool = True,
    top_k: int = 10,
    expected_keys: Optional[int] = None,
    fallback_budget: Optional[int] = None,
    progress_callback: ProgressFn = noop_progress,
    cancel_event: Optional[object] = None,
) -> BruteForceResult:
    """Iterate candidates through a pre-loaded oracle callable.

    Used by run_nsweep so the oracle is loaded exactly once across all
    N values. Does NOT attach neighborhood variance — callers that
    need it should invoke ``_load_neighborhood_variance`` themselves.
    *expected_keys* / *fallback_budget* drive the screen fallback of a
    memory-proof oracle (``engine.screen_fallback``), as in :func:`run_brute_force`.
    """
    # The exact candidate total, from the closed-form grid count — no pass over
    # the candidate space at all, so the ~700k-window stride-1 grid costs nothing
    # to size up front. The oracle (the expensive part) then runs exactly once
    # per candidate, on a fresh generator.
    total_estimate = count_candidate_slices(regions, reference_data, key_sizes, stride)
    oracle = bind_memory_context(oracle, reference_data)
    safe_emit(
        progress_callback,
        ProgressEvent(
            stage="brute_force:start",
            pct=0.0,
            msg=f"candidates={total_estimate}",
            extra={"total": total_estimate},
        ),
    )
    matches: MatchMap = {}
    raw_hits, total = _run_serial(
        iter_candidate_slices(regions, reference_data, key_sizes, stride),
        oracle,
        exhaustive,
        total_estimate=total_estimate,
        progress_callback=progress_callback,
        cancel_event=cancel_event,
        matches=matches,
    )
    raw_hits += _screen_fallback_hits(
        regions, reference_data, oracle, raw_hits, key_sizes=key_sizes, stride=stride,
        exhaustive=exhaustive, expected_keys=expected_keys,
        fallback_budget=fallback_budget, cancel_event=cancel_event)
    # Deterministic ordering: the emitted plugin anchors on hits[0], so sort by
    # (offset, region_index, size) regardless of discovery order — identical
    # inputs must always yield an identical plugin.
    raw_hits.sort(key=lambda h: (h[1], h[0], h[2]))
    hits = [
        Hit(
            offset=offset,
            length=size,
            key_hex=reference_data[offset:offset + size].hex(),
            region_index=ridx,
            key_copy=_key_copy(oracle, reference_data[offset:offset + size]),
            match=matches.get((ridx, offset, size)),
        )
        for ridx, offset, size in raw_hits
    ]
    result = BruteForceResult(
        hits=hits,
        total_candidates=total,
        verified_count=len(hits),
        exhaustive=exhaustive,
        candidates_possible=count_possible_candidates(
            regions, reference_data, key_sizes
        ),
        stride=stride,
    )
    result.memory_context = _memory_context_stats(oracle)
    if not hits:
        result.top_k = _build_top_k(regions, top_k)
    return result


def _memory_context_stats(oracle: OracleFn) -> Optional[dict]:
    """The bound oracle's ``memory_context`` record, or None for any other oracle."""
    return oracle.stats() if isinstance(oracle, MemoryBoundOracle) else None


def run_brute_force(
    candidates_path: Path,
    reference_data: bytes,
    oracle_path: Path,
    *,
    oracle_config_path: Optional[Path] = None,
    oracle_config: Optional[dict] = None,
    oracle_trusted: bool = False,
    key_sizes: Sequence[int] = (32,),
    stride: int = 1,
    jobs: int = 0,
    exhaustive: bool = True,
    state_path: Optional[Path] = None,
    top_k: int = 10,
    neighborhood_pad: int = DEFAULT_NEIGHBORHOOD_PAD,
    expected_keys: Optional[int] = None,
    fallback_budget: Optional[int] = None,
    progress_callback: ProgressFn = noop_progress,
    cancel_event: Optional[object] = None,
) -> BruteForceResult:
    """Iterate candidates through ``--oracle`` and return a BruteForceResult.

    A memory-proof oracle's screen is a locator, so when the screened sweep
    proves fewer distinct keys than *expected_keys* (none, when unset) the
    screen-rejected candidates are re-tested unscreened within
    *fallback_budget* oracle calls (``engine.screen_fallback``); the record is
    ``memory_context["screen_fallback"]``.

    ``jobs`` defaults to ``0`` = auto: :func:`resolve_jobs` picks serial for a
    small or non-exhaustive sweep and a small worker pool for a large exhaustive
    one. Any explicit positive value is honoured verbatim.

    ``oracle_config`` may be passed in-process to bypass the TOML load (used by
    the first-party builtin resource oracles — e.g. the pcap oracle — whose spec
    is assembled programmatically rather than read from a user file). Set
    ``oracle_trusted`` for such first-party oracles to skip the untrusted-code
    load sandbox: the builtin is our own code and the resource it reads (a pcap)
    is data, not executable — only user-supplied ``--oracle`` scripts need the
    sandbox.

    ``neighborhood_pad`` (default :data:`DEFAULT_NEIGHBORHOOD_PAD`) is the
    per-side context width attached to each hit when ``state_path`` is given.
    It propagates into every emitted vol3/YARA artifact, so it is pinned by
    default and only ever moved deliberately.
    """
    payload = load_candidates(candidates_path)
    regions: List[dict] = payload.get("regions", [])
    if oracle_config is None:
        oracle_config = load_oracle_config(oracle_config_path)

    # Validate the oracle ONCE here in the parent, before the serial/parallel
    # split, so every path is covered — including the parallel branch whose
    # workers load with sandbox=False. This is the single parent-side chokepoint
    # that establishes the "validated upstream" invariant _worker_init relies on;
    # without it, ``--jobs N`` would run untrusted oracle code in W workers with
    # the load-time sandbox fully bypassed. Raises OracleLoadError on hang/OOM/
    # crash BEFORE any worker (or serial load) touches the oracle. The ok-cache
    # in engine.oracle dedups this against the serial branch's own load.
    # Trusted first-party oracles (builtin resource oracles) skip this: they are
    # not untrusted user code, and sandboxing a large-pcap parse under the tight
    # wall-clock/mem caps would misclassify a slow parse as a hang.
    if not oracle_trusted:
        validate_oracle_sandboxed(oracle_path, oracle_config)

    # Gate the oracle BEFORE any candidate reaches it: an oracle that accepts
    # random input would turn every candidate into a "verified" hit and the
    # emit stage would build a plugin around noise. Loaded in the parent on
    # both paths (the serial branch below reuses this instance; parallel
    # workers still load their own).
    oracle = load_oracle(oracle_path, oracle_config, sandbox=False)
    # A memory-proof format oracle (derived-state, packet-residue) proves from
    # the memory the candidate came from: bind the reference bytes once, before
    # the self-test, so the gate probes the same oracle the sweep runs.
    oracle = bind_memory_context(oracle, reference_data)
    health = _pre_sweep_oracle_health(oracle, reference_data, key_sizes)
    if not health.healthy:
        return _refused_result(regions, reference_data, key_sizes, stride,
                               exhaustive, health.to_dict())

    # The exact candidate total, from the closed-form grid count — computed in
    # O(regions * key_sizes) rather than by walking the grid. The dispatch below
    # then streams a fresh generator (serial iterates it directly; the parallel
    # path keeps its bounded in-flight window). Count matches the run exactly
    # because count_region_grid is the proven closed form of iter_region_grid,
    # and both sides see identical inputs.
    total_estimate = count_candidate_slices(regions, reference_data, key_sizes, stride)
    # Resolve auto (jobs=0) now that the exact candidate total is known; an
    # explicit positive jobs passes through untouched.
    resolved_jobs = resolve_jobs(jobs, total_estimate, exhaustive=exhaustive)
    if isinstance(oracle, MemoryBoundOracle):
        # The bound memory (and its screen index) lives in this process; a pool
        # worker would have to re-read the dump. The screen makes serial fast.
        resolved_jobs = 1
    safe_emit(
        progress_callback,
        ProgressEvent(
            stage="brute_force:start",
            pct=0.0,
            msg=f"candidates={total_estimate} jobs={resolved_jobs}",
            extra={"total": total_estimate, "jobs": resolved_jobs},
        ),
    )

    job_iter = iter_candidate_slices(regions, reference_data, key_sizes, stride)
    matches: MatchMap = {}
    if resolved_jobs > 1 and total_estimate > 1:
        raw_hits, total = _run_parallel(
            job_iter, oracle_path, oracle_config, resolved_jobs, exhaustive,
            total_estimate=total_estimate,
            progress_callback=progress_callback,
            cancel_event=cancel_event,
            matches=matches,
        )
    else:
        # The instance loaded (unsandboxed, already validated above) for the
        # pre-sweep self-test is the one the serial sweep runs.
        raw_hits, total = _run_serial(
            job_iter, oracle, exhaustive,
            total_estimate=total_estimate,
            progress_callback=progress_callback,
            cancel_event=cancel_event,
            matches=matches,
        )
    raw_hits += _screen_fallback_hits(
        regions, reference_data, oracle, raw_hits, key_sizes=key_sizes, stride=stride,
        exhaustive=exhaustive, expected_keys=expected_keys,
        fallback_budget=fallback_budget, cancel_event=cancel_event)

    # Deterministic ordering: the emitted plugin anchors on hits[0], so sort by
    # (offset, region_index, size) regardless of discovery order (serial
    # iteration vs parallel completion) — identical inputs must always yield an
    # identical plugin.
    raw_hits.sort(key=lambda h: (h[1], h[0], h[2]))
    hits: List[Hit] = []
    for ridx, offset, size in raw_hits:
        neighborhood_start = offset
        neighborhood: List[float] = []
        if state_path is not None:
            try:
                neighborhood_start, neighborhood = _load_neighborhood_variance(
                    state_path, offset, size, neighborhood_pad=neighborhood_pad,
                )
            except Exception as exc:
                logger.warning("could not load neighborhood variance: %s", exc)
        hits.append(
            Hit(
                offset=offset,
                length=size,
                key_hex=reference_data[offset:offset + size].hex(),
                region_index=ridx,
                neighborhood_variance=neighborhood,
                neighborhood_start=neighborhood_start,
                key_copy=_key_copy(oracle, reference_data[offset:offset + size]),
                match=matches.get((ridx, offset, size)),
            )
        )

    result = BruteForceResult(
        hits=hits,
        total_candidates=total,
        verified_count=len(hits),
        exhaustive=exhaustive,
        candidates_possible=count_possible_candidates(
            regions, reference_data, key_sizes
        ),
        stride=stride,
    )
    result.oracle_health = health.to_dict()
    result.memory_context = _memory_context_stats(oracle)
    if not hits:
        result.top_k = _build_top_k(regions, top_k)
    return result


def _pre_sweep_oracle_health(oracle: OracleFn, reference_data: bytes,
                             key_sizes: Sequence[int]):
    """Run ``auto_floor.sweep_oracle_self_test`` at the sweep's first key size."""
    # Imported here: engine.auto_floor imports this module at load time.
    from memdiver.engine.auto_floor import sweep_oracle_self_test

    key_size = int(key_sizes[0]) if len(key_sizes) else 32
    return sweep_oracle_self_test(oracle, reference_data, key_size=key_size)


def _refused_result(regions: Sequence[dict], reference_data: bytes,
                    key_sizes: Sequence[int], stride: int, exhaustive: bool,
                    oracle_health: dict) -> BruteForceResult:
    """A sweep that never ran because the oracle failed its self-test."""
    return BruteForceResult(
        exhaustive=exhaustive,
        candidates_possible=count_possible_candidates(
            regions, reference_data, key_sizes
        ),
        stride=stride,
        oracle_health=oracle_health,
        inconclusive_reason=INCONCLUSIVE_REASON_ORACLE,
    )


def write_result(result: BruteForceResult, hits_path: Path) -> Path:
    hits_path = Path(hits_path)
    hits_path.parent.mkdir(parents=True, exist_ok=True)
    hits_path.write_text(json.dumps(result.to_dict(), indent=2))
    return hits_path

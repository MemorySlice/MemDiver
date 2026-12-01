"""Allocator-agnostic pieces of a heap-block ``search-reduce`` producer.

A heap-block producer (Android Scudo: :mod:`memdiver.app.tools_pipeline_android`;
Windows segment / NT heap: :mod:`memdiver.app.tools_pipeline_windows`; Go heap:
:mod:`memdiver.app.goheap_reduce`) builds a
block consensus, gives every block of ONE reference dump a verdict and writes
the kept blocks as ``candidates.json`` in the reference's flat ``"vas"`` view.
Validation of the inputs, the offset translation that proves each region names
the judged bytes, the window estimate and the live stage summary do not depend
on the allocator and live here. Refusal codes are namespaced per method
(``scudo.*``, ``winheap.*``, ``goheap.*``) through :class:`MethodLabels`.
"""

from __future__ import annotations

import logging
from collections import Counter
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from memdiver.core.service_errors import (
    CapabilityError,
    ErrorCategory,
    FileNotFoundServiceError,
    UnsupportedFormatError,
)

from ._pipeline_common import _dump_json, _ensure_dir
from ._progress import _emit, _experiment_check_cancelled
from .heap_methods import MethodLabels
from .tools_consensus import _single_cohort

logger = logging.getLogger("memdiver.app.heap_block_reduce")

__all__ = [
    "CANDIDATES_FILENAME",
    "ESTIMATE_STRIDE",
    "SKIP_NOT_CAPTURED",
    "SKIP_NOT_CONTIGUOUS",
    "SKIP_BYTES_MISMATCH",
    "SKIP_REASONS",
    "MethodLabels",
    "validated_key_sizes",
    "validate_block_dumps",
    "refuse_truncated",
    "truncation_cutoff",
    "region_row",
    "translate_regions",
    "count_windows",
    "stage_end_extra",
    "summary_with_method",
    "BUDGET_SUGGESTIONS",
    "ReduceStage",
    "reference_regions",
    "verified_block_regions",
    "not_judged_record",
    "consensus_record",
    "totals_record",
    "write_candidates",
]

#: Name of the artifact written into ``output_dir`` -- the same file name
#: ``search_reduce`` writes, because it is the same contract.
CANDIDATES_FILENAME = "candidates.json"

#: brute-force's grid step the window estimate is quoted for (every offset).
ESTIMATE_STRIDE = 1

#: Why a kept block did not become a region. Each is a translation guard that
#: should never fire on an intact capture; a non-zero count is reported.
SKIP_NOT_CAPTURED = "not_captured"
SKIP_NOT_CONTIGUOUS = "not_contiguous"
SKIP_BYTES_MISMATCH = "bytes_mismatch"
SKIP_REASONS = (SKIP_NOT_CAPTURED, SKIP_NOT_CONTIGUOUS, SKIP_BYTES_MISMATCH)

#: What an over-budget refusal suggests. No region filter among these: a heap
#: method refuses one.
BUDGET_SUGGESTIONS = (
    "use fewer dumps, raise MEMDIVER_MEMORY_BUDGET_MB / max_rss_mb, or pass "
    "force to override."
)


# --------------------------------------------------------------------------
# Input validation
# --------------------------------------------------------------------------


def validated_key_sizes(key_sizes: Sequence[int], labels: MethodLabels) -> Tuple[int, ...]:
    code = labels.code("invalid_key_sizes")
    try:
        sizes = tuple(int(k) for k in key_sizes)
    except (TypeError, ValueError) as exc:
        raise CapabilityError(
            f"key_sizes must be positive integers: {exc}",
            category=ErrorCategory.INVALID_INPUT, code=code,
        ) from exc
    if not sizes or any(k <= 0 for k in sizes):
        raise CapabilityError(
            f"key_sizes must be one or more positive integers, got {list(sizes)}",
            category=ErrorCategory.INVALID_INPUT, code=code)
    return tuple(sorted(set(sizes)))


def _require_distinct_msl_files(paths: Sequence[str], labels: MethodLabels) -> None:
    """Validate the native MSL paths and reject duplicates.

    Resolve paths before checking for duplicates. Including the same
    capture twice would incorrectly count its blocks as shared evidence.
    """
    from memdiver.core.dump_source import open_dump

    seen: Dict[Path, str] = {}
    for raw in paths:
        path = Path(raw)
        if not path.is_file():
            raise FileNotFoundServiceError(f"dump not found: {raw}",
                                           code=labels.code("dump_not_found"))
        resolved = path.resolve()
        if resolved in seen:
            raise CapabilityError(
                f"the same dump is named twice ({seen[resolved]} and {raw}); "
                "a dump compared with itself makes its own per-run values look "
                "shared, so they would be dropped. Name every run once.",
                category=ErrorCategory.INVALID_INPUT, code=labels.code("duplicate_dumps"))
        seen[resolved] = raw
        # Constructing a source only probes the magic; nothing is opened.
        fmt = getattr(open_dump(path), "format_name", "")
        if fmt != "msl":
            raise UnsupportedFormatError(
                f"{raw} is a {fmt or 'unrecognised'} dump; {labels.title} "
                f"reads native .msl dumps only ({labels.msl_reason})",
                code=labels.code("not_msl"))


def _reference_index(paths: Sequence[str], reference_path: str,
                     labels: MethodLabels) -> int:
    """Return the reference dump's index among the resolved input paths."""
    target = Path(reference_path).resolve()
    for i, raw in enumerate(paths):
        if Path(raw).resolve() == target:
            return i
    raise FileNotFoundServiceError(
        f"reference dump is not one of the named dumps: {reference_path}; "
        "the reference must be part of the consensus it is reduced against",
        code=labels.code("reference_not_in_dumps"))


def validate_block_dumps(
    dump_paths: Sequence[str],
    reference_path: str,
    key_sizes: Sequence[int],
    labels: MethodLabels,
    mixed_ok: bool = False,
) -> Tuple[Tuple[int, ...], int, Optional[str]]:
    """Every refusal that needs no heap read, as ``(sizes, ref_index, cohort)``.

    Shared by the producers and the web router: the web answers a bad request
    before it starts a worker, and both give the same refusal codes.
    """
    paths = [str(p) for p in dump_paths]
    if len(paths) < 2:
        raise CapabilityError(
            f"Need at least 2 dumps to build a consensus, got {len(paths)}",
            category=ErrorCategory.INVALID_INPUT, code=labels.code("too_few_dumps"))
    sizes = validated_key_sizes(key_sizes, labels)
    _require_distinct_msl_files(paths, labels)
    ref_index = _reference_index(paths, reference_path, labels)
    return sizes, ref_index, _single_cohort(paths, mixed_ok)


def refuse_truncated(source: Any, reference_path: str, labels: MethodLabels) -> None:
    """Refuse a reference whose ``read_all()`` offsets drift from the VAS map.

    ``brute-force`` slices windows out of ``read_all()``, which concatenates
    :meth:`MslReader.run_span` bytes per captured run; ``va_to_vas_offset``
    advances by each run's NOMINAL length. The two agree exactly when every run
    holds all its bytes. A container truncated mid-payload breaks that, and
    every region behind the short run would point at the wrong bytes.
    """
    reader = source.get_reader()
    index = reader.captured_run_index()
    short = [run for run in index.runs if reader.run_span(run) != run.length]
    if short:
        first = min(short, key=lambda run: run.vas_offset)
        raise CapabilityError(
            f"reference dump {reference_path} is truncated: {len(short)} captured "
            f"run(s) hold fewer bytes than their pages (first at vas offset "
            f"{first.vas_offset:#x}, VA {first.va_start:#x}), so the flat offsets "
            "brute-force reads would not line up behind it; re-acquire the dump",
            category=ErrorCategory.PRECONDITION, code=labels.code("reference_truncated"),
            details={"short_runs": len(short), "first_vas_offset": first.vas_offset})


def truncation_cutoff(source: Any) -> Optional[int]:
    """The flat ``"vas"`` offset from which ``read_all()`` drifts, ``None`` when it never does.

    The first captured run holding fewer bytes than its pages (see
    :func:`refuse_truncated`): every offset before it reads the same bytes in
    ``read_all()`` as through the VAS map, every offset from it on may not. A
    producer that can confine its regions to the bytes before it keeps them
    instead of refusing the whole reference.
    """
    reader = source.get_reader()
    index = reader.captured_run_index()
    short = [run.vas_offset for run in index.runs if reader.run_span(run) != run.length]
    return min(short) if short else None


# --------------------------------------------------------------------------
# Regions and the report around them
# --------------------------------------------------------------------------


def region_row(verdict: Any, offset: int, run: Any = None) -> Dict[str, Any]:
    """One ``candidates.json`` region. ``offset``/``length`` are all brute-force needs.

    ``offset`` is the BLOCK's flat offset. Without ``run`` the region is the
    whole block; with one (a
    :class:`~memdiver.engine.chunk_window_refine.RefinedRun`) it is that run of
    the block, and ``chunk_va`` / ``chunk_offset`` / ``chunk_length`` say where
    in which block it lies.

    ``mean_variance`` and ``row`` are present only for a block paired across
    the dumps: brute-force ranks its zero-hit ``top_k`` with
    ``float(region.get("mean_variance", 0.0))``, which an explicit ``null``
    would crash, and an unpaired block has no cross-dump variance to report.
    ``mean_entropy`` (read by the same ranking) is present only for a run the
    entropy gate scored.
    """
    start = run.start if run is not None else 0
    row: Dict[str, Any] = {
        "offset": int(offset) + start,
        "length": run.length if run is not None else verdict.length,
        "va": hex(verdict.va + start),
        "signature": verdict.chunk.sig,
        "selected_as": verdict.verdict,
    }
    if run is not None:
        row["chunk_va"] = hex(verdict.va)
        row["chunk_offset"] = start
        row["chunk_length"] = verdict.length
        if run.mean_entropy is not None:
            row["mean_entropy"] = round(float(run.mean_entropy), 4)
    if verdict.row_key is not None:
        row["row"] = verdict.row_key
    if verdict.mean_variance is not None:
        row["mean_variance"] = round(float(verdict.mean_variance), 2)
    return row


def translate_regions(source: Any, kept: Sequence[Any],
                      runs: Optional[Sequence[Sequence[Any]]] = None,
                      ) -> Tuple[List[Dict[str, Any]], Counter]:
    """``(regions, skipped)``: kept blocks as verified flat ``"vas"`` regions.

    ``runs`` (window refinement, one list per kept block) replaces each block
    by its surviving runs; a block without one yields nothing. The WHOLE block
    is verified either way, so a run can never name bytes the block does not hold.
    """
    regions: List[Dict[str, Any]] = []
    skipped: Counter = Counter()
    for index, verdict in enumerate(kept):
        block_runs = runs[index] if runs is not None else None
        if block_runs is not None and not block_runs:
            continue
        offset = source.va_to_vas_offset(verdict.va)
        if offset is None:
            skipped[SKIP_NOT_CAPTURED] += 1
            continue
        last = source.va_to_vas_offset(verdict.va + verdict.length - 1)
        if last != offset + verdict.length - 1:
            skipped[SKIP_NOT_CONTIGUOUS] += 1
            continue
        if source.read_range(offset, verdict.length) != verdict.chunk.data:
            skipped[SKIP_BYTES_MISMATCH] += 1
            continue
        if block_runs is None:
            regions.append(region_row(verdict, offset))
        else:
            regions.extend(region_row(verdict, offset, run) for run in block_runs)
    regions.sort(key=lambda r: (r["offset"], r["length"]))
    return regions, skipped


def count_windows(regions: Sequence[Dict[str, Any]], key_sizes: Sequence[int],
                  dump_len: int) -> int:
    """Windows brute-force will test over ``regions`` at stride 1.

    The same closed form ``brute-force`` counts its own grid with, so the two
    numbers cannot drift apart.
    """
    from memdiver.engine.candidate_grid import count_region_grid

    return sum(count_region_grid(r["offset"], r["offset"] + r["length"],
                                 key_sizes, ESTIMATE_STRIDE, dump_len)
               for r in regions)


def summary_with_method(summary: Mapping[str, Any], method: str,
                        method_record: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    """*summary* carrying the run's method record, so ``candidates.json`` does.

    *method_record* is the run's ``method_effective`` / ``method_source`` /
    ``method_reason`` (:data:`memdiver.app.pipeline_method.METHOD_FIELDS`) when
    a caller resolved the method (``auto`` -> this one); unset, a stand-alone
    call records *method* as explicitly requested. The producer writes the file
    once with it, so no caller re-stamps (and re-hashes) the artifact, and the
    returned summary still mirrors ``candidates.json`` minus its regions.
    """
    from .pipeline_method import explicit_method_record, with_method_record

    record = method_record if method_record else explicit_method_record(method)
    return with_method_record(summary, record)


def stage_end_extra(summary: Dict[str, Any], *extra_keys: str) -> Dict[str, Any]:
    """The summary a live surface needs, without its unbounded detail.

    Stage events sit in a bounded replay ring and cross a process queue, while a
    real app's not-judged signature list runs to thousands of entries.
    ``extra_keys`` names further (bounded) summary keys a method adds.
    """
    not_judged = summary["not_judged"]
    out = {
        "source": summary["source"],
        "num_regions": summary["totals"]["regions"],
        "funnel": summary["funnel"],
        "totals": summary["totals"],
        "skipped": summary["skipped"],
        "consensus": summary["consensus"],
        "region_scope": summary["region_scope"],
        "reference_dump": summary["reference_dump"],
        "num_dumps": summary["N"],
        "not_judged": {"chunks": not_judged["chunks"], "bytes": not_judged["bytes"]},
        "diagnostics": [
            {k: v for k, v in diagnostic.items() if k != "details"}
            for diagnostic in summary["diagnostics"]
        ],
    }
    out.update({key: summary[key] for key in extra_keys})
    return out


# --------------------------------------------------------------------------
# The producer skeleton: stage events, the reference read, the artifact
# --------------------------------------------------------------------------


class ReduceStage:
    """The ``search_reduce`` stage stream and cooperative cancellation of one producer.

    ``on_progress`` / ``is_cancelled`` are the optional surface hooks every
    heap producer takes; unset, every call here is a no-op.
    """

    def __init__(self, on_progress: Optional[Callable[..., None]],
                 is_cancelled: Optional[Callable[[], bool]]) -> None:
        self.on_progress = on_progress
        self._is_cancelled = is_cancelled

    def check_cancelled(self) -> None:
        _experiment_check_cancelled(self._is_cancelled, self.on_progress)

    def progress(self, sub_stage: str, pct: float, msg: str) -> None:
        _emit(self.on_progress, "progress", stage=f"search_reduce:{sub_stage}",
              pct=pct, msg=msg)

    def start(self, msg: str) -> None:
        """Open the stage, then honour a cancel that arrived before it."""
        _emit(self.on_progress, "stage_start", stage="search_reduce", pct=0.0, msg=msg)
        self.check_cancelled()

    def dump_scanned_hook(
        self, *, estimate: Callable[[Sequence[Any], int], Any],
        force_memory: Optional[bool], sub_stage: str, share: float, message: str,
    ) -> Callable[[int, int, Sequence[Any]], None]:
        """The engine's ``on_dump_scanned`` callback.

        After the first dump real block counts exist and most of the peak does
        not, so the memory budget is checked there (``force_memory`` ``None``
        applies no gate). The scan is the slow part, so it gets ``share`` of the
        stage's bar. ``message`` is formatted with ``done`` and ``total``.
        """
        def hook(done: int, total: int, items: Sequence[Any]) -> None:
            from memdiver.core.memory_budget import check_budget

            self.check_cancelled()
            if done == 1 and force_memory is not None:
                check_budget(estimate(items, total), force=force_memory,
                             suggestions=BUDGET_SUGGESTIONS)
            self.progress(sub_stage, share * done / total,
                          message.format(done=done, total=total))
        return hook


def reference_regions(
    reference_path: str, key_material: Mapping[str, Any],
    on_source: Optional[Callable[[Any], None]],
    to_regions: Callable[[Any], Tuple[List[Dict[str, Any]], Counter]],
) -> Tuple[List[Dict[str, Any]], Counter, int]:
    """``(regions, skipped, dump_len)``: *to_regions* over the opened reference.

    ``on_source`` sees the opened reference first (the CLI reports AEAD tag
    status through it); ``dump_len`` is its flat ``"vas"`` size.
    """
    from memdiver.core.dump_source import open_dump

    with open_dump(Path(reference_path), **key_material) as source:
        if on_source is not None:
            on_source(source)
        regions, skipped = to_regions(source)
        return regions, skipped, source.size_for("vas")


def verified_block_regions(
    kept: Sequence[Any], reference_path: str, labels: MethodLabels,
    runs: Optional[Sequence[Sequence[Any]]] = None,
) -> Callable[[Any], Tuple[List[Dict[str, Any]], Counter]]:
    """A :func:`reference_regions` reader: refuse a truncated reference, then translate.

    ``runs`` is handed to :func:`translate_regions` (window refinement).
    """
    def to_regions(source: Any) -> Tuple[List[Dict[str, Any]], Counter]:
        refuse_truncated(source, reference_path, labels)
        return translate_regions(source, kept, runs)
    return to_regions


def not_judged_record(verdicts: Sequence[Any], missing_verdict: str) -> Dict[str, Any]:
    """The reference's blocks absent from another dump: never compared."""
    missing = [v for v in verdicts if v.verdict == missing_verdict]
    return {
        "chunks": len(missing),
        "bytes": sum(v.length for v in missing),
        "signatures": sorted({v.chunk.sig for v in missing}),
    }


def consensus_record(consensus: Any, method: str, version: str) -> Dict[str, Any]:
    """The ``consensus`` block of ``candidates.json``."""
    return {
        "method": method,
        "version": version,
        "aligned_rows": len(consensus.signatures),
        "ambiguous_signatures": len(consensus.ambiguous),
        "missing_signatures": len(consensus.missing),
        "empty_signatures": len(consensus.empty),
    }


def totals_record(regions: Sequence[Dict[str, Any]], sizes: Sequence[int],
                  dump_len: int) -> Dict[str, Any]:
    """The ``totals`` block: regions, bytes and the stride-1 window estimate."""
    return {
        "regions": len(regions),
        "bytes": sum(r["length"] for r in regions),
        "key_sizes": list(sizes),
        "stride": ESTIMATE_STRIDE,
        "windows": count_windows(regions, sizes, dump_len),
    }


def write_candidates(
    summary: Mapping[str, Any], regions: Sequence[Dict[str, Any]], *,
    output_dir: str, method: str, method_record: Optional[Mapping[str, Any]],
    stage: ReduceStage, log_tag: str, extra_keys: Sequence[str] = (),
) -> Dict[str, Any]:
    """Write ``candidates.json`` once, close the stage and return the run summary.

    The summary carries the method record (:func:`summary_with_method`); the
    return value is that summary plus ``candidates_path`` and ``num_regions``.
    """
    candidates_path = _ensure_dir(Path(output_dir)) / CANDIDATES_FILENAME
    summary = summary_with_method(summary, method, method_record)
    _dump_json({**summary, "regions": regions}, candidates_path)
    totals = summary["totals"]
    logger.info("search-reduce[%s]: %d region(s), %d bytes, %d window(s) -> %s",
                log_tag, totals["regions"], totals["bytes"], totals["windows"],
                candidates_path)
    _emit(stage.on_progress, "stage_end", stage="search_reduce", pct=1.0,
          msg=f"{len(regions)} regions", extra=stage_end_extra(summary, *extra_keys))
    return {**summary, "candidates_path": str(candidates_path),
            "num_regions": len(regions)}

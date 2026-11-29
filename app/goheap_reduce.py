"""``search-reduce`` Go heap mode -- reduce Go process dumps by heap slot.

The Go counterpart of :mod:`memdiver.app.tools_pipeline_windows`. Separately
started Go processes do not place objects at the same addresses, so a
positional consensus over them compares unrelated bytes. This producer builds
the Go heap slot consensus
(:func:`~memdiver.engine.goheap_block_consensus.build_goheap_consensus`: span
pairing first, anchor labels only for what span pairing left, a block
fallback for the rest; live AND freed slots), gives every slot of ONE
reference dump a verdict with the shared rule
(:func:`~memdiver.engine.heap_block_verdicts.classify_blocks`), runs the reduce
gates over the kept slots
(:func:`~memdiver.engine.goheap_block_consensus.reduce_kept_slots`) and writes
the surviving byte ranges as ``candidates.json`` in the reference's flat
``"vas"`` view -- the file ``brute-force --candidates ... --dump <reference>``
reads unchanged.

Selected as the ``go_heap`` pipeline method (library / CLI / MCP
``pipeline_run``, the async runner's ``go_heap`` params), and picked
automatically for a Go cohort (:mod:`memdiver.app.pipeline_method`). Standalone
it is the ``pipeline.search_reduce_go_heap`` capability: ``services``, the MCP
``search_reduce_go_heap`` tool and the CLI collect session
(``consensus-begin --allocator go_heap`` -> ``consensus-add`` ->
``search-reduce``), the twin of the Windows heap method on every surface.

Unlike the Scudo and Windows methods, a kept slot is not emitted whole: span
pairing puts slots in true cross-dump correspondence, so each slot byte has a
per-byte variance and the positional reduce gates (N-scaled variance floor,
entropy, alignment, minimum region) apply at their defaults inside the slots.
The gates are not tunable here, and the options built on the reference's
positional variance (N-sweep, escalation, region filter, reduce knobs, the
Volatility 3 plugin) are refused exactly as for the other heap-block methods
(:mod:`memdiver.app.heap_block_options`): the variance this method has lives
in a slab of paired slots, not along the reference's address space.

Every emitted region is checked against the bytes the consensus judged
(:func:`memdiver.app.heap_block_reduce.translate_regions`); the input refusals
are the shared heap-block ones (``goheap.too_few_dumps`` / ``dump_not_found`` /
``duplicate_dumps`` / ``not_msl`` / ``reference_not_in_dumps`` /
``invalid_key_sizes``) plus ``goheap.wrong_allocator`` when a dump has no
validated Go heap. A reference with a short captured run is NOT refused: every
gocryptfs capture has one (a partial page past the Go heap), so the regions are
kept up to that run and any region reaching it is left out and counted
(``skipped.behind_truncated_run``).
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

from memdiver.core.service_errors import CapabilityError, ErrorCategory
from memdiver.core.service_result import Diagnostic, Severity

from ._progress import _emit, _experiment_check_cancelled
from .heap_block_reduce import (
    CANDIDATES_FILENAME,
    ESTIMATE_STRIDE,
    SKIP_REASONS,
    MethodLabels,
    count_windows,
    truncation_cutoff,
    stage_end_extra,
    translate_regions,
    validate_block_dumps,
)
from .key_material import has_key_material, key_material_kwargs
from .tools_pipeline import _dump_json, _ensure_dir

logger = logging.getLogger("memdiver.app.goheap_reduce")

__all__ = [
    "GO_HEAP_METHOD",
    "GOHEAP_SOURCE",
    "GOHEAP_ALLOCATORS",
    "GOHEAP_CANDIDATES_VERSION",
    "CANDIDATES_EMPTY_CODE",
    "CANDIDATES_SKIPPED_CODE",
    "NOT_JUDGED_CODE",
    "UNCAPTURED_CODE",
    "UNTYPED_CODE",
    "WRONG_ALLOCATOR_CODE",
    "PLUGIN_UNSUPPORTED_CODE",
    "PLUGIN_UNSUPPORTED_MESSAGE",
    "UNSUPPORTED_OPTION_CODE",
    "validate_go_heap_dumps",
    "search_reduce_go_heap",
]

#: The pipeline method name (REST/MCP/CLI ``method``, the UI's method radio).
GO_HEAP_METHOD = "go_heap"

#: Parser hints this method accepts (``allocator``): ``auto`` detects, ``golang``
#: names the Go heap explicitly. Kept equal to the surfaces' vocabulary
#: (``app.vocabulary.GOHEAP_ALLOCATOR_CHOICES``).
GOHEAP_ALLOCATORS = ("auto", "golang")

#: ``source`` stamped into the artifact (cf. ``search-reduce:winheap``).
GOHEAP_SOURCE = "search-reduce:goheap"
GOHEAP_CANDIDATES_VERSION = "0.1.0"

_LABELS = MethodLabels(
    prefix="goheap", title="the Go heap method",
    msl_reason="the Go heap parser needs their region table and VAS map")

#: Why a candidate was left out beyond the shared translation guards.
SKIP_BEHIND_TRUNCATED = "behind_truncated_run"
_SKIP_REASONS = (*SKIP_REASONS, SKIP_BEHIND_TRUNCATED)

CANDIDATES_EMPTY_CODE = "goheap.candidates_empty"
CANDIDATES_SKIPPED_CODE = "goheap.candidates_skipped"
NOT_JUDGED_CODE = "goheap.not_judged"
UNCAPTURED_CODE = "goheap.uncaptured_slots"
UNTYPED_CODE = "goheap.untyped"
WRONG_ALLOCATOR_CODE = "goheap.wrong_allocator"
PLUGIN_UNSUPPORTED_CODE = "goheap.plugin_unsupported"
UNSUPPORTED_OPTION_CODE = "goheap.unsupported_option"

#: The web UI repeats this sentence from its locale file.
PLUGIN_UNSUPPORTED_MESSAGE = (
    "Volatility 3 plugin generation is not supported yet with the Go heap "
    "method. A plugin is built from the per-byte variance around a hit along the "
    "reference's address space, and this method compares Go heap slots paired "
    "across processes instead, so that data is not available."
)

_BUDGET_SUGGESTIONS = (
    "use fewer dumps, raise MEMDIVER_MEMORY_BUDGET_MB / max_rss_mb, or pass "
    "force to override."
)


def validate_go_heap_dumps(
    dump_paths: Sequence[str], reference_path: str, key_sizes: Sequence[int],
    mixed_ok: bool = False,
) -> Any:
    """Every refusal that needs no heap read, as ``(sizes, ref_index, cohort)``."""
    return validate_block_dumps(dump_paths, reference_path, key_sizes, _LABELS, mixed_ok)


def _refuse_non_go(consensus: Any) -> None:
    bad = [path for path, scan in zip(consensus.dump_paths, consensus.per_dump_scans,
                                      strict=True) if not scan.go_heap]
    if bad:
        raise CapabilityError(
            "the Go heap method reduces Go heaps only, but no validated Go heap "
            f"span was parsed in {', '.join(Path(p).name for p in bad)}; use the "
            "positional pipeline for these dumps",
            category=ErrorCategory.PRECONDITION, code=WRONG_ALLOCATOR_CODE,
            details={"dumps": bad})


def _diagnostics(*, funnel: Dict[str, Dict[str, int]], num_regions: int,
                 skipped: Dict[str, int], not_judged: Dict[str, Any],
                 scan: Any) -> List[Dict[str, Any]]:
    out: List[Diagnostic] = []
    if scan.uncaptured_slots or scan.unknown_slots:
        out.append(Diagnostic(
            code=UNCAPTURED_CODE,
            message=(f"{scan.uncaptured_slots} slot(s) of the reference with bytes "
                     f"not captured and {scan.unknown_slots} with an unreadable "
                     "allocation state were left out"),
            severity=Severity.INFO,
            details={"uncaptured": scan.uncaptured_slots, "unknown": scan.unknown_slots}))
    if not scan.typed:
        out.append(Diagnostic(
            code=UNTYPED_CODE,
            message=("the reference's Go runtime metadata could not be read, so no "
                     "slot carries a type or reachability: anchor labels did not "
                     "pair anything and the candidates are not ranked by reachability"),
            severity=Severity.INFO, details={"diagnostics": scan.diagnostics}))
    if sum(skipped.values()):
        out.append(Diagnostic(
            code=CANDIDATES_SKIPPED_CODE,
            message=(f"{sum(skipped.values())} candidate range(s) were left out "
                     "because their offset in the reference's flat view could not "
                     "be verified or lies behind a truncated captured run"),
            severity=Severity.WARNING, details=dict(skipped)))
    if not_judged["chunks"]:
        out.append(Diagnostic(
            code=NOT_JUDGED_CODE,
            message=(f"{not_judged['chunks']} slot(s) ({not_judged['bytes']} bytes) "
                     "absent from at least one other dump were never compared: "
                     "neither kept nor ruled out"),
            severity=Severity.INFO, details=dict(not_judged)))
    if not num_regions:
        out.append(Diagnostic(
            code=CANDIDATES_EMPTY_CODE,
            message=("No candidate regions: no slot of the reference holds bytes that "
                     "vary across the dumps and pass the reduce gates."),
            severity=Severity.INFO, details={"funnel": funnel}))
    return [d.to_dict() for d in out]


def _region_rows(source: Any, slices: Sequence[Any], cutoff: Optional[int]) -> tuple:
    """Verified regions in rank order, each with its slot's facts; and the skips.

    A region reaching *cutoff* (:func:`truncation_cutoff`) is left out and
    counted as ``behind_truncated_run``: brute force reads it from
    ``read_all()``, which drifts from there on.
    """
    regions, skipped = translate_regions(source, [s.verdict for s in slices])
    if cutoff is not None:
        behind = [r for r in regions if r["offset"] + r["length"] > cutoff]
        regions = [r for r in regions if r["offset"] + r["length"] <= cutoff]
        if behind:
            skipped[SKIP_BEHIND_TRUNCATED] += len(behind)
    by_va = {(hex(s.verdict.va), s.verdict.length): s for s in slices}
    ranked = []
    for region in regions:
        piece = by_va[(region["va"], region["length"])]
        ranked.append((piece, {
            **region, "score": round(piece.score, 4), "pairing": piece.pairing,
            "slot_va": hex(piece.slot_va), "slot_state": piece.slot_state,
            "reachable": piece.reachable,
            **({"type_name": piece.type_name} if piece.type_name else {}),
        }))
    ranked.sort(key=lambda pr: (pr[0].tier, -pr[0].score, pr[0].verdict.va))
    rows = []
    for rank, (_piece, row) in enumerate(ranked, start=1):
        row["rank"] = rank
        rows.append(row)
    return rows, skipped


def search_reduce_go_heap(
    *,
    dump_paths: Sequence[str],
    reference_path: str,
    output_dir: str,
    key_sizes: Sequence[int] = (32,),
    key_file: Optional[str] = None,
    passphrase: Optional[str] = None,
    kem_key_file: Optional[str] = None,
    allocator: str = "auto",
    mixed_ok: bool = False,
    on_source: Optional[Callable[[Any], None]] = None,
    on_progress: Optional[Callable[..., None]] = None,
    is_cancelled: Optional[Callable[[], bool]] = None,
    force_memory: Optional[bool] = None,
) -> Dict[str, Any]:
    """Reduce N Go process dumps to ``brute-force`` candidates of one reference.

    Same parameters, hooks and return shape as
    :func:`memdiver.app.tools_pipeline_windows.search_reduce_windows_heap`
    (``allocator`` is accepted for that signature and must be ``auto`` or
    ``golang``). The regions are in rank order (``rank``: a live slot a global
    reaches first, then other live slots, then freed slots; by reduce score
    within a tier) and carry ``score``, ``pairing``, ``slot_va``,
    ``slot_state``, ``reachable`` and, when known, ``type_name``. The summary
    adds ``go_heap`` (the pairing report) and ``reduce`` (the gates' counts).

    :raises CapabilityError: on every refusal named in the module docstring.
    """
    from memdiver.core.dump_source import open_dump
    from memdiver.core.memory_budget import check_budget
    from memdiver.engine.goheap_block_consensus import (
        ALIGNMENT_GOHEAP_SLOT, GOHEAP_CONSENSUS_VERSION, build_goheap_consensus,
        goheap_consensus_estimate, reduce_kept_slots)
    from memdiver.engine.heap_block_verdicts import (
        VERDICT_MISSING, classify_blocks, verdict_funnel)

    paths = [str(p) for p in dump_paths]
    sizes, ref_index, cohort = validate_go_heap_dumps(paths, reference_path, key_sizes,
                                                      mixed_ok)
    if str(allocator or "auto").strip().lower() not in GOHEAP_ALLOCATORS:
        raise CapabilityError(
            f"the Go heap method reads Go heaps; allocator must be auto or golang, "
            f"got {allocator!r}", category=ErrorCategory.INVALID_INPUT,
            code=WRONG_ALLOCATOR_CODE)
    km = key_material_kwargs(key_file, passphrase, kem_key_file)

    def _check_cancelled() -> None:
        _experiment_check_cancelled(is_cancelled, on_progress)

    def _progress(sub_stage: str, pct: float, msg: str) -> None:
        _emit(on_progress, "progress", stage=f"search_reduce:{sub_stage}", pct=pct, msg=msg)

    def _on_dump_scanned(done: int, total: int, slots: Sequence[Any]) -> None:
        _check_cancelled()
        if done == 1 and force_memory is not None:
            check_budget(goheap_consensus_estimate(slots, total), force=force_memory,
                         suggestions=_BUDGET_SUGGESTIONS)
        _progress("slot_consensus", 0.7 * done / total,
                  f"parsed Go heap slots of dump {done}/{total}")

    _emit(on_progress, "stage_start", stage="search_reduce", pct=0.0,
          msg=f"Go heap slot consensus over {len(paths)} dumps")
    _check_cancelled()
    gc = build_goheap_consensus(paths, key_material=km if has_key_material(km) else None,
                                on_dump_scanned=_on_dump_scanned)
    _refuse_non_go(gc)
    _check_cancelled()
    _progress("classify", 0.8, "classifying the reference's heap slots")
    verdicts = classify_blocks(gc, ref_index, label="goheap",
                               needs_content_message="Go heap consensus without content")
    funnel = verdict_funnel(verdicts)
    _progress("reduce", 0.85, "reduce gates over the kept slots")
    slices, reduce_stats = reduce_kept_slots(gc, verdicts, len(paths))

    _check_cancelled()
    _progress("regions", 0.9, f"verifying {len(slices)} candidate range(s)")
    with open_dump(Path(reference_path), **km) as source:
        if on_source is not None:
            on_source(source)
        cutoff = truncation_cutoff(source)
        regions, skipped = _region_rows(source, slices, cutoff)
        dump_len = source.size_for("vas")

    missing = [v for v in verdicts if v.verdict == VERDICT_MISSING]
    not_judged = {"chunks": len(missing), "bytes": sum(v.length for v in missing),
                  "signatures": sorted({v.chunk.sig for v in missing})}
    ref_scan = gc.per_dump_scans[ref_index]
    totals = {"regions": len(regions), "bytes": sum(r["length"] for r in regions),
              "key_sizes": list(sizes), "stride": ESTIMATE_STRIDE,
              "windows": count_windows(regions, sizes, dump_len)}
    skipped_all = {reason: skipped.get(reason, 0) for reason in _SKIP_REASONS}
    summary = {
        "source": GOHEAP_SOURCE,
        "method": GO_HEAP_METHOD,
        "version": GOHEAP_CANDIDATES_VERSION,
        "consensus": {"method": ALIGNMENT_GOHEAP_SLOT, "version": GOHEAP_CONSENSUS_VERSION,
                      "aligned_rows": len(gc.signatures),
                      "ambiguous_signatures": len(gc.ambiguous),
                      "missing_signatures": len(gc.missing),
                      "empty_signatures": len(gc.empty)},
        "N": len(paths),
        "dumps": list(gc.dump_paths),
        "reference_dump": paths[ref_index],
        "reference_index": ref_index,
        "cohort": cohort,
        "region_scope": ref_scan.to_dict(),
        "go_heap": gc.report,
        "reduce": reduce_stats,
        "funnel": funnel,
        "not_judged": not_judged,
        "skipped": skipped_all,
        "totals": totals,
        "diagnostics": _diagnostics(funnel=funnel, num_regions=len(regions),
                                    skipped=skipped_all, not_judged=not_judged,
                                    scan=ref_scan),
    }
    out = _ensure_dir(Path(output_dir))
    candidates_path = out / CANDIDATES_FILENAME
    _dump_json({**summary, "regions": regions}, candidates_path)
    logger.info("search-reduce[goheap]: %d region(s), %d bytes -> %s",
                totals["regions"], totals["bytes"], candidates_path)
    _emit(on_progress, "stage_end", stage="search_reduce", pct=1.0,
          msg=f"{len(regions)} regions",
          extra=stage_end_extra(summary, "method", "go_heap"))
    return {**summary, "candidates_path": str(candidates_path),
            "num_regions": len(regions)}

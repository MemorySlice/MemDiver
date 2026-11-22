"""``analyze_candidates`` (exploratory N-dump candidates).

Moved verbatim out of :mod:`memdiver.app.tools_pipeline` (move-only split, H12).
Still importable from ``memdiver.app.tools_pipeline``, which re-exports every
name defined here. A test that patches a name THIS module looks up must patch
``memdiver.app.tools_candidates``, not the facade.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

from memdiver.core.service_errors import (
    CapabilityError,
    ErrorCategory,
    FileNotFoundServiceError,
)
from memdiver.core.service_result import Diagnostic, Severity

from ._pipeline_heap import (
    allocator_for_policy,
    checked_heap_policy,
    heap_inputs_from_consensus,
)
from ._pipeline_common import (
    CANDIDATES_EMPTY_CODE,
    CANDIDATES_NOT_PERSISTED_CODE,
    CANDIDATES_UNCLASSIFIED_CODE,
    _note_or_invalid,
    _raise_if_locked,
    logger,
)
from .tools_export_pattern import _resolve_key_material
from .tools_search_reduce import DEFAULT_MAX_RETURNED_REGIONS, _bounded_regions


# ----------------------------------------------------------------------
# exploratory candidates — N dumps in, ranked candidates out, no oracle
# ----------------------------------------------------------------------

def _dominant_byte_class(class_counts: Dict[str, int]) -> str:
    """Name the most volatile ByteClass a region actually contains.

    Mirrors ``ConsensusVector._region_label``: a region is named for the
    HIGHEST band present, never the most numerous one. Real key material is
    class-mixed — the measured 48-byte TLS 1.2 secret is 22 KEY_CANDIDATE + 18
    POINTER + 8 STRUCTURAL — so labelling by plurality would file it under
    ``pointer`` and hide it from every ``byte_class="key_candidate"`` query.

    Returns ``""`` for a region with no counts at all, which happens only in
    the entropy-only fallback where the pipeline declines to classify.
    """
    from memdiver.core.variance import ByteClass

    present = [c for c in ByteClass if class_counts.get(c.name.lower(), 0)]
    return present[-1].name.lower() if present else ""


def _candidate_db_row(region: Dict[str, Any]) -> Dict[str, Any]:
    """Render one ranked region as an ``add_candidate_regions_batch`` row.

    The score components are flattened out of the nested ``score_components``
    dict into the four columns the table names them by, so a reader can sort or
    filter on any one of them in SQL instead of re-parsing JSON.
    """
    components = region.get("score_components", {})
    return {
        "offset": region["offset"],
        "length": region["length"],
        "byte_class": _dominant_byte_class(region.get("class_counts", {})),
        "mean_variance": region.get("mean_variance", 0.0),
        "mean_entropy": region.get("mean_entropy", 0.0),
        "rank": region.get("rank", 0),
        "score": region.get("score", 0.0),
        "score_class_weight": components.get("byte_class", 0.0),
        "score_variance_component": components.get("variance", 0.0),
        "score_entropy_component": components.get("entropy", 0.0),
        "score_length_component": components.get("length", 0.0),
    }


def _empty_result_diagnostic(
    stages: Dict[str, int],
    class_counts: Dict[str, int],
    *,
    min_region: int,
    max_region: int,
) -> Diagnostic:
    """Say WHICH gate emptied the candidate list, reading the funnel top-down.

    An empty list is a legitimate answer — most byte positions in a process are
    invariant across a phase series — but "0 regions" on its own is
    indistinguishable from a broken filter chain, which is the failure mode
    that made the pre-A4 Consensus tab useless. Naming the first stage whose
    survivor count reached zero turns the empty result into an instruction.
    """
    total = stages.get("total_bytes", 0)
    invariant = class_counts.get("invariant", 0)
    if not total:
        reason = ("no bytes were compared — the dumps have no common range "
                  "under this alignment")
    elif not stages.get("variance"):
        reason = (
            f"every one of the {total:,} compared bytes was below the variance "
            f"floor ({invariant:,} of them classify INVARIANT), so nothing "
            f"reached the class gate"
        )
    elif not stages.get("byte_class"):
        reason = "no surviving byte fell in the requested variance classes"
    elif not stages.get("aligned"):
        reason = "the block-density gate rejected every surviving byte"
    elif not stages.get("high_entropy"):
        reason = "no surviving byte cleared the entropy threshold"
    else:
        bound = f" or longer than {max_region}" if max_region else ""
        reason = (
            f"{stages['high_entropy']:,} bytes survived every gate but formed "
            f"no run shorter than {min_region}{bound} bytes"
        )
    return Diagnostic(
        code=CANDIDATES_EMPTY_CODE,
        message=f"No candidate regions: {reason}.",
        severity=Severity.INFO,
        details={"stages": dict(stages), "class_counts": dict(class_counts)},
    )


def _persist_candidate_run(
    *,
    dump_paths: Sequence[str],
    project_id: str,
    alignment: Dict[str, Any],
    class_counts: Dict[str, int],
    regions: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Best-effort: file one exploratory comparison into the project DB.

    Returns ``{"consensus_id", "candidates_persisted", "diagnostic"}`` with a
    ``None`` diagnostic when the run was stored. NEVER raises: this is a read
    path an analyst runs to look at a dump set, ``resolve_project_db()``
    returns ``None`` in perfectly valid environments (the DuckDB/Ibis stack is
    optional), and losing an already-computed answer to an unavailable cache
    would be the wrong trade. The same posture — and the same
    open/try/finally-close shape — as :func:`_persist_ground_truth_hits`.

    Regions the reduction left UNCLASSIFIED (the entropy-only fallback at
    N < 3, where ``class_counts`` is empty) are not written: ``byte_class`` is
    a required, validated column, and there is no honest value for a region the
    pipeline has already declined to classify. The caller reports the shortfall
    as its own diagnostic rather than filing a guess.
    """
    from memdiver.app.composition import resolve_project_db

    def _unavailable(reason: str, detail: str) -> Dict[str, Any]:
        return {
            "consensus_id": "",
            "candidates_persisted": 0,
            "diagnostic": Diagnostic(
                code=CANDIDATES_NOT_PERSISTED_CODE,
                message=(
                    f"Results were not saved to the project database: {detail} "
                    f"They are complete in this response."
                ),
                severity=Severity.INFO,
                details={"reason": reason},
            ),
        }

    db = resolve_project_db()
    if db is None:
        return _unavailable(
            "project_db_unavailable",
            "no project database is available (the DuckDB/Ibis extra is "
            "optional).",
        )
    try:
        consensus_id = db.add_consensus_run(
            project_id=project_id,
            dump_paths=list(dump_paths),
            alignment_method=alignment["method"],
            bytes_compared=alignment["bytes_compared"],
            bytes_discarded=alignment["bytes_discarded"],
            sizes_differed=alignment["sizes_differed"],
            alignment_warnings=alignment["warnings"],
            class_counts=class_counts,
        )
        if not consensus_id:
            return _unavailable(
                "project_db_unavailable",
                "the project database declined the write.",
            )
        rows = [_candidate_db_row(r) for r in regions if r.get("class_counts")]
        written = db.add_candidate_regions_batch(consensus_id, rows) if rows else 0
        return {
            "consensus_id": consensus_id,
            "candidates_persisted": written,
            "diagnostic": None,
        }
    except Exception as exc:  # noqa: BLE001 - persistence is advisory here
        logger.warning("candidate persistence failed", exc_info=True)
        return _unavailable("persistence_failed", f"{exc}.")
    finally:
        db.close()


def analyze_candidates(
    *,
    dump_paths: Sequence[str],
    classes: Optional[Sequence[str]] = None,
    min_variance: Optional[float] = None,
    min_region: int = 16,
    max_region: int = 0,
    alignment: int = 8,
    block_size: int = 32,
    density_threshold: float = 0.5,
    entropy_window: int = 32,
    entropy_threshold: float = 4.5,
    order: str = "offset",
    max_returned: int = DEFAULT_MAX_RETURNED_REGIONS,
    normalize: bool = False,
    project_id: str = "",
    key_file: Optional[str] = None,
    passphrase: Optional[str] = None,
    kem_key_file: Optional[str] = None,
    key_material: Optional[Dict[str, Any]] = None,
    on_source: Optional[Callable[[Any], None]] = None,
    region_filter: Optional[str] = None,
    force: bool = False,
    heap_policy: str = "annotate",
    allocator: str = "auto",
    align_by: str = "auto",
    frames: str = "all",
    propagate: bool = False,
    entropy_from: str = "first",
) -> Dict[str, Any]:
    """N dumps in, a ranked candidate list out — with no oracle and no pcap.

    THE EXPLORATORY PATH. Every other route to a candidate list either starts
    from a precomputed ``variance.npy`` (:func:`search_reduce`) or refuses to
    run without a way to confirm a hit (``POST /api/pipeline/run``, correctly:
    that flow exists to drive a brute force). An analyst holding N dumps of one
    process who does not know whether there is a key, let alone where, could
    not reach a candidate list at all. This producer is that one call:
    consensus → class / length / entropy / density filters → ranked regions,
    returned INLINE.

    It deliberately takes no oracle and no capture. Nothing here confirms a
    candidate; the ranking says which regions are worth looking at first, and
    ``verify_key_result`` / :func:`brute_force` remain the ways to prove one.

    ``classes`` names ByteClass bands ("invariant", "structural", "pointer",
    "key_candidate"). Prefer ALL THREE non-invariant bands: real key material
    is class-MIXED (measured on a real OpenSSL run, a 48-byte TLS 1.2 master
    secret is 22 KEY_CANDIDATE + 18 POINTER + 8 STRUCTURAL), so a
    KEY_CANDIDATE-only query returns fragments from INSIDE the key instead of
    the key. ``min_variance`` is left to resolve against ``classes``
    (:func:`~memdiver.engine.candidate_pipeline.reduce_search_space` — ``None``
    means the historical 3000.0 floor only when no class is named, 0.0 when one
    is), so a class query is never silently re-narrowed by the float floor it
    just widened. Pass a float to override.

    An EMPTY result is not an error. Most byte positions in a process are
    invariant across a phase series, and "0 regions" alone reads exactly like a
    broken filter chain, so an empty list always comes back with a
    ``diagnostics`` entry naming the gate that emptied it.

    Encrypted ``.msl`` inputs are decrypted when key material is supplied —
    either as ``key_file`` / ``passphrase`` / ``kem_key_file`` (the CLI / MCP
    idiom, read from disk here) or as a pre-decoded ``key_material`` dict of
    ``open_dump`` kwargs (the web idiom, already decoded at the HTTP boundary).
    A dump that is encrypted and LOCKED raises rather than reading back as
    zeros, which would otherwise land as "every byte is invariant".

    Persistence is BEST-EFFORT. The comparison and its ranked candidates are
    written to the project DuckDB when one is available, and ``consensus_id``
    identifies the stored run; re-running the same dump set under the same
    alignment CORRECTS that row rather than duplicating it. When no database is
    available the analysis is unaffected and a diagnostic says so — this is a
    read path, not a sweep.

    Returns the regions plus the class histogram, the alignment provenance
    (``alignment``: which of module_offset / virtual_address / file_offset ran,
    what it discarded, and any warning that makes the result questionable), the
    RESOLVED ``thresholds``, the reduction funnel (``stages``), and
    ``warnings`` / ``diagnostics``. ``regions`` is capped at ``max_returned``
    best-ranked rows (0 = uncapped) exactly as :func:`search_reduce` caps its
    own; ``num_regions`` is always the true total.

    ``region_filter`` (``"heap,stack"`` / ``to_note()``; ``.msl`` only)
    builds the consensus through the region view filter. The result always
    echoes ``region_filter`` (``None`` = unfiltered) because every region
    offset is then a filtered-view offset.

    ``heap_policy`` ("annotate" | "mask" | "user_data" | "off") applies the
    consensus heap roles (built with ``allocator``; see
    ``engine.candidate_heap``). "annotate" adds a ``heap`` dict per region and
    changes nothing else; "user_data" keeps only chunk user data (freed slots
    flagged; ptmalloc2, cpython, segment_heap, nt_heap heaps only); "mask" drops allocator metadata and adjusts
    scores; both raise
    PRECONDITION when no usable heap annotation exists; "off" skips the heap
    analysis entirely. ``heap_status`` reports the annotation's status (absent
    under "off").

    Consensus options (R3; every default leaves the output byte-identical):
    ``align_by`` is the alignment REGIME (``auto`` | ``virtual_address`` |
    ``module_relative`` | ``module_offset`` | ``file_offset``; not to be
    confused with ``alignment``, the integer byte alignment of the reduction).
    An explicit regime the dumps cannot supply is refused. ``frames="private"``
    compares only frames private to one member of a set of process views of
    ONE image. ``propagate=True`` appends pointer-propagated heap objects to a
    VA / ``module_relative`` build (regions overlapping one carry
    ``propagation``). ``entropy_from="all"`` gates and scores entropy over every
    member's bytes (max), so ranks no longer depend on dump order.
    """
    from memdiver.engine.candidate_pipeline import (
        ENTROPY_FROM_ALL,
        ENTROPY_FROM_CHOICES,
        ORDERS,
        reduce_search_space,
        resolve_byte_classes,
    )
    from memdiver.engine.consensus_service import build_consensus

    paths = [Path(p).expanduser() for p in dump_paths]
    if len(paths) < 2:
        # PRECONDITION, not INVALID_INPUT, to match the three sibling producers
        # that make the identical check (`consensus`, and the two n-sweep
        # entry points). Both map to HTTP 400 and CLI exit 2, so nothing
        # observable turns on it -- but two spellings of one rule is how a
        # caller learns to catch the wrong category.
        raise CapabilityError(
            f"Need at least 2 dumps to compare, got {len(paths)}",
            category=ErrorCategory.PRECONDITION,
        )
    missing = [str(p) for p in paths if not p.exists()]
    if missing:
        raise FileNotFoundServiceError(f"File not found: {', '.join(missing)}")
    if order not in ORDERS:
        raise CapabilityError(
            f"order={order!r} is not one of {ORDERS}",
            category=ErrorCategory.INVALID_INPUT,
        )
    if entropy_from not in ENTROPY_FROM_CHOICES:
        raise CapabilityError(
            f"entropy_from={entropy_from!r} is not one of {ENTROPY_FROM_CHOICES}",
            category=ErrorCategory.INVALID_INPUT,
        )
    try:
        wanted_classes = resolve_byte_classes(classes) if classes else None
    except ValueError as exc:
        raise CapabilityError(
            f"Invalid input: {exc}", category=ErrorCategory.INVALID_INPUT
        ) from exc

    def _observe(source: Any) -> None:
        # A locked encrypted dump reads back empty, which would land here as
        # "every byte is invariant" — the single most misleading empty result
        # this producer can return. Surface the lock instead, then let the
        # caller's own hook (the CLI's AEAD line) run.
        _raise_if_locked(source)
        if on_source is not None:
            on_source(source)

    region_filter = _note_or_invalid(region_filter)
    checked_heap_policy(heap_policy)
    km = _resolve_key_material(key_material, key_file, passphrase, kem_key_file)
    try:
        cm = build_consensus(
            [str(p) for p in paths], normalize=normalize,
            key_material=km, on_source=_observe, region_filter=region_filter,
            force=force, allocator=allocator_for_policy(allocator, heap_policy),
            alignment=align_by, frames=frames, propagate=propagate,
            member_slabs=entropy_from == ENTROPY_FROM_ALL,
        )
    except (OSError, ValueError) as exc:
        raise CapabilityError(
            f"Invalid input: {exc}", category=ErrorCategory.INVALID_INPUT
        ) from exc
    heap_runs, heap_chunks = heap_inputs_from_consensus(cm, heap_policy)

    try:
        result = reduce_search_space(
            cm.variance, cm.reference_bytes, num_dumps=cm.num_dumps,
            alignment=alignment, block_size=block_size,
            density_threshold=density_threshold,
            min_variance=min_variance,
            classes=wanted_classes,
            entropy_window=entropy_window,
            entropy_threshold=entropy_threshold,
            min_region=min_region,
            max_region=max_region,
            order=order,
            heap_runs=heap_runs,
            heap_chunks=heap_chunks,
            heap_policy=heap_policy,
            entropy_from=entropy_from,
            member_data=cm.member_slabs,
            object_rows=cm.object_rows or None,
        )
    except ValueError as exc:
        # An unsatisfiable filter combination (the clearest being an
        # entropy_threshold above log2(entropy_window), which no window can
        # ever reach) is a caller-correctable argument, not a server fault —
        # without this it would leave the web surface as an HTTP 500.
        raise CapabilityError(
            f"Invalid input: {exc}", category=ErrorCategory.INVALID_INPUT
        ) from exc

    payload = result.to_dict()
    all_regions: List[Dict[str, Any]] = payload["regions"]
    class_counts = cm.classification_counts()
    alignment_report = cm.alignment_report.to_dict()
    stages = result.stages.to_dict()

    # Alignment-level notes first (e.g. ``classification_basis_mixed``): they
    # qualify every region below, not just some.
    diagnostics: List[Diagnostic] = list(cm.alignment_report.diagnostics)
    if not all_regions:
        diagnostics.append(_empty_result_diagnostic(
            stages, class_counts, min_region=min_region, max_region=max_region))
    unclassified = sum(1 for r in all_regions if not r.get("class_counts"))
    if unclassified:
        diagnostics.append(Diagnostic(
            code=CANDIDATES_UNCLASSIFIED_CODE,
            message=(
                f"{unclassified} of {len(all_regions)} regions carry no byte "
                f"classes: at N={cm.num_dumps} the cross-dump variance is not "
                f"trustworthy, so the reduction fell back to entropy only and "
                f"declined to classify. They are ranked and returned, but not "
                f"saved, and no class filter can match them. Compare more "
                f"dumps to classify them."
            ),
            severity=Severity.WARNING,
            details={"unclassified_regions": unclassified,
                     "num_dumps": cm.num_dumps},
        ))

    stored = _persist_candidate_run(
        dump_paths=[str(p) for p in paths],
        project_id=project_id,
        alignment=alignment_report,
        class_counts=class_counts,
        regions=all_regions,
    )
    if stored["diagnostic"] is not None:
        diagnostics.append(stored["diagnostic"])

    inline, truncated = _bounded_regions(all_regions, max_returned)
    response = {
        "num_dumps": cm.num_dumps,
        "size": cm.size,
        "class_counts": class_counts,
        "alignment": alignment_report,
        "thresholds": payload["thresholds"],
        "stages": stages,
        "fallback_entropy_only": result.fallback_entropy_only,
        "num_regions": len(all_regions),
        "regions": inline,
        "regions_returned": len(inline),
        "regions_truncated": truncated,
        "max_returned": int(max_returned),
        "order": order,
        "consensus_id": stored["consensus_id"],
        "persisted": bool(stored["consensus_id"]),
        "candidates_persisted": stored["candidates_persisted"],
        # The alignment provenance an analyst must see before trusting the
        # numbers, hoisted so a surface renders its banner without reaching
        # into ``alignment``. Empty on an equal-sized phase series — it fires
        # exactly when the result is questionable.
        "warnings": list(alignment_report["warnings"]),
        "diagnostics": [d.to_dict() for d in diagnostics],
        # Offsets above are in this filter's view (None = unfiltered).
        "region_filter": cm.region_filter,
    }
    if cm.heap is not None:
        response["heap_status"] = cm.heap.status
    return response

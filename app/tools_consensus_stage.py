"""Build and save the variance and reference data for a consensus run."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

import numpy as np

from memdiver.core.service_errors import (
    CapabilityError,
    ErrorCategory,
    FileNotFoundServiceError,
)

from ._pipeline_heap import (
    HEAP_BLOCK_FILENAME,
    reference_consensus_heap,
    write_consensus_heap,
)
from ._progress import _emit, _experiment_check_cancelled
from .key_material import key_material_kwargs
from ._pipeline_common import (
    _coerce_selection,
    _dump_json,
    _ensure_dir,
    _is_msl_source,
    _raise_if_locked,
)


# ----------------------------------------------------------------------
# consensus  (originates the pipeline: writes variance.npy for search_reduce)
# ----------------------------------------------------------------------


def consensus(
    *,
    dump_paths: List[str],
    output_dir: str,
    normalize: bool = False,
    key_file: Optional[str] = None,
    passphrase: Optional[str] = None,
    kem_key_file: Optional[str] = None,
    persist_welford: bool = False,
    on_progress: Optional[Callable[..., None]] = None,
    is_cancelled: Optional[Callable[[], bool]] = None,
    region_filter: Optional[str] = None,
    force: bool = False,
    allocator: str = "auto",
    mixed_ok: bool = False,
    group_by: Optional[str] = None,
    align_by: str = "auto",
    frames: str = "all",
    propagate: bool = False,
) -> Dict[str, Any]:
    """Build a per-byte consensus variance vector across N dumps.

    ``mixed_ok`` lifts the ``cohort.mixed`` refusal raised when the dumps span
    several experiment cohorts; the meta echoes the single ``cohort`` (or None).
    ``group_by="cohort"`` instead builds one consensus PER cohort (each under
    ``output_dir/<cohort>``; cohort-less dumps under ``_no_cohort``) and returns
    ``{"group_by": "cohort", "cohorts": [<normal meta + "cohort">, ...],
    "skipped": [...]}``; cohorts with fewer than 2 dumps are listed as skipped.

    This is the pipeline's origin stage: it writes ``variance.npy`` (the
    float32 per-byte variance) and ``reference.bin`` (the parallel
    reference bytes, same offset space as the variance) into
    ``output_dir``. The returned ``variance_path`` + ``num_dumps`` feed
    straight into ``search_reduce``, and ``reference_path`` is the
    reference that stage consumes — so an agent driving purely via MCP can
    originate the whole chain (consensus → search_reduce → brute_force →
    emit_plugin) without the web-UI orchestrator.

    Encrypted ``.msl`` inputs are decrypted when key material is supplied.

    Opt-in ``persist_welford`` switches to the web runner's *incremental*
    estimator (:func:`app.pipeline.pipeline_runner._build_consensus`): it folds each
    source one at a time (raw via :class:`ConsensusVector` Welford, native
    ``.msl`` via :class:`MslIncrementalBuilder`), emits a per-fold ``progress``
    event, and additionally persists ``mean.npy`` / ``m2.npy`` / ``state.json``
    (``{size, num_dumps, mean_path, m2_path}``) — the accumulator state
    ``/refine``, ``/neighborhood`` and brute-force ``state_path`` read. The
    default (batch) path is unchanged, so existing CLI/MCP callers are
    byte-identical. ``on_progress`` / ``is_cancelled`` are the surface hooks
    (no-ops when unset).

    ``region_filter`` (``"heap,stack"`` or a ``to_note()`` string) analyses
    ``.msl`` inputs as if only those region categories existed (non-
    destructive view filter); other formats ignore it. Echoed (normalised)
    in the returned meta / ``consensus.json``.

    ``allocator`` ("auto", an allocator name, or "off") drives the heap-role
    annotation of the slab. Unless "off", the meta gains a ``"heap"`` block
    (status/report/runs/chunks/per_dump summary, ``heap_roles_path``) and a
    usable annotation is written to ``heap_roles.npz`` beside the variance for
    ``search_reduce``'s ``heap_policy``. The incremental ``persist_welford``
    path annotates the reference dump only (the roles candidates come from;
    one heap analysis instead of N) and records its ``"heap"`` block in
    ``heap.json``, since it writes no ``consensus.json``.

    Consensus options (L3; the same regime options as ``analyze_candidates`` /
    ``sibling_diff_result``, batch path only): ``align_by`` is the alignment
    REGIME (``auto`` | ``virtual_address`` | ``module_relative`` |
    ``module_offset`` | ``file_offset``), ``frames="private"`` compares only
    frames private to one member of a set of process views of ONE image, and
    ``propagate=True`` appends pointer-propagated heap objects. Each is echoed
    in the meta / ``consensus.json`` only when non-default, and then the
    slab-to-VA layout of an aligned build is written to ``slab_layout.json``
    (``slab_layout_path``; ``None`` for a flat build) so slab offsets map back
    to VAs (:func:`memdiver.engine.slab_layout.slab_offset_to_va`). Combined
    with ``persist_welford=True`` they are refused (code
    ``consensus.options_need_batch``): the incremental fold supports none of
    them. Every default leaves the output byte-identical.
    """
    from memdiver.core.region_view_filter import region_filter_note
    from memdiver.engine.consensus_service import build_consensus

    regime_options = _non_default_regime_options(align_by, frames, propagate)
    if regime_options and persist_welford:
        raise CapabilityError(
            "align_by / frames / propagate need the batch consensus; they cannot "
            f"be combined with persist_welford (got {sorted(regime_options)})",
            category=ErrorCategory.INVALID_INPUT, code=CONSENSUS_OPTIONS_NEED_BATCH)

    try:
        region_filter = region_filter_note(region_filter)
    except ValueError as exc:
        raise CapabilityError(
            f"Invalid input: {exc}", category=ErrorCategory.INVALID_INPUT
        ) from exc
    paths = [Path(p) for p in dump_paths]
    missing = [str(p) for p in paths if not p.exists()]
    if missing:
        raise FileNotFoundServiceError(f"File not found: {', '.join(missing)}")
    if len(paths) < 2:
        raise CapabilityError(
            f"Need at least 2 dumps, got {len(paths)}",
            category=ErrorCategory.PRECONDITION,
        )

    if group_by is not None:
        return _consensus_by_cohort(
            group_by, paths, output_dir=output_dir, normalize=normalize,
            key_file=key_file, passphrase=passphrase, kem_key_file=kem_key_file,
            persist_welford=persist_welford, on_progress=on_progress,
            is_cancelled=is_cancelled, region_filter=region_filter,
            force=force, allocator=allocator, align_by=align_by,
            frames=frames, propagate=propagate)
    from memdiver.engine.cohorts import require_single_cohort

    cohort = require_single_cohort([str(p) for p in paths], mixed_ok=mixed_ok)
    km = key_material_kwargs(key_file, passphrase, kem_key_file)
    _emit(on_progress, "stage_start", stage="consensus", pct=0.0,
          msg=f"folding {len(paths)} dumps")
    _experiment_check_cancelled(is_cancelled, on_progress)
    if persist_welford:
        incremental = _consensus_incremental(
            paths, Path(output_dir), km, normalize, on_progress, is_cancelled,
            region_filter=region_filter, allocator=allocator)
        incremental["cohort"] = cohort
        return incremental
    try:
        # The on_source hook runs per opened source before the vector is built,
        # so a locked (missing/wrong-key) dump surfaces as EncryptedDumpLockedError
        # instead of misattributing the resulting empty variance as
        # "empty or mismatched dumps" below.
        cm = build_consensus(
            paths, normalize=normalize, key_material=km, on_source=_raise_if_locked,
            region_filter=region_filter, force=force, allocator=allocator,
            **_regime_build_kwargs(regime_options, align_by, frames, propagate),
        )
    except (OSError, ValueError) as exc:
        raise CapabilityError(
            f"Invalid input: {exc}", category=ErrorCategory.INVALID_INPUT
        ) from exc

    if cm.size == 0:
        raise CapabilityError(
            "Consensus produced an empty variance vector "
            "(empty or mismatched dumps)",
            category=ErrorCategory.PRECONDITION,
        )

    out = _ensure_dir(Path(output_dir))
    variance_path = out / "variance.npy"
    np.save(variance_path, np.asarray(cm.variance, dtype=np.float32))
    reference_path = out / "reference.bin"
    reference_path.write_bytes(cm.reference_bytes)

    meta = {
        "num_dumps": cm.num_dumps,
        "size": cm.size,
        "variance_path": str(variance_path),
        "reference_path": str(reference_path),
        "classification_counts": cm.classification_counts(),
        "normalize": normalize,
        "region_filter": region_filter,
        "cohort": cohort,
        # Additive: how the dumps were aligned, and its structured notes
        # (e.g. ``classification_basis_mixed``) hoisted for the surfaces.
        "alignment": cm.alignment_report.to_dict(),
        "diagnostics": cm.alignment_report.diagnostic_dicts,
    }
    heap_block = write_consensus_heap(cm.heap, out)
    if heap_block is not None:
        meta["heap"] = heap_block
    if regime_options:
        meta.update(_regime_meta(regime_options, cm, out, paths))
    _dump_json(meta, out / "consensus.json")
    _emit(on_progress, "stage_end", stage="consensus", pct=1.0,
          msg=f"variance ready ({cm.size} bytes)",
          extra={"total_bytes": cm.size, "num_dumps": cm.num_dumps})
    return meta


NO_COHORT_DIRNAME = "_no_cohort"

#: Refusal code: a consensus regime option combined with ``persist_welford``.
CONSENSUS_OPTIONS_NEED_BATCH = "consensus.options_need_batch"
_REGIME_DEFAULTS: Dict[str, Any] = {"align_by": "auto", "frames": "all",
                                    "propagate": False}


def _non_default_regime_options(align_by: str, frames: str,
                                propagate: bool) -> Dict[str, Any]:
    """The consensus regime options that differ from their defaults."""
    given = {"align_by": align_by, "frames": frames, "propagate": bool(propagate)}
    return {k: v for k, v in given.items() if v != _REGIME_DEFAULTS[k]}


def _regime_build_kwargs(regime_options: Dict[str, Any], align_by: str,
                         frames: str, propagate: bool) -> Dict[str, Any]:
    """``build_consensus`` kwargs; empty for defaults (the call stays as before)."""
    if not regime_options:
        return {}
    return {"alignment": align_by, "frames": frames, "propagate": propagate}


def _regime_meta(regime_options: Dict[str, Any], cm: Any, out: Path,
                 paths: List[Path]) -> Dict[str, Any]:
    """Echo of the non-default options plus the persisted slab-to-VA layout."""
    from memdiver.engine.slab_layout import write_slab_layout

    layout_path = write_slab_layout(cm, out, [str(p) for p in paths])
    return {**regime_options,
            "slab_layout_path": str(layout_path) if layout_path else None}


def _consensus_by_cohort(
    group_by: str, paths: List[Path], *, output_dir: str, **build_kwargs: Any
) -> Dict[str, Any]:
    """One :func:`consensus` per cohort; the per-group body is the normal one."""
    from memdiver.engine.cohorts import group_by_cohort

    if group_by != "cohort":
        raise CapabilityError(
            f"Unsupported group_by {group_by!r}; only 'cohort' is supported",
            category=ErrorCategory.INVALID_INPUT,
        )
    built: List[Dict[str, Any]] = []
    skipped: List[Dict[str, Any]] = []
    for cohort, members in group_by_cohort([str(p) for p in paths]).items():
        if len(members) < 2:
            skipped.append({"cohort": cohort, "num_dumps": len(members),
                            "reason": "fewer than 2 dumps"})
            continue
        sub_dir = Path(output_dir) / (cohort or NO_COHORT_DIRNAME)
        meta = consensus(dump_paths=members, output_dir=str(sub_dir),
                         mixed_ok=True, **build_kwargs)
        built.append({**meta, "cohort": cohort})
    return {"group_by": "cohort", "cohorts": built, "skipped": skipped}


def _consensus_incremental(
    paths: List[Path],
    output_dir: Path,
    key_material: Dict[str, Any],
    normalize: bool,
    on_progress: Optional[Callable[..., None]],
    is_cancelled: Optional[Callable[[], bool]],
    region_filter: Optional[str] = None,
    allocator: str = "auto",
) -> Dict[str, Any]:
    """Build consensus incrementally and persist the Welford state.

    Fold raw captures through the flat estimator and native MSL captures
    through :class:`MslIncrementalBuilder`. The web pipeline uses the same
    state artifacts for later refinement. Unless *allocator* is ``"off"``,
    the reference dump's heap roles are written beside the variance
    (:func:`_write_incremental_heap`) for ``search_reduce``'s ``heap_policy``.
    """
    from memdiver.app.composition import open_dump
    from memdiver.engine.consensus import ConsensusVector
    from memdiver.engine.consensus_msl import MslIncrementalBuilder

    n = len(paths)
    sources: List[Any] = []
    reference_locations = None
    heap = None
    fingerprints = []
    try:
        for p in paths:
            stat = p.stat()
            fingerprints.append({"path": str(p.resolve()), "size": stat.st_size, "mtime_ns": stat.st_mtime_ns})
            src = open_dump(p, region_filter=region_filter, **key_material)
            src.open()
            sources.append(src)
            # Surface a locked encrypted source instead of folding empty pages.
            _raise_if_locked(src)

        if all(_is_msl_source(s) for s in sources):
            builder = MslIncrementalBuilder.from_sources(
                sources, region_filter=_coerce_selection(region_filter))
            for i in range(n):
                _experiment_check_cancelled(is_cancelled, on_progress)
                builder.fold_next(i)
                _emit(on_progress, "progress", stage="consensus",
                      pct=(i + 1) / n, msg=f"folded {i + 1}/{n}",
                      extra={"dumps_folded": i + 1, "total_dumps": n})
            variance = builder.get_live_variance()
            reference = builder.get_reference()
            total = builder.total_bytes
            mean_arr, m2_arr, n_welford = builder.welford_state()
            reference_locations = builder.reference_locations()
            diagnostics = [d.to_dict() for d in builder.diagnostics]
            heap = reference_consensus_heap(
                sources[0], total, allocator,
                va_runs=[(va, size, slab) for slab, size, _key, va, _off
                         in reference_locations])
        else:
            # Stream the fold: hand each source to add_source one at a time so
            # only ONE dump is resident at a time (peak ~O(dump size)) instead
            # of materializing all N up front (~O(N * dump size), which OOM'd on
            # large multi-dump runs). add_source reads each dump internally,
            # trims to min_size, folds it, and caches reference_bytes on the
            # first — matching the incremental MSL and n-sweep paths.
            min_size = min(s.size for s in sources)
            matrix = ConsensusVector()
            matrix.build_incremental(min_size)
            for i, s in enumerate(sources):
                _experiment_check_cancelled(is_cancelled, on_progress)
                matrix.add_source(s)
                _emit(on_progress, "progress", stage="consensus",
                      pct=(i + 1) / n, msg=f"folded {i + 1}/{n}",
                      extra={"dumps_folded": i + 1, "total_dumps": n})
            # Extract Welford state BEFORE finalize() destroys it.
            mean_arr, m2_arr, n_welford = matrix.welford_state()
            matrix.finalize()
            variance = matrix.variance
            reference = matrix.reference_bytes
            total = min_size
            # Flat fold: nothing is region-aligned, so no basis can mix.
            diagnostics = []
            heap = reference_consensus_heap(sources[0], total, allocator)
    except (OSError, ValueError) as exc:
        raise CapabilityError(
            f"Invalid input: {exc}", category=ErrorCategory.INVALID_INPUT
        ) from exc
    finally:
        for src in sources:
            try:
                src.close()
            except Exception:  # pragma: no cover
                pass

    out = _ensure_dir(output_dir)
    variance_path = out / "variance.npy"
    np.save(variance_path, variance)
    reference_path = out / "reference.bin"
    reference_path.write_bytes(reference)
    mean_path = out / "mean.npy"
    m2_path = out / "m2.npy"
    np.save(mean_path, mean_arr)
    np.save(m2_path, m2_arr)
    if reference_locations is not None:
        _dump_json({**fingerprints[0], "captures": fingerprints, "ranges": reference_locations},
                   out / "reference_locations.json")
    state_path = out / "state.json"
    state = {
        "size": int(total),
        "num_dumps": int(n_welford),
        "mean_path": str(mean_path),
        "m2_path": str(m2_path),
    }
    if region_filter is not None:
        # ``/refine`` folds more dumps onto this state and must open them
        # through the same filter; omitted when unfiltered (byte-identical).
        state["region_filter"] = region_filter
    state_path.write_text(json.dumps(state, indent=2))

    heap_meta = _write_incremental_heap(heap, out)
    _emit(on_progress, "stage_end", stage="consensus", pct=1.0,
          msg=f"variance ready ({total} bytes)",
          extra={"total_bytes": int(total), "num_dumps": n})
    return {
        **heap_meta,
        "num_dumps": int(n_welford),
        "size": int(total),
        "total_bytes": int(total),
        "variance_path": str(variance_path),
        "reference_path": str(reference_path),
        "state_path": str(state_path),
        "mean_path": str(mean_path),
        "m2_path": str(m2_path),
        "normalize": normalize,
        "region_filter": region_filter,
        # Structured alignment notes of the .msl layout pass (additive).
        "diagnostics": diagnostics,
    }


def _write_incremental_heap(heap: Optional[Any], out: Path) -> Dict[str, Any]:
    """Persist the reference heap roles; ``{"heap": block}`` or ``{}`` for "off".

    ``heap_roles.npz`` as the batch path writes it, plus the block itself in
    ``heap.json`` (read back by ``load_heap_beside``'s allocator check). A
    stale ``heap.json`` of an earlier build in *out* is removed with "off".
    """
    block = write_consensus_heap(heap, out)
    sidecar = out / HEAP_BLOCK_FILENAME
    if block is None:
        sidecar.unlink(missing_ok=True)
        return {}
    _dump_json(block, sidecar)
    return {"heap": block}

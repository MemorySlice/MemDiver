"""Analyze capture sets, inspect consensus results, and export findings."""

from __future__ import annotations

import json
import logging

from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException

from memdiver.api.adapters import analyze_run_params, batch_run_params
from memdiver.api.dependencies import (
    task_manager_or_503 as _task_manager_or_503,
)
from memdiver.api.models import (
    AlignedWindowRequest,
    AnchorConsensusRequest,
    AnalysisCandidatesRequest,
    AnalysisRunResponse,
    AnalyzeFileRequest,
    AnalyzeRequestAPI,
    AutoExportRequest,
    BatchRunRequest,
    BatchRunResponse,
    ConsensusPropagationSupportRequest,
    ConsensusPropagationSupportResponse,
    ConsensusReferenceCheckRequest,
    ConsensusReferenceCheckResponse,
    ConsensusReferenceRowsRequest,
    ConsensusReferenceRowsResponse,
    ConsensusRegionsRequest,
    ConsensusRequest,
    ConvergenceRequest,
    ExportKeylogRequest,
    KeyPatternRequest,
    LocateKeyRequest,
    ManualExportRequest,
    VerifyCoverageRequest,
    VerifyKeyRequest,
)
from memdiver.api.services.consensus_session import (
    ConsensusSessionManager,
    get_consensus_manager,
)
from memdiver.api.config import Settings
from memdiver.api.dependencies import get_api_settings, upload_dir_or_409
from memdiver.api.path_safety import ensure_within, safe_filename, write_denial
from memdiver.api.region_filter_resolution import request_region_filter
from memdiver.api.services.key_material import decode_key_material
from memdiver.core.service_errors import CapabilityError
from memdiver.api.memory_budget_errors import reraise_if_memory_budget
from memdiver.core.variance import DEFAULT_THRESHOLDS
from memdiver.engine.consensus import MAX_CONSENSUS_WINDOW
from memdiver.engine.consensus_service import build_consensus
from memdiver.engine.cohorts import require_single_cohort

logger = logging.getLogger("memdiver.api.routers.analysis")

router = APIRouter()


@router.post("/run", response_model=AnalysisRunResponse)
def run_analysis(request: AnalyzeRequestAPI):
    """Submit library analysis and return the task ID and status.

    Follow progress over the task WebSocket. Download the completed
    ``analysis_result`` artifact.
    """
    manager = _task_manager_or_503()
    # Field mapping lives in the single conversion seam (api.adapters) so the
    # wire model and core AnalyzeRequest can't drift. This stays a dict (not a
    # core dataclass) so the ProcessPool payload is unchanged and library_dir
    # validation stays deferred to the worker.
    worker_params: dict = analyze_run_params(
        request, task_root=str(manager.artifact_store.root)
    )
    record = manager.submit(
        kind="analysis",
        params=worker_params,
        runner_dotted="memdiver.app.pipeline.analysis_task_runner.run_analysis",
        stage_names=["analyze"],
    )
    return AnalysisRunResponse(
        task_id=record.task_id,
        status=record.status.value,
    )


@router.post("/consensus")
def run_consensus(
    req: ConsensusRequest,
    manager: ConsensusSessionManager = Depends(get_consensus_manager),
):
    """Build consensus vector from multiple dumps."""
    if len(req.dump_paths) < 2:
        raise HTTPException(status_code=400, detail="Need at least 2 dumps")

    # Per-caller pre-check, as engine.consensus_service documents: reject an
    # obviously-missing path before any I/O, and name every one of them rather
    # than only the first the opener trips over. A path that vanishes between
    # here and the open still lands as a clean 404 via that module's
    # FileNotFoundServiceError translation.
    missing = [p for p in req.dump_paths if not Path(p).exists()]
    if missing:
        raise HTTPException(
            status_code=404, detail=f"Files not found: {missing[:3]}"
        )

    cohort = require_single_cohort(req.dump_paths, mixed_ok=req.mixed_ok)
    km = decode_key_material(req.passphrase, req.key_hex, req.kem_key_hex) or {}
    # open+build is the shared skeleton; build_consensus opens each dump as a
    # context-managed source, builds the vector while they are all live, and
    # closes them once the vector holds its own copies. No disk writes here.
    # Request value wins; otherwise the named session's persisted filter.
    region_filter = request_region_filter(req)
    cm = build_consensus(req.dump_paths, normalize=req.normalize, key_material=km,
                         region_filter=region_filter, force=req.force_memory,
                         allocator=req.allocator, alignment=req.align_by,
                         frames=req.frames, propagate=req.propagate)

    # Register the build under its own id so range queries are isolated per
    # client — no shared mutable state on a process-wide singleton.
    built = manager.register(cm)

    # ``classification`` travels with every row, exactly as the CLI
    # ``consensus`` command has always emitted it (cli/consensus.py). Dropping
    # it here forced the web UI to re-derive a region's class from its
    # ``mean_variance`` against hard-coded 0/200/3000 literals -- a second,
    # silently-drifting copy of ``core.variance``'s bands.
    static_regions = []
    for r in cm.get_static_regions():
        static_regions.append({
            "start": r.start,
            "end": r.end,
            "length": r.end - r.start,
            "mean_variance": float(r.mean_variance),
            "classification": r.classification,
        })

    volatile_regions = []
    for r in cm.get_volatile_regions():
        volatile_regions.append({
            "start": r.start,
            "end": r.end,
            "length": r.end - r.start,
            "mean_variance": float(r.mean_variance),
            "classification": r.classification,
        })

    return {
        "consensus_id": built.session_id,
        "cohort": cohort,
        "size": cm.size,
        "num_dumps": cm.num_dumps,
        "counts": cm.classification_counts(),
        # The BANDS this build's classes were cut at, so a legend renders the
        # boundaries that actually produced these counts instead of the module
        # defaults. ``cm.thresholds`` is None for a build that took them, which
        # is precisely DEFAULT_THRESHOLDS -- resolved here rather than left as
        # null, because "null" reads to a client as "unknown", not "0/200/3000".
        # Same shape POST /candidates reports its resolved thresholds in.
        "thresholds": (cm.thresholds or DEFAULT_THRESHOLDS)._asdict(),
        "static_regions": static_regions,
        "volatile_regions": volatile_regions,
        # WHICH dumps (and under which ASLR setting) produced this build.
        # A consensus is only meaningful for the set it was built over: the
        # classes, the gaps and the cross-dump "differs" verdict all change
        # when one dump joins or leaves. Without this echo a client holds a
        # `consensus_id` it cannot attribute, and keeps projecting an old
        # build onto a selection it never saw — plausible classes over the
        # wrong bytes. Echoed from the REQUEST, not from `cm.dump_paths`, so
        # the caller can compare it against the selection it sent.
        "dump_paths": list(req.dump_paths),
        "normalize": req.normalize,
        # Region offsets above are in this filter's view (None = unfiltered).
        "region_filter": cm.region_filter or region_filter,
        # HOW the dumps were put into correspondence, and what that cost --
        # the same AlignmentReport the aligned-window / regions routes carry.
        "alignment": cm.alignment_report.to_dict(),
        # Its structured ``{code, message, severity, details}`` notes hoisted
        # (e.g. ``classification_basis_mixed``), so a client renders its
        # banner without reaching into ``alignment``. Empty when nothing is
        # questionable. Same shape as POST /candidates' ``diagnostics``.
        "diagnostics": cm.alignment_report.diagnostic_dicts,
        # The heap-role annotation's status + summary (the same block the
        # pipeline consensus.json carries); None under ``allocator: "off"``.
        "heap": (
            {"status": cm.heap.status, **cm.heap.to_dict()}
            if cm.heap is not None else None
        ),
    }


@router.post("/candidates")
def analysis_candidates(req: AnalysisCandidatesRequest):
    """Rank candidate regions across captures without a verification oracle."""
    from memdiver.app.tools_pipeline import analyze_candidates

    km = decode_key_material(req.passphrase, req.key_hex, req.kem_key_hex) or {}
    return analyze_candidates(
        dump_paths=list(req.dump_paths),
        classes=req.classes,
        min_variance=req.min_variance,
        min_region=req.min_region,
        max_region=req.max_region,
        alignment=req.alignment,
        block_size=req.block_size,
        density_threshold=req.density_threshold,
        entropy_window=req.entropy_window,
        entropy_threshold=req.entropy_threshold,
        order=req.order,
        max_returned=req.max_returned,
        normalize=req.normalize,
        project_id=req.project_id,
        key_material=km,
        region_filter=request_region_filter(req),
        force=req.force_memory,
        heap_policy=req.heap_policy,
        allocator=req.allocator,
        align_by=req.align_by,
        frames=req.frames,
        propagate=req.propagate,
        entropy_from=req.entropy_from,
    )


@router.post("/locate-key")
def analysis_locate_key(req: LocateKeyRequest):
    """Search the selected captures for a supplied secret or packet field.

    The search value uses ``secret_hex`` or another supported input form.
    Container decryption has separate key material. Use the verdict
    and per-capture coverage to interpret absence.
    """
    from memdiver.app.tools_pipeline import locate_key

    km = decode_key_material(req.passphrase, req.key_hex, req.kem_key_hex) or {}
    return locate_key(
        dump_paths=list(req.dump_paths),
        key_hex=req.secret_hex,
        keylog_line=req.keylog_line,
        secret=req.secret,
        pcap_field=req.pcap_field,
        view=req.view,
        max_offsets=req.max_offsets,
        key_material=km,
        allocator=req.allocator,
    )


def _contained_output_dir(output_dir: str | None, name: str) -> str | None:
    """Check an optional export directory and artifact name.

    An explicit path must be inside the upload directory.
    The artifact name must be a bare filename.
    """
    if not output_dir:
        return None
    try:
        resolved = ensure_within(upload_dir_or_409(), Path(output_dir))
    except ValueError as exc:
        # 400 (not the sandbox's 403): these routes have always answered 400.
        raise write_denial(
            "output_dir", output_dir, [upload_dir_or_409()], "exports",
            "upload directory", status=400) from exc
    try:
        safe_filename(resolved, name)
    except ValueError as exc:
        raise HTTPException(
            status_code=400, detail="name must be a bare filename",
        ) from exc
    return str(resolved)


@router.post("/key-pattern")
def analysis_key_pattern(req: KeyPatternRequest):
    """Export a signature for a known secret's neighborhood.

    By default, include each capture's window bytes for the UI.
    """
    from memdiver.app.tools_pipeline import export_key_pattern

    resolved_output_dir = _contained_output_dir(req.output_dir, req.name)
    km = decode_key_material(req.passphrase, req.key_hex, req.kem_key_hex) or {}
    return export_key_pattern(
        dump_paths=list(req.dump_paths),
        key_hex=req.secret_hex,
        keylog_line=req.keylog_line,
        secret=req.secret,
        context=req.context,
        fmt=req.format,
        name=req.name,
        min_static_ratio=req.min_static_ratio,
        view=req.view,
        output_dir=resolved_output_dir,
        include_window_hex=req.include_window_hex,
        max_offsets=req.max_offsets,
        key_material=km,
    )


@router.get("/consensus/range")
def consensus_range(
    consensus_id: str,
    offset: int = 0,
    length: int = 1024,
    manager: ConsensusSessionManager = Depends(get_consensus_manager),
):
    """Return the byte classifications for a range in the selected consensus."""
    built = manager.get(consensus_id)
    if built is None:
        raise HTTPException(status_code=404, detail="No consensus computed yet")
    cm = built.matrix

    length = min(length, MAX_CONSENSUS_WINDOW)
    end = min(offset + length, cm.size)
    actual_offset = max(0, offset)

    classifications = cm.classifications[actual_offset:end].tolist()

    return {
        "offset": actual_offset,
        "length": end - actual_offset,
        "classifications": classifications,
    }


@router.get("/consensus/va-range")
def consensus_va_range(
    consensus_id: str,
    dump_path: str,
    va: int = 0,
    length: int = 1024,
    manager: ConsensusSessionManager = Depends(get_consensus_manager),
):
    """Map a capture's virtual address range to consensus byte classes.

    Use -1 for an address with no correspondence.
    """
    built = manager.get(consensus_id)
    if built is None:
        raise HTTPException(status_code=404, detail="No consensus computed yet")
    cm = built.matrix
    if cm.msl_layout is None:
        raise HTTPException(
            status_code=400,
            detail=(
                "VA range is only available for an aligned consensus "
                "(module-offset or virtual-address). This build used raw file "
                "offsets, which carry no virtual addresses to range over."
            ),
        )
    dump_index = cm.dump_index_for_path(dump_path)
    if dump_index < 0:
        raise HTTPException(status_code=404, detail="dump not part of this consensus")
    length = min(max(0, length), MAX_CONSENSUS_WINDOW)
    classes = cm.class_window_va(dump_index, va, length)
    return {"va": va, "length": length, "dump_index": dump_index, "classes": classes}


@router.get("/consensus/va-overview")
def consensus_va_overview(
    consensus_id: str,
    dump_path: str,
    bins: int = 256,
    manager: ConsensusSessionManager = Depends(get_consensus_manager),
):
    """Summarize change and variance across a capture's aligned address span."""
    built = manager.get(consensus_id)
    if built is None:
        raise HTTPException(status_code=404, detail="No consensus computed yet")
    cm = built.matrix
    if cm.msl_layout is None:
        raise HTTPException(
            status_code=400,
            detail=(
                "VA overview is only available for an aligned consensus "
                "(module-offset or virtual-address). This build used raw file "
                "offsets, which carry no virtual addresses to range over."
            ),
        )
    dump_index = cm.dump_index_for_path(dump_path)
    if dump_index < 0:
        raise HTTPException(status_code=404, detail="dump not part of this consensus")
    bins = min(max(1, bins), 4096)
    return {"dump_index": dump_index, **cm.va_overview(dump_index, bins)}


def _per_dump_key_material(req) -> dict:
    """Decode the key material for each named capture."""
    by_path = {}
    for entry in req.keys:
        km = decode_key_material(entry.passphrase, entry.key_hex, entry.kem_key_hex)
        if km:
            by_path[entry.dump_path] = km
    return by_path


def _aligned_window_anchor(req: AlignedWindowRequest) -> tuple[str | None, int | None]:
    """Require a path for a capture anchor or an offset for a slab anchor."""
    if req.anchor == "dump":
        if not req.anchor_path:
            raise HTTPException(
                status_code=400,
                detail=(
                    'anchor="dump" needs anchor_path: a dump anchor phrases the '
                    "window in ONE dump's own coordinate, and with no dump named "
                    "there is no such coordinate to read from. Name the anchor "
                    'dump, or ask for anchor="slab" with an explicit slab_offset.'
                ),
            )
        return req.anchor_path, None
    if req.slab_offset is None:
        raise HTTPException(
            status_code=400,
            detail=(
                'anchor="slab" needs slab_offset: the slab offset IS the slab '
                "anchor, so defaulting it to 0 would silently serve the start of "
                "the aligned slab instead of the window you asked for. Pass "
                "slab_offset explicitly (0 is allowed, it just has to be said)."
            ),
        )
    return None, req.slab_offset


def _vector_cohort(consensus):
    """Cohort of a registered build's dumps (it was already guarded at build)."""
    return require_single_cohort(list(consensus.dump_paths), mixed_ok=True)


def _consensus_source(req, manager):
    """Resolve a registered build or allow a new build from supplied paths.

    Require exactly one of a build ID or capture paths.
    """
    if bool(req.consensus_id) == bool(req.dump_paths):
        raise HTTPException(
            status_code=400,
            detail="pass exactly one of consensus_id or dump_paths",
        )
    if not req.consensus_id:
        return None, None
    built = manager.get(req.consensus_id)
    if built is None:
        raise HTTPException(status_code=404, detail="No consensus computed yet")
    return built.matrix, req.consensus_id


def _require_dumps_in_build(consensus, dumps) -> None:
    """Check that explicitly selected paths belong to the registered build.

    Return HTTP 409 for a path outside the build.
    """
    from memdiver.app.tools_consensus import dump_index_for

    if consensus is None or not dumps:
        return
    if not consensus.dump_paths:
        return
    outside = [str(d) for d in dumps if dump_index_for(consensus, d) < 0]
    if not outside:
        return
    raise HTTPException(
        status_code=409,
        detail=(
            "this consensus was not built over "
            f"{outside[:3]}: a window is only meaningful for the dumps the "
            "build covers, so answering would return classes computed over "
            "other bytes. Re-run the consensus over the current selection."
        ),
    )


@router.post("/consensus/aligned-window")
def consensus_aligned_window(
    req: AlignedWindowRequest,
    manager: ConsensusSessionManager = Depends(get_consensus_manager),
):
    """Read the corresponding window in each selected capture.

    Use a capture anchor and view offset or a slab offset. Returned
    arrays use window coordinates. Segment addresses are provenance.
    Where no alignment corresponds, use class -1 and exclude the
    position from valid-byte runs. The variant count uses present
    bytes only, so a position with no bytes has zero variants.

    The byte limits can truncate the length while keeping every
    selected capture. A locked capture reports key status separately.
    Other members can still return bytes.
    """
    from memdiver.app.composition import build_tool_session
    from memdiver.app.tools_consensus import (
        aligned_window_from_vector,
        aligned_window_result,
    )

    consensus, consensus_id = _consensus_source(req, manager)
    # Before any read: a build may only answer for its own dumps.
    _require_dumps_in_build(consensus, req.dumps)
    key_material_by_path = _per_dump_key_material(req)
    anchor_path, slab_offset = _aligned_window_anchor(req)

    if consensus is not None:
        payload = aligned_window_from_vector(
            consensus,
            anchor_path=anchor_path,
            anchor_view=req.view,
            offset=req.offset,
            slab_offset=slab_offset,
            length=req.length,
            dumps=req.dumps,
            include_bytes=req.include_bytes,
            key_material_by_path=key_material_by_path,
        )
        payload["cohort"] = _vector_cohort(consensus)
    else:
        payload = aligned_window_result(
            build_tool_session(),
            dump_paths=list(req.dump_paths or []),
            anchor_path=anchor_path,
            anchor_view=req.view,
            offset=req.offset,
            slab_offset=slab_offset,
            length=req.length,
            normalize=req.normalize,
            classify=req.classify,
            include_bytes=req.include_bytes,
            key_material_by_path=key_material_by_path,
            region_filter=request_region_filter(req),
            force=req.force_memory,
            allocator=req.allocator,
            mixed_ok=req.mixed_ok,
        ).payload
    payload["consensus_id"] = consensus_id
    return payload


@router.post("/consensus/regions")
def consensus_regions(
    req: ConsensusRegionsRequest,
    manager: ConsensusSessionManager = Depends(get_consensus_manager),
):
    """List consensus regions with slab positions and optional navigation offsets.

    The default combines all non-invariant classes. Page with the
    returned ``next_after`` cursor and keep the same sort order.
    A locked anchor leaves the regions available but can prevent
    navigation. An unresolvable anchor offset is -1.
    """
    from memdiver.app.composition import build_tool_session
    from memdiver.app.tools_consensus import (
        class_regions_from_vector,
        class_regions_result,
    )

    consensus, consensus_id = _consensus_source(req, manager)
    # Before any read: a build may only answer for its own dumps. The anchor is
    # the only dump this route names, and anchoring on a dump the build never
    # saw would express every offset in a coordinate the classes were not
    # measured in.
    _require_dumps_in_build(
        consensus, [req.anchor_path] if req.anchor_path else None,
    )
    key_material_by_path = _per_dump_key_material(req)

    if consensus is not None:
        payload = class_regions_from_vector(
            consensus,
            classes=req.classes,
            min_length=req.min_length,
            max_length=req.max_length,
            sort=req.sort,
            after=req.after,
            limit=req.limit,
            anchor_path=req.anchor_path,
            anchor_view=req.anchor_view,
            include_anchor_offsets=req.include_anchor_offsets,
            key_material_by_path=key_material_by_path,
        )
        payload["cohort"] = _vector_cohort(consensus)
    else:
        payload = class_regions_result(
            build_tool_session(),
            dump_paths=list(req.dump_paths or []),
            classes=req.classes,
            min_length=req.min_length,
            max_length=req.max_length,
            sort=req.sort,
            after=req.after,
            limit=req.limit,
            anchor_path=req.anchor_path,
            anchor_view=req.anchor_view,
            include_anchor_offsets=req.include_anchor_offsets,
            normalize=req.normalize,
            key_material_by_path=key_material_by_path,
            region_filter=request_region_filter(req),
            force=req.force_memory,
            allocator=req.allocator,
            mixed_ok=req.mixed_ok,
        ).payload
    payload["consensus_id"] = consensus_id
    return payload


def _reference_options(req, manager):
    consensus, _ = _consensus_source(req, manager)
    return {
        "consensus": consensus,
        "dump_paths": req.dump_paths,
        "normalize": req.normalize,
        "region_filter": request_region_filter(req) if consensus is None else None,
        "key_material_by_path": _per_dump_key_material(req),
        "force": req.force_memory,
        "allocator": req.allocator,
        "mixed_ok": req.mixed_ok,
        "align_by": req.align_by,
        "frames": req.frames,
        "propagate": req.propagate,
    }


@router.post("/consensus/propagation-support",
             response_model=ConsensusPropagationSupportResponse)
def consensus_propagation_support(req: ConsensusPropagationSupportRequest):
    """Check propagation support with automatic alignment.

    Open the selected sources and report the reason if propagation
    is unavailable. This check does not build consensus.
    """
    from memdiver.engine.consensus_propagation import propagation_refusal
    from memdiver.engine.consensus_service import open_consensus_sources

    if len(req.dump_paths) < 2:
        raise HTTPException(status_code=400, detail="Need at least 2 dumps")
    km = decode_key_material(req.passphrase, req.key_hex, req.kem_key_hex) or {}
    with open_consensus_sources(req.dump_paths, key_material=km,
                                region_filter=request_region_filter(req)) as sources:
        refusal = propagation_refusal(sources)
    if refusal is None:
        return {"available": True}
    return {"available": False, "code": refusal.code, "message": refusal.message}


@router.post("/consensus/reference/rows", response_model=ConsensusReferenceRowsResponse)
def consensus_reference_rows(
    req: ConsensusReferenceRowsRequest,
    manager: ConsensusSessionManager = Depends(get_consensus_manager),
):
    from memdiver.app.tools_consensus_reference import reference_rows_result

    return reference_rows_result(after=req.after, limit=req.limit, **_reference_options(req, manager))


@router.post("/consensus/reference/check", response_model=ConsensusReferenceCheckResponse)
def consensus_reference_check(
    req: ConsensusReferenceCheckRequest,
    manager: ConsensusSessionManager = Depends(get_consensus_manager),
):
    from memdiver.app.tools_consensus_reference import reference_check_result

    return reference_check_result(
        build_id=req.build_id, source_row=req.source_row, byte_offset=req.byte_offset,
        target_row=req.target_row, **_reference_options(req, manager),
    )


@router.post("/consensus/anchor")
def consensus_anchor(req: AnchorConsensusRequest):
    """Compare windows relative to a separate anchor in each capture.

    Supply explicit locations, per-capture byte needles, or a key log.
    """
    from memdiver.app.composition import build_tool_session
    from memdiver.app.tools_consensus import anchor_consensus_result

    return anchor_consensus_result(
        build_tool_session(),
        dump_paths=req.dump_paths,
        anchors=req.anchors,
        needles=req.needles,
        occurrence=req.occurrence,
        delta_start=req.delta_start,
        length=req.length,
        min_instances=req.min_instances,
        include_bytes=req.include_bytes,
        mixed_ok=req.mixed_ok,
        keylog=req.keylog,
        anchor_label=req.anchor_label,
        related_labels=req.related_labels,
    ).payload


@router.post("/run-file", response_model=AnalysisRunResponse)
def run_file_analysis(request: AnalyzeFileRequest):
    """Submit single-file analysis and return a task ID.

    Return HTTP 404 before submission for a missing input. The
    completed result is the ``analysis_result`` artifact.
    """
    path = Path(request.dump_path)
    if not path.is_file():
        raise HTTPException(status_code=404, detail=f"File not found: {request.dump_path}")

    manager = _task_manager_or_503()
    worker_params: dict = {
        "task_root": str(manager.artifact_store.root),
        "dump_path": request.dump_path,
        "algorithms": list(request.algorithms),
        "user_regex": request.user_regex,
        "custom_patterns": request.custom_patterns,
        # Forward raw key material; the worker decodes it in-process so the
        # params stay JSON-friendly across the multiprocessing queue.
        "passphrase": request.passphrase,
        "key_hex": request.key_hex,
        "kem_key_hex": request.kem_key_hex,
    }
    record = manager.submit(
        kind="analysis",
        params=worker_params,
        runner_dotted="memdiver.app.pipeline.analysis_task_runner.run_file",
        stage_names=["analyze"],
    )
    return AnalysisRunResponse(
        task_id=record.task_id,
        status=record.status.value,
    )


@router.get("/patterns")
def list_patterns():
    """List available JSON pattern definitions."""
    patterns_dir = Path(__file__).parent.parent.parent / "algorithms" / "patterns"
    patterns = []
    if patterns_dir.is_dir():
        for f in sorted(patterns_dir.glob("*.json")):
            try:
                data = json.loads(f.read_text())
                patterns.append({
                    "filename": f.name,
                    "name": data.get("name", f.stem),
                    "description": data.get("description", ""),
                    "applicable_to": data.get("applicable_to", {}),
                })
            except Exception:
                logger.exception("Failed to load pattern %s", f.name)
                patterns.append({"filename": f.name, "name": f.stem, "description": "Error loading", "applicable_to": {}})
    return {"patterns": patterns}


@router.post("/batch", response_model=BatchRunResponse)
def run_batch(request: BatchRunRequest):
    """Submit batch analysis and return a task ID.

    The completed task includes a ``batch_result`` artifact.
    """
    manager = _task_manager_or_503()
    # Same single conversion seam as /run. Kept dict-based so each job's
    # AnalyzeRequest __post_init__ validation stays deferred to the worker's
    # per-job re-hydration (unchanged pool payload).
    worker_params: dict = batch_run_params(
        request, task_root=str(manager.artifact_store.root)
    )
    record = manager.submit(
        kind="batch",
        params=worker_params,
        runner_dotted="memdiver.app.pipeline.batch_task_runner.run_batch",
        stage_names=["batch"],
    )
    return BatchRunResponse(
        task_id=record.task_id,
        status=record.status.value,
    )


@router.post("/convergence")
def run_convergence(req: ConvergenceRequest):
    """Run convergence sweep: build consensus at N=[2..max] and return metrics."""
    from memdiver.engine.convergence import run_convergence_sweep
    from memdiver.engine.serializer import serialize_convergence_result

    paths = [Path(p) for p in req.dump_paths]
    missing = [p for p in paths if not p.exists()]
    if missing:
        raise HTTPException(status_code=404, detail=f"Files not found: {missing[:3]}")
    if len(paths) < 2:
        raise HTTPException(status_code=400, detail="Need at least 2 dumps")

    result = run_convergence_sweep(
        paths,
        n_values=req.n_values,
        max_fp=req.max_fp,
        force=req.force_memory,
    )
    return serialize_convergence_result(result)


@router.post("/verify-key/coverage")
def verify_key_coverage(req: VerifyCoverageRequest):
    from memdiver.app.tools_verify_key import verify_coverage

    km = decode_key_material(req.passphrase, req.key_hex, req.kem_key_hex) or {}
    try:
        return verify_coverage(req.dump_path, req.offset, req.length, req.view, km)
    except CapabilityError as exc:
        reraise_if_memory_budget(exc)
        raise HTTPException(status_code=exc.status, detail=exc.message) from exc


@router.post("/verify-key")
def verify_key(req: VerifyKeyRequest):
    """Check candidate bytes in the selected view against ciphertext evidence."""
    from memdiver.app.tools_pipeline import verify_key_result

    km = decode_key_material(req.passphrase, req.key_hex, req.kem_key_hex) or {}
    try:
        result = verify_key_result(
            dump_path=req.dump_path,
            offset=req.offset,
            length=req.length,
            ciphertext_hex=req.ciphertext_hex,
            cipher=req.cipher,
            iv_hex=req.iv_hex,
            nonce_hex=req.nonce_hex,
            aad_hex=req.aad_hex,
            tag_hex=req.tag_hex,
            view=req.view,
            key_material=km,
            **({"include_coverage": True} if req.include_coverage else {}),
        )
    except CapabilityError as exc:
        reraise_if_memory_budget(exc)
        raise HTTPException(status_code=exc.status, detail=exc.message) from exc

    return {
        "verified": result["verified"],
        "offset": result["offset"],
        "cipher": result["cipher"],
        "key_hex": result["key_hex"],
        **({"coverage": result["coverage"]} if "coverage" in result else {}),
    }


@router.post("/auto-export")
def auto_export(req: AutoExportRequest):
    """Select a region automatically and return the rendered pattern."""
    from memdiver.app.tools_pipeline import export_pattern

    km = decode_key_material(req.passphrase, req.key_hex, req.kem_key_hex)
    try:
        return export_pattern(
            dump_paths=list(req.dump_paths),
            fmt=req.format,
            name=req.name,
            align=req.align,
            context=req.context,
            key_material=km,
            force=req.force_memory,
        )
    except CapabilityError as exc:
        reraise_if_memory_budget(exc)
        raise HTTPException(status_code=exc.status, detail=str(exc)) from exc


@router.post("/manual-export")
def manual_export(req: ManualExportRequest):
    """Render a pattern from the selected offset and length.

    For Memory Slice input, the offset addresses packed captured
    memory. Supply key material for encrypted inputs.
    """
    from memdiver.app.tools_pipeline import manual_export_pattern

    km = decode_key_material(req.passphrase, req.key_hex, req.kem_key_hex)
    try:
        return manual_export_pattern(
            dump_paths=list(req.dump_paths),
            offset=req.offset,
            length=req.length,
            fmt=req.format,
            name=req.name,
            min_static_ratio=req.min_static_ratio,
            key_material=km,
        )
    except CapabilityError as exc:
        reraise_if_memory_budget(exc)
        raise HTTPException(status_code=exc.status, detail=str(exc)) from exc


@router.post("/export-keylog")
def export_keylog(
    req: ExportKeylogRequest,
    settings: Settings = Depends(get_api_settings),
):
    """Return an NSS key log for the supplied TLS secrets.

    If an output path is provided, it must be below the upload
    directory.
    """
    from memdiver.app.tools_pipeline import keylog_result

    # ``output_path`` is a WRITE, so it is contained even though this API's
    # localhost path parameters are otherwise an accepted, documented risk.
    # That exemption (see api/main.py) is scoped in writing to READS — the
    # operator deliberately points inspect/analysis at arbitrary local dump
    # files. An unvalidated write is a different class: ``keylog_result`` does
    # ``Path(output_path).write_text(...)``, so an out-of-tree path could land
    # on ~/.ssh/authorized_keys, a shell rc, or a .pth in site-packages.
    # Containment lives here, at the HTTP boundary, and NOT in the producer:
    # the CLI ``export-keylog`` command and the MCP tool legitimately write
    # wherever the operator's own shell can.
    resolved_output: str | None = None
    if req.output_path is not None:
        try:
            # Called here rather than as a Depends so an export WITHOUT an
            # output_path (the frontend's flow) still works on a server with no
            # upload directory chosen yet; only the contained write needs one.
            resolved_output = str(
                ensure_within(upload_dir_or_409(), Path(req.output_path))
            )
        except ValueError as exc:
            raise write_denial(
                "output_path", req.output_path, [upload_dir_or_409()],
                "keylog.txt", "upload directory", status=400) from exc

    try:
        return keylog_result(
            secrets=list(req.secrets),
            output_path=resolved_output,
        )
    except CapabilityError as exc:
        reraise_if_memory_budget(exc)
        raise HTTPException(status_code=exc.status, detail=exc.message) from exc

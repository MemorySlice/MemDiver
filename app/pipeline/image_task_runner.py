"""Dispatch image, extraction, symbol, and case export jobs."""

from __future__ import annotations

from typing import Any, Dict

from memdiver.app.pipeline.artifact_paths import task_result_artifact

STAGE = "image"
JOBS = ("profile", "open_view", "extract_process", "capture_folder", "extract_folder", "case_export", "isf_probe", "isf_try",
        "code_evidence", "siblings", "sibling_diff", "ram_map")


def _pakunoda_progress(ctx):
    """Adapter: pakunoda ``(stage, elapsed_s)`` -> a ``progress`` event (frontend contract)."""
    def emit(stage: str, elapsed: float) -> None:
        ctx.emit("progress", stage=STAGE, pct=0.0, msg=f"{stage}",
                 extra={"pakunoda_stage": stage, "elapsed_s": round(elapsed, 1)})
    return emit


def _job_controls(job: str, ctx) -> Dict[str, Any]:
    """Provide each supported job with its progress and cancellation callbacks.

    Profile and symbol jobs report phase and elapsed time. Folder
    jobs report progress for each capture.
    """
    if job == "profile":
        return {"progress": _pakunoda_progress(ctx), "cancel": ctx.is_cancelled}
    if job in ("isf_probe", "isf_try"):
        return {"progress": _pakunoda_progress(ctx), "cancel": ctx.is_cancelled}
    if job == "extract_folder":
        def extraction_progress(pct: float, name: str, capture: dict) -> None:
            ctx.emit("progress", stage=STAGE, pct=pct, msg=name, extra={"capture": capture})
        return {"progress": extraction_progress, "cancel": ctx.is_cancelled}
    if job in ("capture_folder", "ram_map"):
        def progress(pct: float, name: str) -> None:
            ctx.emit("progress", stage=STAGE, pct=pct, msg=name)
        return {"progress": progress, "cancel": ctx.is_cancelled}
    return {}


def _call_producer(job: str, args: Dict[str, Any], **controls: Any) -> Dict[str, Any]:
    if job == "ram_map":
        from pathlib import Path
        from memdiver.core.image.ram_map import build
        return build(args["view_path"], Path(args["case_dir"]), **controls)
    if job == "extract_folder":
        from memdiver.app.image_folder_extract import extract_image_folder
        return dict(extract_image_folder(**args, **controls).payload)
    from memdiver.app import (tools_case, tools_code_evidence, tools_image, tools_isf,
                              tools_sibling_diff)
    producers = {"code_evidence": tools_code_evidence.code_evidence_result,
"profile": tools_image.image_profile_result,
                 "open_view": tools_image.image_open_view_result,
                 "capture_folder": tools_image.image_capture_folder_result,
                 "extract_process": tools_image.image_extract_process_result,
                 "siblings": tools_image.image_siblings_result,
                 "sibling_diff": tools_sibling_diff.sibling_diff_result,
                 "case_export": tools_case.case_export_result,
                 "isf_probe": tools_isf.isf_probe_result,
                 "isf_try": tools_isf.isf_try_result}
    return dict(producers[job](**args, **controls).payload)


def run_image_job(params: Dict[str, Any], ctx) -> Dict[str, Any]:
    """Worker entry. ``params``: ``job`` (one of :data:`JOBS`), ``args`` (producer kwargs),
    ``task_root`` / ``artifact_dir``. Returns ``{"artifacts": [...], "summary": {...}}``."""
    from memdiver.core.service_errors import CapabilityError
    job = params.get("job")
    if job not in JOBS:
        raise ValueError(f"unknown image job: {job!r}")
    ctx.emit("stage_start", stage=STAGE, pct=0.0, msg=f"image {job}")
    try:
        payload = _call_producer(job, dict(params.get("args", {})), **_job_controls(job, ctx))
    except CapabilityError as exc:
        if exc.code == "cancelled":
            ctx.emit("error", error="cancelled")
            raise RuntimeError(f"image {job} cancelled") from exc
        ctx.emit("error", error=exc.message)
        raise ValueError(exc.message) from exc
    artifact = task_result_artifact(payload, params, ctx, "image")
    ctx.emit("stage_end", stage=STAGE, pct=1.0, msg=f"image {job} done", extra=payload)
    return {"artifacts": [artifact], "summary": payload}

"""Run batch analysis in a task worker and write a downloadable result.

Run inner jobs with threads and send progress through the task context.
"""

from __future__ import annotations

import hashlib
import json
import logging
from pathlib import Path
from typing import Any, Dict, List, Optional

from memdiver.app.pipeline.artifact_paths import resolve_artifact_dir

from memdiver.app.pipeline.artifact_events import EmittingArtifactList
from memdiver.core.artifact_util import register_artifact

logger = logging.getLogger("memdiver.app.pipeline.batch_task_runner")


# MOVED to memdiver.core.artifact_util (P3.2 dedup)
# def _register_artifact(
#     artifacts: List[Dict[str, Any]],
#     artifact_dir: Path,
#     *,
#     name: str,
#     relpath: str,
#     media_type: str = "application/octet-stream",
# ) -> Dict[str, Any]:
#     """Compute size + sha256 and append an artifact spec dict."""
#     full = artifact_dir / relpath
#     try:
#         size = full.stat().st_size
#     except OSError:
#         size = 0
#     sha = hashlib.sha256(full.read_bytes()).hexdigest() if full.is_file() else None
#     spec = {
#         "name": name,
#         "relpath": relpath,
#         "media_type": media_type,
#         "size": size,
#         "sha256": sha,
#     }
#     artifacts.append(spec)
#     return spec


def _job_dict_to_request(job: Dict[str, Any], *, force_memory: bool = False):
    """Convert serialized job inputs and validate the request.

    Convert library directories to paths. A job-specific memory override
    takes priority over the batch setting.
    """
    from memdiver.core.input_schemas import AnalyzeRequest

    return AnalyzeRequest(
        library_dirs=[Path(d) for d in job["library_dirs"]],
        phase=job["phase"],
        protocol_version=job["protocol_version"],
        keylog_filename=job.get("keylog_filename", "keylog.csv"),
        template_name=job.get("template_name", "Auto-detect"),
        max_runs=job.get("max_runs", 10),
        normalize=job.get("normalize", False),
        expand_keys=job.get("expand_keys", True),
        algorithms=job.get("algorithms"),
        force=bool(job.get("force_memory", force_memory)),
    )


def run_batch(params: Dict[str, Any], ctx) -> Dict[str, Any]:
    """Run the jobs in a batch task and save the summary and artifact.

    Require a nonempty job list. Set ``workers`` to select the number of
    inner threads. Write a single JSON object or JSON Lines as requested.
    The result gives batch totals and the registered artifact.
    """
    from memdiver.core.input_schemas import BatchRequest
    from memdiver.engine.batch import BatchRunner

    artifact_dir = resolve_artifact_dir(params, ctx)

    jobs_raw: List[Dict[str, Any]] = list(params.get("jobs", []))
    if not jobs_raw:
        raise ValueError("batch params: jobs list is empty")
    output_format = params.get("output_format", "json")
    workers = int(params.get("workers", 1))

    force_memory = bool(params.get("force_memory", False))
    jobs = [_job_dict_to_request(j, force_memory=force_memory) for j in jobs_raw]
    batch = BatchRequest(jobs=jobs, output_format=output_format)

    total = len(jobs)
    ctx.emit(
        "stage_start",
        stage="batch",
        pct=0.0,
        msg=f"running {total} job(s) workers={workers}",
    )

    def _progress(current: int, total_jobs: int, status: Optional[str]) -> None:
        # Mirror app.pipeline.pipeline_runner's bridge: forward as fine-grained
        # progress on the parent stage. ``current``/``total_jobs`` lets
        # the UI render a job counter alongside the percentage.
        if ctx.is_cancelled():
            # BatchRunner has no cancel hook of its own; this still gives
            # us a best-effort early-exit signal once the in-flight job
            # finishes — same as nsweep / brute_force behavior elsewhere.
            return
        pct = (current / total_jobs) if total_jobs else None
        ctx.emit(
            "progress",
            stage="batch",
            pct=pct,
            msg=status or "",
            extra={"completed": current, "total": total_jobs},
        )

    # Force threads to avoid nesting a ProcessPool inside the
    # TaskManager-provided worker process (see module docstring).
    runner = BatchRunner(workers=workers, use_processes=False)
    result = runner.run(batch, progress_callback=_progress)
    result_dict = result.to_dict()

    # Persist the aggregated batch result so it can be downloaded via
    # the artifact API. We honor output_format the same way the CLI
    # does: jsonl gets newline-delimited per-job records, json a single
    # pretty-printed object.
    relpath = "batch/result.jsonl" if output_format == "jsonl" else "batch/result.json"
    out_path = artifact_dir / relpath
    out_path.parent.mkdir(parents=True, exist_ok=True)
    if output_format == "jsonl":
        lines = [json.dumps(j) for j in result_dict.get("jobs", [])]
        summary = {k: v for k, v in result_dict.items() if k != "jobs"}
        summary["_type"] = "summary"
        lines.append(json.dumps(summary))
        out_path.write_text("\n".join(lines) + "\n")
    else:
        out_path.write_text(json.dumps(result_dict, indent=2))

    # Emitting list: the batch_result registration below streams a live
    # ``artifact`` event (see app.pipeline.artifact_events).
    artifacts: List[Dict[str, Any]] = EmittingArtifactList(ctx)
    register_artifact(
        artifacts,
        artifact_dir,
        name="batch_result",
        relpath=relpath,
        media_type=(
            "application/x-ndjson" if output_format == "jsonl"
            else "application/json"
        ),
    )

    summary = {
        "total_jobs": result_dict.get("total_jobs", total),
        "succeeded_count": result_dict.get("succeeded_count", 0),
        "failed_count": result_dict.get("failed_count", 0),
        "total_duration_seconds": result_dict.get("total_duration_seconds", 0.0),
        "output_format": output_format,
        "result_path": str(out_path),
    }
    ctx.emit(
        "stage_end",
        stage="batch",
        pct=1.0,
        msg=(
            f"{summary['succeeded_count']}/{summary['total_jobs']} jobs "
            f"succeeded in {summary['total_duration_seconds']:.1f}s"
        ),
        extra=summary,
    )

    return {"artifacts": artifacts, "summary": summary}

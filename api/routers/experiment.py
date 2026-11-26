"""Submit capture experiments and run single captures over HTTP.

An experiment returns a task ID. Follow its progress on the task
WebSocket. A single capture returns the capture report directly.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import List, Optional

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from memdiver.api.dependencies import task_manager_or_503 as _task_manager_or_503
from memdiver.api.models import MemoryOverrideFields

logger = logging.getLogger("memdiver.api.routers.experiment")

router = APIRouter()


class ExperimentRunRequest(MemoryOverrideFields):
    """Specify a target and options for a background capture experiment."""

    target: str = Field(..., description="Path to target binary or script.")
    num_runs: int = Field(default=10, ge=1, le=200,
                          description="Iterations per dump tool.")
    tools: Optional[List[str]] = Field(
        default=None,
        description="Dump tools to use (default: auto-detect).",
    )
    export_format: str = Field(
        default="volatility3",
        description="Plugin export format: volatility3 | yara | json.",
    )
    oracle_id: Optional[str] = Field(
        default=None,
        description="Reserved for armed-oracle verification (Phase 25+).",
    )
    protocol_version: str = Field(
        default="TLS13",
        description="Protocol tag surfaced to the SPA in the result summary.",
    )
    phase: str = Field(
        default="pre_abort",
        description="Phase tag surfaced to the SPA in the result summary.",
    )


class ExperimentRunResponse(BaseModel):
    task_id: str
    status: str


@router.post("/run", response_model=ExperimentRunResponse)
def run_experiment_endpoint(request: ExperimentRunRequest):
    """Check the capture backend and return the submitted task ID and status.

    The target must be nonempty. The worker handles target execution.
    """
    manager = _task_manager_or_503()

    # Light pre-flight validation: bare-string targets like an empty
    # string are obviously bogus and would otherwise tie up a worker.
    if not request.target.strip():
        raise HTTPException(
            status_code=400, detail="target must be a non-empty path",
        )

    from memdiver.app.experiment_orchestration import _capture_orchestrator

    # The worker's own capture-backend preflight, run before submission so an
    # absent or broken capture extra is the same 412 the SPA renders as its
    # install notice (CapabilityError -> app-level handler), never a 500.
    _capture_orchestrator(request.tools)
    params = request.model_dump()
    # Hand the worker the same task_root pipeline_runner uses so it can
    # derive ``<task_root>/<task_id>`` itself from ctx.task_id.
    params["task_root"] = str(Path(manager.artifact_store.root))

    record = manager.submit(
        kind="experiment",
        params=params,
        runner_dotted="memdiver.app.pipeline.experiment_task_runner.run_experiment",
        stage_names=["capture", "consensus", "verify"],
    )
    return ExperimentRunResponse(
        task_id=record.task_id,
        status=record.status.value,
    )


class CaptureRequest(BaseModel):
    """Request body for ``POST /api/experiment/capture`` (one dump of a live process)."""

    target: str = Field(..., description="Process ID, or process / Android package name.")
    tool: str = Field(default="memslicer", description="memslicer | lldb | fridump.")
    device: str = Field(
        default="local",
        description="local | usb | usb:<frida-device-id> | remote:<host>[:<port>].")
    output: Optional[str] = Field(
        default=None,
        description="Output dump path (default: <task artifact root>/captures/...).")
    max_region_size: Optional[int] = Field(
        default=None, ge=1, description="Skip (and report) regions >= this many bytes.")
    include_large_readonly: bool = Field(
        default=False,
        description="lldb: also capture non-writable regions >= 100 MiB.")
    timeout: Optional[float] = Field(default=None, gt=0,
                                     description="Backend timeout in seconds.")


def _default_capture_output(request: CaptureRequest) -> str:
    import datetime
    import re

    root = Path(_task_manager_or_503().artifact_store.root) / "captures"
    stem = re.sub(r"[^A-Za-z0-9._-]+", "_", request.target.strip()) or "target"
    stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    ext = "msl" if request.tool == "memslicer" else "bin"
    return str(root / f"{stem}_{request.tool}_{stamp}.{ext}")


def _confine_capture_output(output: str) -> None:
    """Check a client-selected output against write roots when the sandbox is active."""
    from memdiver.api.read_roots import sandbox_roots, write_roots
    from memdiver.core import path_sandbox

    if not sandbox_roots():
        return
    path_sandbox.contain_write_target(
        output, write_roots(), field="output path", example_name="out/result",
        where="MemDiver home + upload dir")


@router.post("/capture")
def capture_endpoint(request: CaptureRequest) -> dict:
    """Capture one dump and return its report.

    The report lists recorded skipped spans and summary warnings. If the
    backend reports capture failure, ``ok`` is false and ``error`` gives the
    reason. Invalid request inputs and unavailable backends raise errors.
    """
    from memdiver.app.experiment_orchestration import capture_result

    if not request.target.strip():
        raise HTTPException(status_code=400, detail="target must be a pid or a name")
    if request.output:
        _confine_capture_output(request.output)
    output = request.output or _default_capture_output(request)
    return capture_result(
        target=request.target, output=output, tool=request.tool,
        device=request.device, max_region_size=request.max_region_size,
        include_large_readonly=request.include_large_readonly,
        timeout=request.timeout)

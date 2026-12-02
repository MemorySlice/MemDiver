"""Run a named Volatility plugin on a view's image in a background task."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict

from memdiver.app.pipeline.artifact_paths import task_result_artifact
from memdiver.app.pipeline.progress_emitter import emit_capability_error

STAGE = "vol3_exec_view"


def run_exec_view_job(params: Dict[str, Any], ctx) -> Dict[str, Any]:
    """Run :func:`vol3_exec_view_result` and save its payload as the task artifact."""
    from memdiver.app.vol3_view_exec import vol3_exec_view_result
    from memdiver.core.service_errors import CapabilityError

    kwargs = dict(params.get("kwargs", {}))
    roots = kwargs.pop("read_roots", None)
    ctx.emit("stage_start", stage=STAGE, pct=0.0, msg=f"vol {kwargs.get('plugin', '')}")
    try:
        payload = dict(vol3_exec_view_result(
            read_roots=[Path(root) for root in roots] if roots is not None else None,
            **kwargs).payload)
    except CapabilityError as exc:
        raise emit_capability_error(ctx, exc) from exc
    artifact = task_result_artifact(payload, params, ctx, "vol3_exec_view")
    ctx.emit("stage_end", stage=STAGE, pct=1.0, msg="vol run done", extra=payload)
    return {"artifacts": [artifact], "summary": payload}

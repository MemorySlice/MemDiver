"""Run a Volatility plugin in a background task."""

from __future__ import annotations

from typing import Any, Dict

from memdiver.app.pipeline.artifact_paths import task_result_artifact
from memdiver.app.pipeline.progress_emitter import progress_emitter

STAGE = "vol3"


def run_vol3_job(params: Dict[str, Any], ctx) -> Dict[str, Any]:
    """Run a Volatility plugin and return the result artifact and summary."""
    from memdiver.app.tools_vol3 import vol3_run_result
    from memdiver.core.service_errors import CapabilityError
    args = dict(params.get("args", {}))
    ctx.emit("stage_start", stage=STAGE, pct=0.0, msg=f"vol3 run {args.get('plugin', '')}")
    try:
        payload = dict(vol3_run_result(
            progress=progress_emitter(ctx, STAGE, "vol3 run", scale=100.0),
            cancel=ctx.is_cancelled, **args).payload)
    except CapabilityError as exc:
        ctx.emit("error", error=exc.message)
        raise ValueError(exc.message) from exc
    artifact = task_result_artifact(payload, params, ctx, "vol3")
    ctx.emit("stage_end", stage=STAGE, pct=1.0, msg="vol3 run done", extra=payload)
    return {"artifacts": [artifact], "summary": payload}

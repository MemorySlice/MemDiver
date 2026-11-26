"""Run discovery across the selected captures in a background task."""

from __future__ import annotations

from typing import Any, Dict

from memdiver.app.pipeline.artifact_paths import task_result_artifact
from memdiver.app.pipeline.progress_emitter import progress_emitter

STAGE = "vol3_discover"


def run_discover_job(params: Dict[str, Any], ctx) -> Dict[str, Any]:
    """Run discovery across the selected captures and return the result artifact and summary."""
    from memdiver.app.tools_discover import discover_keys_result
    from memdiver.core.service_errors import CapabilityError
    from memdiver.engine.progress import Cancelled

    kwargs = dict(params.get("kwargs", {}))
    ctx.emit("stage_start", stage=STAGE, pct=0.0, msg="discover keys")
    try:
        payload = dict(discover_keys_result(
            is_cancelled=ctx.is_cancelled,
            on_progress=progress_emitter(ctx, STAGE, "discover"), **kwargs).payload)
    except Cancelled:
        ctx.emit("error", error="cancelled")
        raise RuntimeError("vol3 discover cancelled") from None
    except CapabilityError as exc:
        ctx.emit("error", error=exc.message,
                 extra={"code": exc.code, "category": exc.category.name})
        raise ValueError(exc.message) from None
    artifact = task_result_artifact(payload, params, ctx, STAGE)
    ctx.emit("stage_end", stage=STAGE, pct=1.0, msg="discover done")
    return {"artifacts": [artifact], "summary": payload}

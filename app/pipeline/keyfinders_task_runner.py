"""Run a key-finder scan in a background task."""

from __future__ import annotations

from typing import Any, Dict

from memdiver.app.pipeline.artifact_paths import task_result_artifact
from memdiver.app.pipeline.progress_emitter import progress_emitter

STAGE = "keyfinders"


def run_keyfinders_job(params: Dict[str, Any], ctx) -> Dict[str, Any]:
    """Run a key-finder scan and return the result artifact and summary."""
    from memdiver.app.tools_keyfinders import keyfinders_scan_result
    from memdiver.core.service_errors import CapabilityError
    args = dict(params.get("args", {}))
    ctx.emit("stage_start", stage=STAGE, pct=0.0,
             msg=f"key-finder scan {','.join(args.get('finders', ()))}")
    try:
        payload = dict(keyfinders_scan_result(
            progress=progress_emitter(ctx, STAGE, "key-finder scan"), **args).payload)
    except CapabilityError as exc:
        ctx.emit("error", error=exc.message)
        raise ValueError(exc.message) from exc
    artifact = task_result_artifact(payload, params, ctx, "keyfinders")
    ctx.emit("stage_end", stage=STAGE, pct=1.0, msg="key-finder scan done",
             extra={"row_count": payload["row_count"], "truncated": payload["truncated"]})
    return {"artifacts": [artifact], "summary": payload}

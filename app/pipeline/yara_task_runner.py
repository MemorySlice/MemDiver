"""Run a YARA scan in a background task."""

from __future__ import annotations

from typing import Any, Dict

from memdiver.app.pipeline.artifact_paths import task_result_artifact
from memdiver.app.pipeline.progress_emitter import progress_emitter

STAGE = "yara"


def run_yara_job(params: Dict[str, Any], ctx) -> Dict[str, Any]:
    """Run a YARA scan and return the result artifact and summary."""
    from memdiver.app.tools_yara import yara_scan_dump_result
    from memdiver.core.service_errors import CapabilityError
    args = dict(params.get("args", {}))
    ctx.emit("stage_start", stage=STAGE, pct=0.0, msg="YARA scan")
    try:
        payload = dict(yara_scan_dump_result(
            progress=progress_emitter(ctx, STAGE, "YARA scan"),
            cancel=ctx.is_cancelled, **args).payload)
    except CapabilityError as exc:
        ctx.emit("error", error="cancelled" if exc.code == "cancelled" else exc.message)
        if exc.code == "cancelled":
            raise RuntimeError("yara scan cancelled") from exc
        raise ValueError(exc.message) from exc
    artifact = task_result_artifact(payload, params, ctx, "yara")
    ctx.emit("stage_end", stage=STAGE, pct=1.0, msg="YARA scan done",
             extra={"row_count": payload["row_count"], "complete": payload["complete"],
                    "truncated": payload["truncated"]})
    return {"artifacts": [artifact], "summary": payload}

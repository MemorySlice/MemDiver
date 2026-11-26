"""Extract strings from a capture in a background task."""

from __future__ import annotations

from typing import Any, Dict

from memdiver.app.pipeline.artifact_paths import task_result_artifact
from memdiver.app.pipeline.progress_emitter import progress_emitter

STAGE = "strings"


def run_strings_job(params: Dict[str, Any], ctx) -> Dict[str, Any]:
    """Extract strings from a capture and return the result artifact and summary."""
    from memdiver.app.tools_strings import strings_table_result
    from memdiver.core.service_errors import CapabilityError
    args = dict(params.get("args", {}))
    ctx.emit("stage_start", stage=STAGE, pct=0.0,
             msg=f"strings table {','.join(args.get('encodings', ()))}")
    try:
        payload = dict(strings_table_result(
            progress=progress_emitter(ctx, STAGE, "strings table"), **args).payload)
    except CapabilityError as exc:
        ctx.emit("error", error=exc.message)
        raise ValueError(exc.message) from exc
    artifact = task_result_artifact(payload, params, ctx, "strings")
    ctx.emit("stage_end", stage=STAGE, pct=1.0, msg="strings table done",
             extra={"row_count": payload["row_count"], "truncated": payload["truncated"]})
    return {"artifacts": [artifact], "summary": payload}

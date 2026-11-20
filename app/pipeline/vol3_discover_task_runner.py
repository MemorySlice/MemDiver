"""TaskManager worker entry for ``vol3_discover`` (``POST /api/vol3/discover`` as a job).

The blind run sweeps every member's memory for proven keys (seconds per member, plus
keyscan and an optional synthesis), which must not hold a web-server thread. REST
therefore always submits it as a job; the MCP tool and the CLI stay synchronous.

The worker reuses the producer :func:`memdiver.app.tools_discover.discover_keys_result`
unchanged: its ``on_progress`` reports become ``progress`` events and its ``is_cancelled``
is the task's cancel event (checked between members and sweep chunks). The payload is
written as the ``vol3_discover_result`` artifact (``vol3_discover/result.json``) and sent
as the terminal ``summary``. A refusal's ``code`` / ``category`` ride on the ``error``
event's ``extra`` so the UI can show them.

``params``: ``kwargs`` -- the producer's keyword arguments as the REST surface resolved
them -- and ``task_root``. The function stays top-level and imports lazily so the spawn
worker can pickle it and an import problem surfaces as a reported task failure.
"""

from __future__ import annotations

from typing import Any, Dict

from memdiver.app.pipeline.artifact_paths import task_result_artifact
from memdiver.app.pipeline.progress_emitter import progress_emitter

STAGE = "vol3_discover"


def run_discover_job(params: Dict[str, Any], ctx) -> Dict[str, Any]:
    """Worker entry. Returns ``{"artifacts": [...], "summary": <payload>}``."""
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

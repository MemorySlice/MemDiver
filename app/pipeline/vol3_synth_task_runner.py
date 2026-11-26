"""Run plugin synthesis in a worker and write its result artifact.

Forward progress and cancel signals to the synthesis service.
When registration is requested, include review metadata and
any generated YARA text in the result.
"""

from __future__ import annotations

from typing import Any, Dict

from memdiver.app.pipeline.artifact_paths import task_result_artifact
from memdiver.app.pipeline.progress_emitter import progress_emitter

STAGE = "vol3_synth"


def _producer_kwargs(params: Dict[str, Any]) -> Dict[str, Any]:
    """The producer's kwargs: tuples restored, container key material decoded."""
    from memdiver.core.key_material import from_hex

    kwargs = dict(params.get("kwargs", {}))
    kwargs["verify_on"] = tuple(kwargs.get("verify_on", ()))
    wire = dict(params.get("key_material_hex") or {})
    kwargs["key_material"] = from_hex(
        wire.get("passphrase"), wire.get("key_hex"), wire.get("kem_key_hex")) or {}
    return kwargs


def run_synth_job(params: Dict[str, Any], ctx) -> Dict[str, Any]:
    """Run synthesis and return its review summary and result artifact."""
    from memdiver.app.tools_pipeline import synthesize_vol3_plugin
    from memdiver.core.service_errors import CapabilityError
    from memdiver.engine.progress import Cancelled

    kwargs = _producer_kwargs(params)
    ctx.emit("stage_start", stage=STAGE, pct=0.0, msg=f"synthesize {kwargs.get('name', '')}")
    try:
        payload = synthesize_vol3_plugin(
            is_cancelled=ctx.is_cancelled,
            on_progress=progress_emitter(ctx, STAGE, "synthesize"), **kwargs)
    except Cancelled:
        ctx.emit("error", error="cancelled")
        raise RuntimeError("vol3 synthesis cancelled") from None
    except CapabilityError as exc:
        ctx.emit("error", error=exc.message,
                 extra={"code": exc.code, "category": exc.category.name})
        raise ValueError(exc.message) from None
    if params.get("registration_case"):
        from pathlib import Path

        payload = {**payload, "review": {"task_id": ctx.task_id, "case_dir": params["registration_case"]}}
        if params.get("source_hunt_id"):
            payload["source_hunt_id"] = params["source_hunt_id"]
        yara = next((Path(path) for path in payload.get("export_files", []) if path.endswith(".yar")), None)
        if yara is not None and yara.is_file():
            payload["review_yara"] = yara.read_text(encoding="utf-8")
    artifact = task_result_artifact(payload, params, ctx, STAGE)
    ctx.emit("stage_end", stage=STAGE, pct=1.0, msg="synthesis done")
    return {"artifacts": [artifact], "summary": payload}

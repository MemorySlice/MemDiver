"""Resolve task output directories and describe written JSON artifacts."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Dict, Optional


def resolve_artifact_dir(
    params: Dict[str, Any], ctx, fallback_subdir: Optional[str] = None
) -> Path:
    """Choose the task output directory and create it if needed.

    Prefer an explicit artifact directory. Otherwise append the task
    ID to the task root, or to *fallback_subdir* when given. A missing
    root with no fallback raises ``KeyError``.
    """
    if "artifact_dir" in params:
        artifact_dir = Path(params["artifact_dir"]).expanduser()
    elif "task_root" in params:
        artifact_dir = Path(params["task_root"]).expanduser() / ctx.task_id
    elif fallback_subdir is not None:
        artifact_dir = Path(fallback_subdir).expanduser() / ctx.task_id
    else:
        # Preserve the historical KeyError from params["task_root"].
        artifact_dir = Path(params["task_root"]).expanduser() / ctx.task_id
    artifact_dir.mkdir(parents=True, exist_ok=True)
    return artifact_dir


def write_json_artifact(
    payload: Dict[str, Any], artifact_dir: Path, *, name: str, relpath: str
) -> Dict[str, Any]:
    """Write ``payload`` as indented JSON at ``artifact_dir / relpath``; return its spec.

    The spec is the dict shape ``TaskManager._on_success`` consumes; ``size``
    and ``sha256`` describe the exact bytes written (no re-read of the file).
    """
    out_path = artifact_dir / relpath
    out_path.parent.mkdir(parents=True, exist_ok=True)
    data = json.dumps(payload, indent=2).encode("utf-8")
    out_path.write_bytes(data)
    return {"name": name, "relpath": relpath, "media_type": "application/json",
            "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def task_result_artifact(
    payload: Dict[str, Any], params: Dict[str, Any], ctx, kind: str
) -> Dict[str, Any]:
    """Write the task payload to the result file for this kind of job."""
    artifact_dir = resolve_artifact_dir(params, ctx, fallback_subdir=f"./{kind}_output")
    return write_json_artifact(payload, artifact_dir, name=f"{kind}_result",
                               relpath=f"{kind}/result.json")


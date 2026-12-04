"""Provide importable worker entry points for task-manager tests.

The spawn context loads these functions in a child process.
"""

from __future__ import annotations

import time
from typing import Any, Dict


def echo_runner(params: Dict[str, Any], ctx) -> Dict[str, Any]:
    """Emit start, halfway, and end events, then return the input parameters."""
    ctx.emit("stage_start", stage="echo", pct=0.0, msg="started")
    ctx.emit("progress", stage="echo", pct=0.5, msg="halfway")
    ctx.emit("stage_end", stage="echo", pct=1.0, msg="done")
    return {"summary": {"echoed": params}, "artifacts": []}


def failing_runner(params: Dict[str, Any], ctx) -> Dict[str, Any]:
    raise RuntimeError("boom: " + str(params.get("why", "")))


def failing_mid_stage_runner(params: Dict[str, Any], ctx) -> Dict[str, Any]:
    """Finish ``first``, start ``second`` and raise inside it (no ``stage_end``)."""
    ctx.emit("stage_start", stage="first", pct=0.0, msg="started")
    ctx.emit("stage_end", stage="first", pct=1.0, msg="done")
    ctx.emit("stage_start", stage="second", pct=0.0, msg="started")
    raise RuntimeError("boom in second")


def cancellable_runner(params: Dict[str, Any], ctx) -> Dict[str, Any]:
    """Spin until cancelled, emitting a heartbeat."""
    iterations = int(params.get("iterations", 200))
    for i in range(iterations):
        if ctx.is_cancelled():
            ctx.emit("progress", stage="spin", pct=-1.0, msg="cancelled-ack")
            return {"cancelled": True}
        ctx.emit("progress", stage="spin", pct=i / iterations)
        time.sleep(0.01)
    return {"cancelled": False}


def stubborn_runner(params: Dict[str, Any], ctx) -> Dict[str, Any]:
    """Sleep for the requested duration without checking for cancellation.

    Use this runner to test forced teardown while a task is active.
    """
    time.sleep(float(params.get("seconds", 30.0)))
    return {"slept": True}


def artifact_registering_runner(params: Dict[str, Any], ctx) -> Dict[str, Any]:
    """Register two artifacts shortly before returning.

    The parent must drain the artifact events before publishing
    the terminal event and closing the progress channel.
    """
    from pathlib import Path

    from memdiver.app.pipeline.artifact_events import EmittingArtifactList
    from memdiver.core.artifact_util import register_artifact

    artifact_dir = Path(params["artifact_dir"])
    artifact_dir.mkdir(parents=True, exist_ok=True)
    (artifact_dir / "first.txt").write_text("first")
    (artifact_dir / "second.py").write_text("# second\n")

    ctx.emit("stage_start", stage="emit", pct=0.0, msg="started")

    artifacts = EmittingArtifactList(ctx)
    register_artifact(
        artifacts, artifact_dir,
        name="first_artifact", relpath="first.txt", media_type="text/plain",
    )
    register_artifact(
        artifacts, artifact_dir,
        name="vol3_plugin", relpath="second.py", media_type="text/x-python",
    )

    ctx.emit("stage_end", stage="emit", pct=1.0, msg="wrote 2 artifacts")
    return {"summary": {"ok": True}, "artifacts": artifacts}


def interrupted_runner(params: Dict[str, Any], ctx) -> Dict[str, Any]:
    """Raise KeyboardInterrupt in the worker to test how the manager records task failure."""
    ctx.emit("progress", stage="interrupted", pct=0.1, msg="about to be interrupted")
    raise KeyboardInterrupt


def killed_runner(params: Dict[str, Any], ctx) -> Dict[str, Any]:
    """Die the way an OOM kill or ``kill -9`` ends a worker: abruptly, mid-job."""
    import os
    import signal

    os.kill(os.getpid(), signal.SIGKILL)
    return {}  # pragma: no cover - never reached

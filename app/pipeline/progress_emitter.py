"""Shared ``progress``-event adapter for the capability job runners."""

from __future__ import annotations


def progress_emitter(ctx, stage: str, default_msg: str, scale: float = 1.0):
    """Adapt a producer's ``(value, description)`` callback to ``progress`` events.

    ``pct`` is ``value / scale`` clamped to ``[0, 0.99]`` (vol3 reports percent: scale 100).
    """
    def emit(value: float, description: str) -> None:
        pct = max(0.0, min(float(value) / scale, 0.99))
        ctx.emit("progress", stage=stage, pct=pct, msg=description or default_msg)
    return emit


def emit_capability_error(ctx, exc) -> ValueError:
    """Emit the task ``error`` event of a refused run and return the ``ValueError`` to raise.

    The event carries the refusal's ``code`` and ``category`` so a client can map
    it the way it maps a synchronous refusal.
    """
    ctx.emit("error", error=exc.message, extra={"code": exc.code, "category": exc.category.name})
    return ValueError(exc.message)

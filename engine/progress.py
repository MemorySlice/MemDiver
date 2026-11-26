"""Share progress events and cooperative cancellation checks across engine operations."""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Optional


@dataclass
class ProgressEvent:
    """One progress update from an engine function.

    Attributes:
        stage: Logical stage name (``"consensus"``, ``"search_reduce"``,
            ``"brute_force"``, ``"nsweep"``, ``"emit_plugin"``, or a
            sub-stage like ``"search_reduce:variance"``).
        pct: Fractional progress in ``[0.0, 1.0]``; ``-1.0`` is used for
            indeterminate events (stage start / one-off log).
        msg: Short human-readable status message.
        extra: Optional stage-specific payload. Stage counts, current N,
            candidate offset, etc. Must be JSON-serializable so a drain
            task can publish the event directly to a WebSocket client.
    """

    stage: str
    pct: float = -1.0
    msg: str = ""
    extra: Optional[Dict[str, Any]] = field(default_factory=dict)


ProgressFn = Callable[[ProgressEvent], None]


def noop_progress(_: ProgressEvent) -> None:
    """Default progress sink: drops every event."""


class CancelEvent:
    """Keep a thread-safe cancellation flag for an engine operation."""

    __slots__ = ("_event",)

    def __init__(self) -> None:
        self._event = threading.Event()

    def set(self) -> None:
        self._event.set()

    def is_set(self) -> bool:
        return self._event.is_set()

    def clear(self) -> None:
        self._event.clear()


class Cancelled(Exception):
    """Raised when an engine function observes cooperative cancellation."""


def check_cancel(cancel_event: Optional[Any]) -> None:
    """Raise :class:`Cancelled` if ``cancel_event`` is set.

    Accepts anything that has an ``is_set() -> bool`` method so callers
    can pass :class:`threading.Event`, :class:`multiprocessing.Event`, or
    :class:`CancelEvent` interchangeably.
    """

    if cancel_event is not None and cancel_event.is_set():
        raise Cancelled()


def raise_if_cancelled(is_cancelled: Optional[Callable[[], bool]]) -> None:
    """Raise :class:`Cancelled` if the ``is_cancelled()`` callable reports True.

    Companion to :func:`check_cancel` for callers holding a predicate rather
    than an event object. ``None`` means "not cancellable".
    """

    if is_cancelled is not None and is_cancelled():
        raise Cancelled()


def safe_emit(progress: Optional[ProgressFn], event: ProgressEvent) -> None:
    """Send the event to the callback and ignore callback exceptions."""

    if progress is None:
        return
    try:
        progress(event)
    except Exception:  # pragma: no cover - defensive
        pass

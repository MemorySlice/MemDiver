"""Publish and replay task progress on the server event loop.

Each task retains a bounded ring of recent events. When full,
the ring discards its oldest event. Subscriber queues can also
drop a new event when full. Replay can recover events still in
the ring.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections import deque
from dataclasses import asdict, dataclass, field
from typing import Any, AsyncIterator, Deque, Dict, List, Optional

logger = logging.getLogger("memdiver.api.services.progress_bus")

DEFAULT_RING_SIZE = 512


@dataclass
class Event:
    """Hold a task progress event and its payload.

    The bus assigns an increasing per-task sequence and the current
    wall-clock time when it publishes the event.
    """

    task_id: str
    type: str
    seq: int = 0
    ts: float = 0.0
    stage: Optional[str] = None
    pct: Optional[float] = None
    msg: Optional[str] = None
    extra: Optional[Dict[str, Any]] = None
    artifact: Optional[Dict[str, Any]] = None
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        # Drop None fields so WebSocket payloads stay compact and
        # schema-friendly for the TypeScript discriminated-union decoder.
        return {k: v for k, v in asdict(self).items() if v is not None}


@dataclass
class _TaskChannel:
    """Per-task state inside the bus."""

    ring: Deque[Event] = field(default_factory=lambda: deque(maxlen=DEFAULT_RING_SIZE))
    # ``None`` is the close sentinel pushed by ``_close_channel``; see there
    # for why a parked subscriber needs one instead of just a ``closed`` flag.
    subscribers: List["asyncio.Queue[Optional[Event]]"] = field(default_factory=list)
    next_seq: int = 1
    first_seq: int = 1  # smallest seq still in ring
    closed: bool = False


class ProgressBus:
    """Per-task ring-buffered progress broker."""

    def __init__(self, ring_size: int = DEFAULT_RING_SIZE) -> None:
        self._ring_size = ring_size
        self._channels: Dict[str, _TaskChannel] = {}

    # ----- publisher side --------------------------------------------------

    def publish(self, event: Event) -> Event:
        """Number a progress event, keep it in the ring, and send it to subscribers.

        Call from the event loop thread.
        """

        channel = self._channels.get(event.task_id)
        if channel is None:
            channel = _TaskChannel(
                ring=deque(maxlen=self._ring_size),
            )
            self._channels[event.task_id] = channel

        event.seq = channel.next_seq
        event.ts = time.time()
        channel.next_seq += 1

        # Before appending, if the ring is about to overflow, update
        # first_seq so subscribers know the oldest retained event.
        if len(channel.ring) == self._ring_size:
            channel.first_seq = channel.ring[1].seq if len(channel.ring) > 1 else event.seq
        elif not channel.ring:
            channel.first_seq = event.seq
        channel.ring.append(event)

        self._fanout(event.task_id, channel, event, f"event seq={event.seq}")
        return event

    def _fanout(
        self,
        task_id: str,
        channel: _TaskChannel,
        item: Optional[Event],
        what: str,
    ) -> None:
        """Send an item to each live subscriber queue.

        Log and drop the item for any full queue.
        """

        for q in list(channel.subscribers):
            try:
                q.put_nowait(item)
            except asyncio.QueueFull:
                logger.warning(
                    "progress bus subscriber queue full on task %s; dropping %s",
                    task_id, what,
                )

    # ----- subscriber side -------------------------------------------------

    def replay(self, task_id: str, since_seq: int = 0) -> List[Event]:
        """Return retained events with sequence numbers after *since_seq*.

        If the requested range predates the ring, some events are unavailable.
        """

        channel = self._channels.get(task_id)
        if channel is None:
            return []
        return [e for e in channel.ring if e.seq > since_seq]

    def first_seq(self, task_id: str) -> int:
        """Smallest seq currently retained for ``task_id`` (1 if empty)."""

        channel = self._channels.get(task_id)
        if channel is None or not channel.ring:
            return 1
        return channel.ring[0].seq

    def subscribe(self, task_id: str) -> "Subscription":
        """Attach a live queue synchronously and return its async iterator.

        Attach before taking a replay snapshot. Skip live events already
        sent by replay. Close the subscription to detach its queue even
        if iteration never started.
        """

        channel = self._channels.get(task_id)
        if channel is None:
            channel = _TaskChannel(
                ring=deque(maxlen=self._ring_size),
            )
            self._channels[task_id] = channel

        q: "asyncio.Queue[Optional[Event]]" = asyncio.Queue(maxsize=1024)
        channel.subscribers.append(q)
        return Subscription(channel, q)

    def close_task(self, task_id: str) -> None:
        """Mark a task channel closed so its subscribers can finish."""

        channel = self._channels.get(task_id)
        if channel is None:
            return
        self._close_channel(task_id, channel)

    def close_all(self) -> None:
        """Close all channels during shutdown."""

        for task_id, channel in list(self._channels.items()):
            self._close_channel(task_id, channel)

    def _close_channel(self, task_id: str, channel: _TaskChannel) -> None:
        """Mark the channel closed and send the close sentinel to subscribers."""

        channel.closed = True
        self._fanout(task_id, channel, None, "close sentinel")

    def drop_task(self, task_id: str) -> None:
        """Remove a task's ring buffer entirely (call once nothing will read it)."""

        self._channels.pop(task_id, None)


class Subscription:
    """An attached live subscriber of one task channel (see :meth:`ProgressBus.subscribe`)."""

    def __init__(self, channel: _TaskChannel, queue: "asyncio.Queue[Optional[Event]]") -> None:
        self._channel = channel
        self._queue = queue
        self._iterator = self._drain()

    def __aiter__(self) -> "Subscription":
        return self

    async def __anext__(self) -> Event:
        return await self._iterator.__anext__()

    async def aclose(self) -> None:
        """Stop iterating and detach the queue (idempotent; safe if never iterated)."""
        await self._iterator.aclose()
        self._detach()

    def _detach(self) -> None:
        try:
            self._channel.subscribers.remove(self._queue)
        except ValueError:
            pass

    async def _drain(self) -> AsyncIterator[Event]:
        channel, q = self._channel, self._queue
        try:
            while True:
                # Fast path for a channel that was already closed before we
                # attached (or that we have now fully drained): nothing more
                # will ever arrive, so don't park on ``get`` at all.
                if channel.closed and q.empty():
                    return
                event = await q.get()
                # ``None`` is the close sentinel from ``_close_channel``. It
                # means the channel closed with nothing more coming, so the
                # pre-check above can no longer save us — we are already past
                # it, parked in ``get``. Ending here is what lets the
                # WebSocket handler fall out of its ``async for``.
                if event is None:
                    return
                yield event
                if event.type in ("done", "error"):
                    return
        finally:
            self._detach()

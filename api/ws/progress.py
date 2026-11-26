"""Replay and stream task progress events.

The WebSocket replays available events after the requested sequence
and streams live events until the task finishes or the client leaves.
The HTTP backfill route returns the available replay in one response.
"""

from __future__ import annotations

import asyncio
import logging
import time

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from memdiver.api.config import get_settings
from memdiver.api.dependencies import task_manager_or_503 as _manager_or_503
from memdiver.api.security import check_ws_token
from memdiver.api.services.progress_bus import Event
from memdiver.api.services.task_manager import (
    TERMINAL_STATUSES,
    TaskRecord,
    TaskStatus,
    get_task_manager,
)

logger = logging.getLogger("memdiver.api.ws.progress")

router = APIRouter(tags=["progress"])


def _record_terminal_frame(record: TaskRecord, since: int) -> dict:
    """Create a terminal event from a persisted task record.

    Use the following sequence number and the current timestamp. Include
    the saved run summary or error data when available.
    """
    if record.status is TaskStatus.SUCCEEDED:
        # The persisted run summary (escalation verdict / emit refusal) rides
        # on ``extra`` like the live ``done`` did; ``None`` is dropped.
        event = Event(task_id=record.task_id, type="done", msg="task succeeded",
                      extra=record.run_summary or None)
    else:
        error = "cancelled" if record.status is TaskStatus.CANCELLED else (
            record.error or record.status.value)
        event = Event(task_id=record.task_id, type="error", error=error,
                      extra=record.error_info or None)
    event.seq, event.ts = since + 1, time.time()
    return event.to_dict()


def _error_frame(task_id: str, error: str, since: int) -> dict:
    """Build an error event with a sequence after *since* and the current timestamp."""
    event = Event(task_id=task_id, type="error", error=error)
    event.seq, event.ts = since + 1, time.time()
    return event.to_dict()


async def _stream_live(websocket: WebSocket, subscription, since: int) -> None:
    """Send newer live events until a terminal event or subscription end."""
    async for event in subscription:
        if event.seq <= since:
            continue
        await websocket.send_json(event.to_dict())
        if event.type in ("done", "error"):
            return


async def _until_disconnect(websocket: WebSocket) -> None:
    """Wait until the WebSocket reports that the client disconnected."""
    while (await websocket.receive())["type"] != "websocket.disconnect":
        pass


async def _stream_until_disconnect(websocket: WebSocket, subscription, since: int) -> bool:
    """Stream until the subscription ends or the client disconnects.

    Return true if the stream finished first.
    """
    stream = asyncio.ensure_future(_stream_live(websocket, subscription, since))
    gone = asyncio.ensure_future(_until_disconnect(websocket))
    try:
        done, _ = await asyncio.wait({stream, gone}, return_when=asyncio.FIRST_COMPLETED)
    finally:
        # Also when THIS handler is cancelled (shutdown timeout): never leave the
        # children running, or the subscriber stays parked on the bus.
        for task in (stream, gone):
            task.cancel()
        await asyncio.gather(stream, gone, return_exceptions=True)
    if stream in done:
        stream.result()  # re-raise e.g. WebSocketDisconnect from a send
        return True
    return False


async def _send_replay(websocket: WebSocket, bus, task_id: str, since: int) -> tuple:
    """Replay retained events after *since*.

    Return the last sequence sent and whether replay reached a terminal
    event.
    """
    for backlog in bus.replay(task_id, since_seq=since):
        await websocket.send_json(backlog.to_dict())
        since = max(since, backlog.seq)
        if backlog.type in ("done", "error"):
            return since, True
    return since, False


@router.websocket("/ws/tasks/{task_id}")
async def ws_task_progress(
    websocket: WebSocket, task_id: str, since: int = 0, token: str | None = None
):
    """Replay and stream task progress events over a WebSocket.

    If an API token is configured, supply it as the ``token`` query
    parameter. A token mismatch closes the connection with code 1008.
    Use ``since`` to resume after a sequence number. For a terminal task
    without a retained terminal event, return one from the task record.
    """
    await websocket.accept()
    settings = get_settings()
    if settings.api_token and not check_ws_token(settings.api_token, token):
        await websocket.close(code=1008)
        return
    try:
        manager = get_task_manager()
    except RuntimeError as exc:
        await websocket.send_json(
            _error_frame(task_id, f"task manager not initialized: {exc}", since))
        await websocket.close()
        return

    bus = manager.progress_bus
    if manager.get(task_id) is None and not bus.replay(task_id, since_seq=0):
        await websocket.send_json(_error_frame(task_id, "unknown task", since))
        await websocket.close()
        return

    # Attach BEFORE the replay snapshot: an event published while the replay
    # is being sent (or before a later-attached subscriber would register) is
    # then in the queue; ``_stream_live`` drops the ones the replay covered.
    subscription = bus.subscribe(task_id)
    try:
        since, ended = await _send_replay(websocket, bus, task_id, since)
        record = manager.get(task_id)
        if not ended and record is not None and record.status in TERMINAL_STATUSES:
            # It may have ended (this life) after the replay above: its real
            # terminal event (``done`` with ``extra``) then wins over a frame
            # synthesized from the record.
            since, ended = await _send_replay(websocket, bus, task_id, since)
            if not ended:
                await websocket.send_json(_record_terminal_frame(record, since))
        if ended or (record is not None and record.status in TERMINAL_STATUSES):
            await websocket.close()
            return
        if not await _stream_until_disconnect(websocket, subscription, since):
            return  # the client is gone (or the server is shutting down)
        # Closed after a terminal event -- and also when ``subscribe`` ended
        # without one (e.g. bus/subscriber torn down), so the socket isn't
        # leaked open with no one left to send a terminal frame.
        await websocket.close()
    except WebSocketDisconnect:
        return
    except Exception:  # pragma: no cover - defensive
        logger.exception("websocket streaming error for task %s", task_id)
        try:
            await websocket.close()
        except Exception:
            pass
    finally:
        await subscription.aclose()


@router.get("/api/tasks/{task_id}/events")
def http_task_events(task_id: str, since: int = 0):
    """Return retained events after *since* in ascending sequence order.

    Return an empty list when there are no matching events.
    """
    manager = _manager_or_503()
    bus = manager.progress_bus
    events = bus.replay(task_id, since_seq=since)
    return {"task_id": task_id, "events": [e.to_dict() for e in events]}

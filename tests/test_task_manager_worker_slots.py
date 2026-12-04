"""Check worker-slot accounting and recovery from a broken pool.

Tasks stay pending until a worker slot is available. The broken
pool reports failure through submit.
"""

from __future__ import annotations

import asyncio
import time
from concurrent.futures import Future
from concurrent.futures.process import BrokenProcessPool

import pytest

from memdiver.api.services import task_manager as tm
from memdiver.api.services.artifact_store import ArtifactStore
from memdiver.api.services.progress_bus import ProgressBus
from memdiver.api.services.task_manager import TaskManager, TaskStatus

RUNNERS = "tests._task_runners"


@pytest.fixture
def manager(tmp_path):
    mgr = TaskManager(task_root=tmp_path / "tasks", artifact_store=ArtifactStore(tmp_path / "art"),
                      progress_bus=ProgressBus(), max_workers=2)
    loop = asyncio.new_event_loop()
    loop.run_until_complete(mgr.startup(loop))
    try:
        yield mgr, loop
    finally:
        mgr.shutdown(grace_s=0.0)
        stragglers = asyncio.all_tasks(loop)
        for task in stragglers:
            task.cancel()
        if stragglers:
            loop.run_until_complete(asyncio.gather(*stragglers, return_exceptions=True))
        loop.close()


def _until(mgr, loop, task_id, status, timeout=40.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        loop.run_until_complete(asyncio.sleep(0.05))
        if mgr.get(task_id).status == status:
            return time.monotonic()
    raise AssertionError(f"{task_id} never reached {status}: {mgr.get(task_id).status}")


def _submit(mgr, runner, params, kind="t"):
    return mgr.submit(kind=kind, params=params, runner_dotted=f"{RUNNERS}.{runner}",
                      stage_names=[kind]).task_id


def _record_stage_starts(mgr):
    starts = []
    original = mgr.progress_bus.publish

    def publish(event):
        if event.type == "stage_start" and event.msg == "task started":  # not the runner's own
            starts.append((event.task_id, time.monotonic()))
        return original(event)

    mgr.progress_bus.publish = publish
    return starts


@pytest.fixture
def occupied_workers(manager, monkeypatch):
    mgr, loop = manager
    monkeypatch.setattr(tm, "CANCEL_GATE_GRACE_S", 0.01)
    submit = mgr._submit_to_pool
    held = {}

    def submit_with_held_workers(entry, runner, params, queue, cancel_event, task_id):
        if runner == f"{RUNNERS}.stubborn_runner":
            future = Future()
            assert future.set_running_or_notify_cancel()
            held[task_id] = future
            return future
        return submit(entry, runner, params, queue, cancel_event, task_id)

    monkeypatch.setattr(mgr, "_submit_to_pool", submit_with_held_workers)
    for _ in range(2):
        task_id = _submit(mgr, "stubborn_runner", {}, kind="vol3_synth")
        _until(mgr, loop, task_id, TaskStatus.RUNNING)
        assert mgr.cancel(task_id)

    entered = asyncio.Queue()
    await_free_worker = mgr._await_free_worker

    async def observe_wait(task_id):
        entered.put_nowait(task_id)
        await await_free_worker(task_id)

    monkeypatch.setattr(mgr, "_await_free_worker", observe_wait)

    def assert_waiting(task_id):
        assert loop.run_until_complete(asyncio.wait_for(entered.get(), 40.0)) == task_id
        assert set(mgr._busy_futures()) == set(held.values())
        assert mgr.get(task_id).status == TaskStatus.PENDING

    def release():
        for task_id, future in held.items():
            if not future.done():
                mgr._drain_queue.put({tm.DRAIN_FLUSH_KEY: task_id})
                future.set_result({})

    try:
        yield assert_waiting, release, tuple(held)
    finally:
        release()


def test_a_job_queued_behind_stuck_cancelled_workers_stays_pending(manager, occupied_workers):
    mgr, loop = manager
    assert_waiting, release, stuck = occupied_workers
    starts = _record_stage_starts(mgr)
    follow_up = _submit(mgr, "echo_runner", {"x": 1})
    assert_waiting(follow_up)
    assert follow_up not in {tid for tid, _ in starts}

    release()
    _until(mgr, loop, follow_up, TaskStatus.SUCCEEDED)
    assert [tid for tid, _ in starts].count(follow_up) == 1
    assert all(mgr.get(tid).status == TaskStatus.CANCELLED for tid in stuck)


def test_a_cancel_while_waiting_for_a_worker_never_runs_the_job(manager, occupied_workers):
    mgr, loop = manager
    assert_waiting, release, _ = occupied_workers
    starts = _record_stage_starts(mgr)
    waiting = _submit(mgr, "echo_runner", {"x": 1})
    assert_waiting(waiting)
    assert mgr.cancel(waiting)

    nxt = _submit(mgr, "echo_runner", {"x": 2})
    assert_waiting(nxt)
    release()
    _until(mgr, loop, nxt, TaskStatus.SUCCEEDED)
    assert mgr.get(waiting).status == TaskStatus.CANCELLED
    assert waiting not in {tid for tid, _ in starts}


def test_one_stuck_worker_does_not_hold_back_the_next_job(manager, monkeypatch):
    """The existing grace behaviour: with a slot still free the next job starts at once."""
    mgr, loop = manager
    monkeypatch.setattr(tm, "CANCEL_GATE_GRACE_S", 0.3)
    stuck = _submit(mgr, "stubborn_runner", {"seconds": 20}, kind="vol3_synth")
    _until(mgr, loop, stuck, TaskStatus.RUNNING)
    queued = _submit(mgr, "echo_runner", {"x": 1})
    t0 = time.monotonic()
    assert mgr.cancel(stuck)
    assert _until(mgr, loop, queued, TaskStatus.SUCCEEDED) - t0 < 15.0


class _BrokenPool:
    """A pool whose ``submit`` refuses like a broken ``ProcessPoolExecutor`` -- with no
    private ``_broken`` attribute to read."""

    def __init__(self):
        self.shut_down = False

    def submit(self, *_args, **_kwargs):
        raise BrokenProcessPool("a worker died")

    def shutdown(self, wait=True, cancel_futures=False):
        self.shut_down = True


def test_a_pool_that_refuses_submit_is_replaced_and_the_job_runs(manager):
    mgr, loop = manager
    real, broken = mgr._pool, _BrokenPool()
    mgr._pool = broken
    real.shutdown(wait=True)
    task_id = _submit(mgr, "echo_runner", {"x": 1})
    _until(mgr, loop, task_id, TaskStatus.SUCCEEDED)
    assert broken.shut_down and mgr._pool is not broken


def test_a_fresh_pool_that_also_refuses_fails_the_task_instead_of_hanging(manager, monkeypatch):
    mgr, loop = manager
    real = mgr._pool
    mgr._pool = _BrokenPool()
    real.shutdown(wait=True)
    monkeypatch.setattr(mgr, "_new_pool", _BrokenPool)
    task_id = _submit(mgr, "echo_runner", {"x": 1})
    _until(mgr, loop, task_id, TaskStatus.FAILED)
    assert "BrokenProcessPool" in mgr.get(task_id).error

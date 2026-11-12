"""TaskManager: RUNNING means a worker runs it; a broken pool is detected by ``submit``.

* B5 (E2-FINFRA): a cancelled ``vol3_synth`` job frees the one-job gate after
  ``CANCEL_GATE_GRACE_S`` even when its worker is stuck. Once stuck workers
  occupy EVERY pool slot, the next job used to be marked RUNNING (persisted,
  ``stage_start`` published) while it only sat in the pool's queue. It now stays
  PENDING ("queued") until a worker is free.
* B6: a broken pool is recognised by ``submit`` raising ``BrokenProcessPool``
  (public API), not by reading the private ``ProcessPoolExecutor._broken``.

The runners live in ``tests/_task_runners.py`` so spawn can import them.
"""

from __future__ import annotations

import asyncio
import time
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


def test_a_job_queued_behind_stuck_cancelled_workers_stays_pending(manager, monkeypatch):
    mgr, loop = manager
    monkeypatch.setattr(tm, "CANCEL_GATE_GRACE_S", 0.3)
    starts = _record_stage_starts(mgr)
    stuck = []
    for _ in range(2):  # fill BOTH pool slots with workers that ignore their cancel
        task_id = _submit(mgr, "stubborn_runner", {"seconds": 6}, kind="vol3_synth")
        _until(mgr, loop, task_id, TaskStatus.RUNNING)
        assert mgr.cancel(task_id)
        stuck.append(task_id)
    follow_up = _submit(mgr, "echo_runner", {"x": 1})
    loop.run_until_complete(asyncio.sleep(2.0))  # gate long free (0.3 s), workers still asleep
    assert mgr.get(follow_up).status == TaskStatus.PENDING
    assert follow_up not in {tid for tid, _ in starts}
    # Once a stuck worker returns, the follow-up really runs.
    _until(mgr, loop, follow_up, TaskStatus.SUCCEEDED)
    assert [tid for tid, _ in starts].count(follow_up) == 1
    assert all(mgr.get(tid).status == TaskStatus.CANCELLED for tid in stuck)


def test_a_cancel_while_waiting_for_a_worker_never_runs_the_job(manager, monkeypatch):
    mgr, loop = manager
    monkeypatch.setattr(tm, "CANCEL_GATE_GRACE_S", 0.2)
    starts = _record_stage_starts(mgr)
    for _ in range(2):
        task_id = _submit(mgr, "stubborn_runner", {"seconds": 4}, kind="vol3_synth")
        _until(mgr, loop, task_id, TaskStatus.RUNNING)
        assert mgr.cancel(task_id)
    waiting = _submit(mgr, "echo_runner", {"x": 1})
    loop.run_until_complete(asyncio.sleep(1.0))
    assert mgr.cancel(waiting)
    nxt = _submit(mgr, "echo_runner", {"x": 2})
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

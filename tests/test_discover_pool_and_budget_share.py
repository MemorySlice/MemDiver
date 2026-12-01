"""Two bounds on ``vol3 discover``'s pointer pairing and per-member sweep.

* ``LearnerPool`` kept every learner (source + member + pointer index) open across all
  pairing stages, so peak memory grew with N. It now keeps at most ``max_open`` open
  (least recently used closed first, reopened on its next stage); up to that many are
  still opened exactly once for every stage.
* ``_sweep_one`` let keyscan use the whole member deadline before the differential sweep,
  which could then get no time at all. keyscan now stops at ``KEYSCAN_BUDGET_SHARE`` of the
  budget; the sweep keeps the whole deadline (the rest plus keyscan's unused time).
"""

from __future__ import annotations

from contextlib import contextmanager

import pytest

from memdiver.app import discover_pairing as dp
from memdiver.app import tools_discover as T
from memdiver.engine import candidate_oracle as co

PATHS = ("a.msl", "b.msl", "c.msl")


class _FakeOpens:
    """``open_learner`` stand-in counting opens, closes and concurrently open learners."""

    def __init__(self) -> None:
        self.opens, self.closes, self.open_now, self.peak = [], [], 0, 0
        self.thread_reads = []

    @contextmanager
    def __call__(self, pid, path):
        self.opens.append(path)
        self.open_now += 1
        self.peak = max(self.peak, self.open_now)
        try:
            yield (("member:" + path, "index:" + path),
                   lambda: self.thread_reads.append(path) or "threads:" + path)
        finally:
            self.open_now -= 1
            self.closes.append(path)


@pytest.fixture
def opens(monkeypatch):
    fake = _FakeOpens()
    monkeypatch.setattr(dp, "open_learner", fake)
    monkeypatch.setattr(dp, "_thread_search", lambda facts: "search:" + facts)
    return fake


def _stages(pool, stages=2):
    """Read every learner through the pool, *stages* times (member, then thread stage)."""
    seen = []
    for _ in range(stages):
        for pid, path in enumerate(PATHS):
            with pool.member(pid, path) as opened:
                seen.append(opened)
        for pid, path in enumerate(PATHS):
            with pool.thread_member(pid, path) as (opened, search):
                seen.append((opened, search))
    return seen


def test_up_to_max_open_each_learner_opens_once_for_every_stage(opens):
    with dp.LearnerPool() as pool:
        assert len(PATHS) <= dp.DEFAULT_MAX_OPEN_LEARNERS
        _stages(pool)
        assert sorted(opens.opens) == sorted(PATHS) and not opens.closes
    assert sorted(opens.closes) == sorted(PATHS)
    assert sorted(opens.thread_reads) == sorted(PATHS)    # registers read on the first ask


def test_max_open_bounds_concurrently_open_learners_with_identical_results(opens, monkeypatch):
    with dp.LearnerPool(max_open=None) as pool:
        unbounded = _stages(pool)
    assert opens.peak == len(PATHS)
    bounded_opens = _FakeOpens()
    monkeypatch.setattr(dp, "open_learner", bounded_opens)
    with dp.LearnerPool(max_open=1) as pool:
        bounded = _stages(pool)
    assert bounded == unbounded
    assert bounded_opens.peak == 1
    assert bounded_opens.open_now == 0 and len(bounded_opens.closes) == len(bounded_opens.opens)


def test_an_evicted_learner_rereads_its_thread_registers_from_the_reopened_source(opens):
    with dp.LearnerPool(max_open=1) as pool:
        with pool.thread_member(0, "a.msl"):
            pass
        with pool.member(1, "b.msl"):
            pass
        with pool.thread_member(0, "a.msl") as (_opened, search):
            assert search == "search:threads:a.msl"
    assert opens.thread_reads == ["a.msl", "a.msl"]
    assert opens.opens == ["a.msl", "b.msl", "a.msl"]


def test_the_least_recently_used_learner_is_closed_first(opens):
    with dp.LearnerPool(max_open=2) as pool:
        for path in ("a.msl", "b.msl", "a.msl", "c.msl"):
            with pool.member(0, path):
                pass
        assert opens.closes == ["b.msl"]
    assert opens.closes == ["b.msl", "c.msl", "a.msl"]   # then most recently used first


def test_every_learner_closes_even_when_one_close_fails(monkeypatch):
    closed = []

    @contextmanager
    def learner(pid, path):
        try:
            yield ((path, path), lambda: None)
        finally:
            closed.append(path)
            if path == "b.msl":
                raise OSError("close failed")
    monkeypatch.setattr(dp, "open_learner", learner)
    with pytest.raises(OSError):
        with dp.LearnerPool() as pool:
            for path in PATHS:
                with pool.member(0, path):
                    pass
    assert sorted(closed) == sorted(PATHS)


@pytest.mark.parametrize("bad", [0, -1])
def test_max_open_must_be_positive(bad):
    with pytest.raises(ValueError):
        dp.LearnerPool(max_open=bad)


# -- keyscan's share of the member budget ------------------------------------------------

def _sweep_deadlines(monkeypatch, sources, plan, budget_s, now=1000.0):
    seen = {}
    monkeypatch.setattr(T.time, "monotonic", lambda: now)
    monkeypatch.setattr(T, "_member_runs", lambda path: [(0x1000, bytes(64))])

    def keyscan(runs, deadline):
        seen["keyscan"] = deadline
        return [], {"complete": True}
    monkeypatch.setattr(T, "_keyscan", keyscan)

    def sweep(one, memories, plan, deadline=None):
        seen["sweep"] = deadline
        return {"members": [{"pid": one["members"][0]["pid"], "proven": []}]}
    monkeypatch.setattr(co, "candidate_sweep", sweep)
    diff = T.Differential({"candidates": [], "members": [{"pid": 0}]}, [T.Member(0, "a")], {})
    T._sweep_one(diff.members[0], T._Run(diff, T.OracleChoice([]), plan, sources, budget_s))
    return seen


def test_keyscan_stops_at_its_share_and_the_sweep_keeps_the_rest(monkeypatch):
    seen = _sweep_deadlines(monkeypatch, T.SOURCES, co.make_plan(), 120.0)
    assert 0 < T.KEYSCAN_BUDGET_SHARE < 1
    assert seen["keyscan"] == 1000.0 + T.KEYSCAN_BUDGET_SHARE * 120.0
    assert seen["sweep"] == 1000.0 + 120.0


def test_keyscan_alone_keeps_the_whole_budget(monkeypatch):
    seen = _sweep_deadlines(monkeypatch, (T.SOURCE_KEYSCAN,), None, 120.0)
    assert seen == {"keyscan": 1000.0 + 120.0}


def test_an_unbounded_budget_bounds_neither_source(monkeypatch):
    seen = _sweep_deadlines(monkeypatch, T.SOURCES, co.make_plan(), None)
    assert seen == {"keyscan": None, "sweep": None}

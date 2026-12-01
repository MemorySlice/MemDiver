"""The web pipeline runner's Windows heap method.

The Windows sibling of ``tests/test_pipeline_runner_scudo.py``: ``run_pipeline``
with a ``windows_heap`` block runs :func:`search_reduce_windows_heap` (no
positional consensus), keeps the usual artifact names, finds the reference
run's own secret for every choice of reference, and hands the request to the
producer and to brute force exactly as the Scudo branch does.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List

import pytest

import memdiver.app.pipeline.pipeline_runner as pr
from memdiver.core.dump_source import open_dump
from tests.fixtures.generate_winheap_msl_fixtures import (
    SECRET_SIZE,
    secret_user_va,
    secret_value,
    write_winheap_msl_runs,
)

N_RUNS = 3


@dataclass
class _FakeCtx:
    task_id: str = "winheap"
    cancel: bool = False
    cancel_on_stage: str = ""
    events: List[Dict[str, Any]] = field(default_factory=list)

    def emit(self, event_type: str, **fields: Any) -> None:
        self.events.append({"type": event_type, **fields})
        if fields.get("stage") == self.cancel_on_stage:
            self.cancel = True

    def is_cancelled(self) -> bool:
        return self.cancel

    def stages(self, event_type: str) -> List[str]:
        return [e["stage"] for e in self.events if e["type"] == event_type]


@pytest.fixture
def winheap_runs(tmp_path) -> List[str]:
    return [str(p) for p in write_winheap_msl_runs(tmp_path / "runs", N_RUNS)]


def _run_of(index: int) -> int:
    """The fixture's runs are 1-based: path ``index`` is run ``index + 1``."""
    return index + 1


def _oracle(tmp_path: Path, target: bytes) -> Path:
    path = tmp_path / "oracle.py"
    path.write_text(f"TARGET = bytes.fromhex({target.hex()!r})\n"
                    "def verify(candidate):\n"
                    "    return candidate == TARGET\n")
    os.chmod(path, 0o600)
    return path


def _params(tmp_path: Path, sources: List[str], target: bytes,
            allocator: str = "auto", **extra: Any) -> Dict[str, Any]:
    artifact_dir = tmp_path / "artifacts"
    artifact_dir.mkdir(exist_ok=True)
    return {
        "artifact_dir": str(artifact_dir),
        "source_paths": sources,
        "oracle_path": str(_oracle(tmp_path, target)),
        "brute_force": {"key_sizes": [SECRET_SIZE], "stride": 1, "jobs": 1},
        "windows_heap": {"allocator": allocator},
        **extra,
    }


def _reordered(paths: List[str], first: int) -> List[str]:
    return [paths[first], *[p for i, p in enumerate(paths) if i != first]]


def _hits(params: Dict[str, Any]) -> Dict[str, Any]:
    return json.loads(
        (Path(params["artifact_dir"]) / "brute_force" / "hits.json").read_text())


def _candidates(params: Dict[str, Any]) -> Dict[str, Any]:
    return json.loads(
        (Path(params["artifact_dir"]) / "search_reduce" / "candidates.json").read_text())


def _state(tmp_path: Path, sources: List[str], **kw: Any) -> pr.PipelineState:
    return pr.PipelineState(
        ctx=_FakeCtx(), artifact_dir=tmp_path, reduce_kwargs={}, oracle_path=tmp_path / "o.py",
        bf_kwargs={"key_sizes": [48]}, nsweep_params=None, emit_params=None,
        source_paths=sources, heap_method="windows_heap",
        heap_params={"allocator": "nt_heap"}, **kw)


# ---------------------------------------------------------------------------
# The chain
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("ref", range(N_RUNS))
def test_every_reference_finds_its_own_runs_secret(winheap_runs, tmp_path, ref):
    run = _run_of(ref)
    sources = _reordered(winheap_runs, ref)
    params = _params(tmp_path, sources, secret_value(run))

    result = pr.run_pipeline(params, _FakeCtx())

    (region,) = _candidates(params)["regions"]
    assert int(region["va"], 16) == secret_user_va(run)
    (hit,) = _hits(params)["hits"]
    assert hit["offset"] == region["offset"]
    assert hit["confirmed_by"] == "oracle"
    with open_dump(Path(sources[0])) as source:
        source.open()
        assert source.read_all()[hit["offset"]:hit["offset"] + SECRET_SIZE] == secret_value(run)
    assert result["summary"]["hits_path"].endswith("brute_force/hits.json")


def test_the_regions_are_the_ones_the_producer_writes(winheap_runs, tmp_path):
    """One implementation: the web run and a direct producer call agree."""
    from memdiver.app.tools_pipeline_windows import search_reduce_windows_heap

    direct = tmp_path / "direct"
    search_reduce_windows_heap(dump_paths=winheap_runs, reference_path=winheap_runs[0],
                               output_dir=str(direct), key_sizes=[SECRET_SIZE])
    params = _params(tmp_path, winheap_runs, secret_value(_run_of(0)))
    pr.run_pipeline(params, _FakeCtx())

    web = _candidates(params)
    cli = json.loads((direct / "candidates.json").read_text())
    assert web["regions"] == cli["regions"]
    assert web["funnel"] == cli["funnel"]
    assert web["source"] == cli["source"] == "search-reduce:winheap"


def test_no_positional_consensus_is_built(winheap_runs, tmp_path):
    params = _params(tmp_path, winheap_runs, secret_value(_run_of(0)))
    ctx = _FakeCtx()

    result = pr.run_pipeline(params, ctx)

    assert not (Path(params["artifact_dir"]) / "consensus").exists()
    assert ctx.stages("stage_start") == ["search_reduce", "brute_force"]
    relpaths = {a["relpath"] for a in result["artifacts"]}
    assert relpaths == {"search_reduce/candidates.json", "brute_force/hits.json"}


def test_a_hit_carries_no_neighborhood_variance(winheap_runs, tmp_path):
    params = _params(tmp_path, winheap_runs, secret_value(_run_of(0)))
    pr.run_pipeline(params, _FakeCtx())
    (hit,) = _hits(params)["hits"]
    assert hit["neighborhood_variance"] == []


def test_default_escalation_never_runs_without_a_consensus(winheap_runs, tmp_path):
    """A library caller leaving escalate on still gets no escalate stage."""
    params = _params(tmp_path, winheap_runs, b"\x00" * SECRET_SIZE, escalate=True)
    ctx = _FakeCtx()
    pr.run_pipeline(params, ctx)
    assert "escalate" not in ctx.stages("stage_start")


@pytest.mark.parametrize("cancel_on_stage", ["", "search_reduce"])
def test_a_cancel_ends_the_run_with_exactly_one_terminal_event(
    winheap_runs, tmp_path, cancel_on_stage,
):
    params = _params(tmp_path, winheap_runs, secret_value(_run_of(0)))
    ctx = _FakeCtx(cancel=not cancel_on_stage, cancel_on_stage=cancel_on_stage)

    with pytest.raises(RuntimeError, match="pipeline cancelled"):
        pr.run_pipeline(params, ctx)

    assert [e["error"] for e in ctx.events if e["type"] == "error"] == ["cancelled"]
    assert not (Path(params["artifact_dir"]) / "search_reduce" / "candidates.json").exists()


# ---------------------------------------------------------------------------
# What the stages hand over
# ---------------------------------------------------------------------------


def test_the_reduce_stage_hands_the_request_to_the_producer(tmp_path, monkeypatch):
    import memdiver.app.tools_pipeline_windows as windows

    captured: Dict[str, Any] = {}
    monkeypatch.setattr(windows, "search_reduce_windows_heap",
                        lambda **kw: captured.update(kw) or {})
    state = _state(tmp_path, ["/d/a.msl", "/d/b.msl"], mixed_ok=True, force_memory=True)

    pr._stage_reduce(state)

    assert captured["dump_paths"] == ["/d/a.msl", "/d/b.msl"]
    assert captured["reference_path"] == "/d/a.msl"
    assert captured["key_sizes"] == [48]
    assert captured["allocator"] == "nt_heap"
    assert captured["mixed_ok"] is True
    assert captured["force_memory"] is True
    assert captured["output_dir"] == str(tmp_path / "search_reduce")
    assert state.candidates_path == tmp_path / "search_reduce" / "candidates.json"
    assert [a["name"] for a in state.artifacts] == ["candidates"]


def test_brute_force_reads_the_first_dump_without_a_welford_state(tmp_path, monkeypatch):
    from memdiver.app import tools_pipeline

    captured: Dict[str, Any] = {}
    monkeypatch.setattr(tools_pipeline, "brute_force", lambda **kw: captured.update(kw) or {})
    state = _state(tmp_path, ["/d/a.msl", "/d/b.msl"])
    state.candidates_path = tmp_path / "candidates.json"

    pr._stage_brute_force(state)

    assert captured["reference_path"] == "/d/a.msl"
    assert captured["state_path"] is None
    assert state.consensus is None

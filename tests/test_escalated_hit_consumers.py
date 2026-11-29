"""Every consumer of a run's hits reads the FINAL (merged) hit set.

A key only the escalation verified lives in ``escalate/hits.json``; the
brute-force ``hits.json`` is left untouched. The signature preview, refine,
the persisted task-record summary and the search-reduce ``stage_end`` must all
see the run as the final hit set describes it. Key bytes are never printed.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any, Dict

import numpy as np
import pytest

from memdiver.app.hunt_signature import signature_preview
from memdiver.app.pipeline.escalation_hits import (
    BRUTE_FORCE_HITS_RELPATH,
    MERGED_HITS_RELPATH,
    final_hits_path,
    refresh_neighborhoods,
)
from memdiver.app.pipeline.pipeline_runner import run_pipeline
from memdiver.app.pipeline.run_summary import record_summary
from memdiver.core.service_errors import CapabilityError
from memdiver.engine.brute_force import DEFAULT_NEIGHBORHOOD_PAD, _load_neighborhood_variance
from tests._escalation_verdict_fixtures import reduce_kwargs
from tests.test_api_pipeline import _FakeManager
from tests.test_hunt_reference import hunt  # noqa: F401 - fixture
from tests.test_pipeline_defaults_and_partial_escalation import (  # noqa: F401 - fixture
    KEY_A, KEY_B, KEY_B_OFFSET, two_keys,
)
from tests.test_pipeline_runner import _FakeCtx

ESCALATED_OFFSET = 300  # the duplicate key copy in the ``hunt`` fixture


# ----------------------------------------------------------------------------- final_hits_path

def test_final_hits_path_falls_back_to_brute_force(tmp_path):
    assert final_hits_path(tmp_path) == tmp_path / BRUTE_FORCE_HITS_RELPATH


def test_final_hits_path_prefers_the_merged_set(tmp_path):
    merged = tmp_path / MERGED_HITS_RELPATH
    merged.parent.mkdir()
    merged.write_text("{}")
    assert final_hits_path(tmp_path) == merged


# ----------------------------------------------------------------------------- signature preview

def _write_merged(run_dir: Path, *offsets: int) -> None:
    merged = run_dir / MERGED_HITS_RELPATH
    merged.parent.mkdir(exist_ok=True)
    merged.write_text(json.dumps({"hits": [
        {"offset": offset, "length": 4, "source": "escalate"} for offset in offsets]}))


def test_signature_preview_refuses_an_unknown_hit_without_a_merged_set(hunt):  # noqa: F811
    out, _ = hunt
    with pytest.raises(CapabilityError) as error:
        signature_preview(out / "state.json", ESCALATED_OFFSET, 4, 1)
    assert error.value.code == "signature_unknown_hit"


def test_signature_preview_accepts_an_escalation_only_hit(hunt):  # noqa: F811
    out, _ = hunt
    _write_merged(out.parent, 256, ESCALATED_OFFSET)
    preview = signature_preview(out / "state.json", ESCALATED_OFFSET, 4, 1)
    assert preview["num_dumps"] == 2 and preview["cells"]


# ----------------------------------------------------------------------------- refine

def test_refine_returns_neighborhoods_for_escalated_hits(tmp_path, monkeypatch):
    from memdiver.api.routers import pipeline as pipeline_mod
    from memdiver.core.variance import WelfordVariance

    size = 512
    rng = np.random.default_rng(7)
    dumps = [rng.integers(0, 256, size, dtype=np.uint8).tobytes() for _ in range(3)]
    welford = WelfordVariance(size)
    for dump in dumps[:2]:
        welford.add_dump(dump)
    mean, m2, n = welford.state_arrays()
    consensus = tmp_path / "art" / "consensus"
    consensus.mkdir(parents=True)
    np.save(consensus / "mean.npy", mean)
    np.save(consensus / "m2.npy", m2)
    (consensus / "state.json").write_text(json.dumps({
        "mean_path": str(consensus / "mean.npy"), "m2_path": str(consensus / "m2.npy"),
        "num_dumps": int(n)}))
    brute = tmp_path / "art" / BRUTE_FORCE_HITS_RELPATH
    brute.parent.mkdir()
    brute.write_text(json.dumps({"hits": [{"offset": 96, "length": 4}]}))
    _write_merged(tmp_path / "art", 96, 400)
    extra = tmp_path / "extra.bin"
    extra.write_bytes(dumps[2])
    manager = _FakeManager({"artifact_dir": str(tmp_path / "art")}, store=None)
    monkeypatch.setattr(pipeline_mod, "_task_manager_or_503", lambda: manager)

    body = pipeline_mod.RefineRequest(additional_paths=[str(extra)])
    response = asyncio.run(pipeline_mod.refine_consensus("t", body))
    assert [nb["offset"] for nb in response.hit_neighborhoods] == [96, 400]


# ----------------------------------------------------------------------------- neighborhoods

def test_refresh_neighborhoods_matches_the_brute_force_slice(tmp_path):
    m2 = np.arange(256, dtype=np.float64)
    np.save(tmp_path / "m2.npy", m2)
    state = tmp_path / "state.json"
    state.write_text(json.dumps({"m2_path": str(tmp_path / "m2.npy"), "num_dumps": 2}))
    hits = [{"offset": 100, "length": 8, "neighborhood_start": 0, "neighborhood_variance": []}]
    refresh_neighborhoods(hits, state, 16)
    assert (hits[0]["neighborhood_start"], hits[0]["neighborhood_variance"]) == \
        _load_neighborhood_variance(state, 100, 8, neighborhood_pad=16)


def test_refresh_neighborhoods_keeps_a_hit_it_cannot_slice(tmp_path):
    hits = [{"offset": 1, "length": 1, "neighborhood_variance": [1.0]}]
    refresh_neighborhoods(hits, tmp_path / "missing.json", 4)
    assert hits[0]["neighborhood_variance"] == [1.0]


# ----------------------------------------------------------------------------- full pipeline

@pytest.fixture
def escalated_run(two_keys) -> Dict[str, Any]:  # noqa: F811
    artifact_dir = two_keys["tmp"] / "artifacts"
    artifact_dir.mkdir()
    ctx = _FakeCtx()
    result = run_pipeline({
        "artifact_dir": str(artifact_dir), "source_paths": two_keys["dumps"],
        "reduce_kwargs": reduce_kwargs(3000.0), "oracle_path": two_keys["oracle"],
        "brute_force": {"key_sizes": [32], "stride": 8, "jobs": 1, "exhaustive": True},
        "expected_keys": 2,
    }, ctx)
    return {"result": result, "ctx": ctx, "artifact_dir": artifact_dir}


def test_merged_escalated_rows_carry_the_brute_force_neighborhood(escalated_run):
    summary = escalated_run["result"]["summary"]
    rows = json.loads(Path(summary["hits_path"]).read_text())["hits"]
    escalated = next(row for row in rows if row.get("source") == "escalate")
    expected = _load_neighborhood_variance(
        Path(summary["consensus"]["state_path"]), KEY_B_OFFSET, 32,
        neighborhood_pad=DEFAULT_NEIGHBORHOOD_PAD)
    assert (escalated["neighborhood_start"], escalated["neighborhood_variance"]) == expected
    assert escalated["neighborhood_variance"]
    assert set(rows[0]) <= set(escalated)  # uniform rows: brute-force keys all present


def test_signature_preview_accepts_the_pipelines_escalated_key(escalated_run):
    summary = escalated_run["result"]["summary"]
    preview = signature_preview(Path(summary["consensus"]["state_path"]),
                                KEY_B_OFFSET, 32, 1)
    assert preview["cells"]


def test_the_task_record_keeps_the_reload_fields_without_key_bytes(escalated_run):
    persisted = escalated_run["result"]["record_summary"]
    escalation = persisted["escalation"]
    assert escalation["known_keys"] == 1
    assert escalation["brute_force_floor"] is not None
    assert "brute_force_floor_source" in escalation
    assert [hit["offset"] for hit in escalation["hits"]] == [KEY_B_OFFSET]
    assert all("key_hex" not in hit for hit in escalation["hits"])
    verdict = persisted["run_verdict"]
    assert (verdict["verdict"], verdict["keys_found"], verdict["expected_keys"]) == (
        "FLOOR_WAS_TOO_HIGH", 2, 2)
    text = json.dumps(persisted)
    assert KEY_A.hex() not in text and KEY_B.hex() not in text


def test_record_summary_persists_run_verdict_alone():
    persisted = record_summary({"run_verdict": {
        "verdict": "RECOVERED", "verdict_source": "brute_force", "exit_code": 0,
        "keys_found": 1, "oracle_self_test": {"code": "x"}}})
    assert persisted == {"run_verdict": {
        "verdict": "RECOVERED", "verdict_source": "brute_force", "exit_code": 0,
        "keys_found": 1}}


def test_search_reduce_stage_end_carries_the_applied_floor(escalated_run):
    end = next(event for event in escalated_run["ctx"].events
               if event["type"] == "stage_end" and event.get("stage") == "search_reduce")
    candidates = json.loads(
        (escalated_run["artifact_dir"] / "search_reduce" / "candidates.json").read_text())
    extra = end["extra"]
    assert extra["min_variance_effective"] == candidates["thresholds"]["min_variance"]
    assert extra["min_variance_source"] == candidates["thresholds"]["min_variance_source"]

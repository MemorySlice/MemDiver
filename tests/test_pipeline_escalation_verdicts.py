"""Real pipeline runs ending with each escalation verdict, and the proven-template refusal.

No mocks: ``run_pipeline`` folds the deterministic dumps of
``tests/_escalation_verdict_fixtures`` and loads a real Shape-1 oracle. The same
cases drive the ``pipeline-escalation-verdicts`` Playwright spec.

The refusal half pins that ``template="proven"`` with a non-format oracle is
reported whether or not brute-force finds a hit (the emit stage skips before it
consults the template when there is none), and that the default ``anchor``
template's summary is untouched.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, Optional

import pytest

from memdiver.app.pipeline import emit_proven as EP
from memdiver.app.pipeline.pipeline_runner import run_pipeline
from memdiver.engine.resources.builtin_oracle import BUILTIN_ORACLE_PATH
from tests._escalation_verdict_fixtures import (
    ORACLE_MATCH,
    VERDICT_CASES,
    VerdictCase,
    reduce_kwargs,
    write_dumps,
    write_oracle,
)
from tests.test_pipeline_runner import KEY_OFFSET, _FakeCtx

FORMAT_CONFIG = {"resource_type": "format:x25519-pubkey"}
NOT_FORMAT = EP.REFUSAL_NOT_FORMAT_ORACLE


def _run(tmp_path: Path, case: VerdictCase, *, escalate: bool = True,
         emit: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    artifact_dir = tmp_path / "artifacts"
    artifact_dir.mkdir(parents=True)
    params: Dict[str, Any] = {
        "artifact_dir": str(artifact_dir),
        "source_paths": write_dumps(case, tmp_path / "dumps"),
        "reduce_kwargs": reduce_kwargs(case.min_variance),
        "oracle_path": str(write_oracle(case, tmp_path)),
        "brute_force": {"key_sizes": [32], "stride": 8, "jobs": 1, "exhaustive": True},
        "escalate": escalate,
    }
    if emit is not None:
        params["emit"] = emit
    return run_pipeline(params, _FakeCtx())


def _case(name: str) -> VerdictCase:
    return next(c for c in VERDICT_CASES if c.name == name)


# ----------------------------------------------------------------------------- verdicts

@pytest.mark.parametrize("case", VERDICT_CASES, ids=lambda c: c.name)
def test_a_real_run_ends_with_each_verdict(tmp_path, case):
    result = _run(tmp_path, case)
    hits = json.loads(Path(result["summary"]["hits_path"]).read_text())
    assert hits["verified_count"] == 0        # brute-force missed: escalation ran
    escalation = result["summary"]["escalation"]
    assert escalation["verdict"] == case.verdict
    persisted = result["record_summary"]["escalation"]
    assert persisted["verdict"] == case.verdict and "key_hex" not in persisted


def test_the_hit_verdicts_name_the_key_and_tier(tmp_path):
    recovered = _run(tmp_path / "r", _case("recovered"))["summary"]["escalation"]
    diluted = _run(tmp_path / "f", _case("floor_too_high"))["summary"]["escalation"]
    assert (recovered["offset"], recovered["hit_tier"]) == (KEY_OFFSET, "default")
    assert (diluted["offset"], diluted["hit_tier"]) == (KEY_OFFSET, "phi0")


def test_the_negative_verdicts_carry_their_qualifiers(tmp_path):
    absent = _run(tmp_path / "a", _case("absent"))["summary"]["escalation"]
    inconclusive = _run(tmp_path / "i", _case("inconclusive"))["summary"]["escalation"]
    assert absent["assumptions"] and absent["inconclusive_reason"] is None
    assert inconclusive["inconclusive_reason"] == "oracle"


def test_without_escalate_the_result_has_no_record_summary(tmp_path):
    result = _run(tmp_path, _case("absent"), escalate=False)
    assert "escalation" not in result["summary"] and "record_summary" not in result


# ----------------------------------------------------------------------------- proven refusal

def _matching_case() -> VerdictCase:
    """Random-key dumps the default floor recovers: brute-force hits."""
    return VerdictCase("hit", "", "random", ORACLE_MATCH, 100.0)


def test_proven_with_a_non_format_oracle_and_a_hit_is_refused(tmp_path):
    result = _run(tmp_path, _matching_case(), escalate=False,
                  emit={"name": "p", "template": "proven"})
    hits = json.loads(Path(result["summary"]["hits_path"]).read_text())
    assert hits["verified_count"] >= 1
    emit = result["summary"]["emit"]
    assert emit["refusal"]["code"] == NOT_FORMAT and emit["plugin_path"] is None
    assert result["summary"]["plugin_path"] is None
    assert result["record_summary"]["emit"]["refusal"]["code"] == NOT_FORMAT


def test_proven_with_a_non_format_oracle_and_no_hit_is_still_refused(tmp_path):
    result = _run(tmp_path, _case("absent"), escalate=False,
                  emit={"name": "p", "template": "proven"})
    hits = json.loads(Path(result["summary"]["hits_path"]).read_text())
    assert hits["verified_count"] == 0
    refusal = result["summary"]["emit"]["refusal"]
    # Same code AND message as the refusal a run with a hit reports.
    assert refusal == EP.not_format_oracle_refusal()
    assert result["record_summary"] == {"emit": {"template": "proven", "refusal": refusal}}


def test_the_up_front_refusal_matches_the_emit_stage_refusal(tmp_path):
    with_hit = _run(tmp_path / "h", _matching_case(), escalate=False,
                    emit={"name": "p", "template": "proven"})
    without = _run(tmp_path / "n", _case("absent"), escalate=False,
                   emit={"name": "p", "template": "proven"})
    assert with_hit["summary"]["emit"] == without["summary"]["emit"]


@pytest.mark.parametrize("emit", [None, {"name": "p"}, {"name": "p", "template": "anchor"}])
def test_anchor_runs_gain_no_emit_summary(tmp_path, emit):
    result = _run(tmp_path, _matching_case(), escalate=False, emit=emit)
    assert "emit" not in result["summary"] and "record_summary" not in result
    if emit is not None:
        assert Path(result["summary"]["plugin_path"]).is_file()


@pytest.mark.parametrize("emit_params, oracle_path, config, refused", [
    ({"template": "proven"}, BUILTIN_ORACLE_PATH, FORMAT_CONFIG, False),
    ({"template": "proven"}, "/o/byo.py", None, True),
    ({"template": "proven"}, None, None, True),          # a pcap run
    ({"template": "anchor"}, "/o/byo.py", None, False),
    ({}, "/o/byo.py", None, False),
    (None, "/o/byo.py", None, False),
])
def test_proven_template_precheck(emit_params, oracle_path, config, refused):
    out = EP.proven_template_precheck(
        emit_params, Path(oracle_path) if oracle_path else None, config)
    if refused:
        assert out == {"template": "proven", "plugin_path": None,
                       "refusal": EP.not_format_oracle_refusal()}
    else:
        assert out is None

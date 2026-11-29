"""Key-count warnings of the run verdict (``app.pipeline.run_verdict``).

* Shortfall: fewer distinct keys than ``expected_keys`` keeps the verdict and
  exit code, sets ``keys_short`` and adds a ``pipeline.keys_short`` warning.
* Excess: escalation adding more than ``expected_keys + 3`` (or 8 without
  ``expected_keys``) distinct keys adds ``pipeline.escalation_many_keys``.
* Both reach the persisted task record and the escalation ``report.md``.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional

import pytest

from memdiver.app.pipeline.run_summary import record_summary
from memdiver.app.pipeline.run_verdict import (
    EXCESS_KEYS_MARGIN,
    EXCESS_KEYS_UNSET,
    KEYS_SHORT_CODE,
    MANY_KEYS_CODE,
    excess_keys_limit,
    key_counts,
    run_verdict,
    run_warnings,
)
from memdiver.app.reports import append_run_warnings
from memdiver.presentation.reports import run_warning_lines


def _hit(key: int, source: Optional[str] = None) -> Dict[str, Any]:
    hit: Dict[str, Any] = {"offset": key * 64, "length": 32, "key_hex": f"{key:064x}"}
    if source:
        hit["source"] = source
    return hit


def _summary(tmp_path: Path, hits: List[Dict[str, Any]], brute: int,
             escalation: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    path = tmp_path / "hits.json"
    path.write_text(json.dumps({"hits": hits, "brute_force_verified_count": brute}))
    summary: Dict[str, Any] = {"hits_path": str(path)}
    if escalation:
        summary["escalation"] = escalation
    return summary


def _codes(warnings: List[Dict[str, Any]]) -> List[str]:
    return [w["code"] for w in warnings]


# ----------------------------------------------------------------------------- rules

def test_excess_limit_is_expected_plus_margin_or_the_unset_default():
    assert excess_keys_limit(None) == EXCESS_KEYS_UNSET == 8
    assert excess_keys_limit(2) == 2 + EXCESS_KEYS_MARGIN == 5


@pytest.mark.parametrize("found, expected, short", [
    (1, None, None), (3, 3, False), (4, 3, False), (2, 3, True), (0, 1, True)])
def test_keys_short_is_null_without_expected_keys(found, expected, short):
    counts = key_counts(found, expected, 0)
    assert counts["keys_short"] is short
    assert (KEYS_SHORT_CODE in _codes(counts["warnings"])) is bool(short)


def test_shortfall_warning_names_both_counts():
    [warning] = run_warnings(1, 2, 0)
    assert warning == {"code": KEYS_SHORT_CODE, "keys_found": 1, "expected_keys": 2,
                       "message": "only 1 of at least 2 expected keys were found"}


@pytest.mark.parametrize("expected, added, flagged", [
    (None, 8, False), (None, 9, True), (2, 5, False), (2, 6, True), (1, 4, False)])
def test_many_keys_fires_strictly_above_the_limit(expected, added, flagged):
    found = max(added, expected or 0)    # no shortfall in these cases
    warnings = run_warnings(found, expected, added)
    assert (MANY_KEYS_CODE in _codes(warnings)) is flagged
    if flagged:
        [warning] = warnings
        assert warning["escalated_keys"] == added
        assert warning["limit"] == excess_keys_limit(expected)
        assert warning["message"] == (f"escalation added {added} keys — check that "
                                      f"the oracle rejects wrong keys")


# ----------------------------------------------------------------------------- run_verdict

def test_shortfall_keeps_the_recovered_verdict_and_exit_zero(tmp_path):
    summary = _summary(tmp_path, [_hit(1)], brute=1,
                       escalation={"verdict": "ABSENT"})
    verdict = run_verdict(summary, escalate=True, pcap=False, expected_keys=3)
    assert (verdict["verdict"], verdict["exit_code"]) == ("RECOVERED", 0)
    assert verdict["keys_short"] is True
    assert _codes(verdict["warnings"]) == [KEYS_SHORT_CODE]


def test_only_escalated_keys_count_towards_the_excess_rule(tmp_path):
    brute = [_hit(k) for k in range(20)]              # brute force alone: no warning
    verdict = run_verdict(_summary(tmp_path, brute, brute=20),
                          escalate=True, pcap=False)
    assert verdict["warnings"] == [] and verdict["keys_short"] is None

    escalated = [_hit(100 + k, "escalate") for k in range(9)]
    verdict = run_verdict(
        _summary(tmp_path, [_hit(1)] + escalated, brute=1,
                 escalation={"verdict": "RECOVERED"}),
        escalate=True, pcap=False)
    assert verdict["verdict_source"] == "escalate"
    assert _codes(verdict["warnings"]) == [MANY_KEYS_CODE]
    assert verdict["warnings"][0]["escalated_keys"] == 9


def test_the_two_warnings_never_fire_together():
    """Escalated keys are a subset of the keys found, so a run short of
    ``expected_keys`` can never have added more than ``expected_keys + 3``."""
    for expected in range(1, 12):
        for found in range(0, 30):
            for added in range(0, found + 1):
                assert len(run_warnings(found, expected, added)) <= 1


def test_task_record_keeps_keys_short_and_warnings(tmp_path):
    verdict = run_verdict(_summary(tmp_path, [_hit(1)], brute=1),
                          escalate=True, pcap=False, expected_keys=2)
    record = record_summary({"run_verdict": verdict})
    assert record is not None
    assert record["run_verdict"]["keys_short"] is True
    assert record["run_verdict"]["warnings"] == verdict["warnings"]
    assert "key_hex" not in json.dumps(record)


# ----------------------------------------------------------------------------- report.md

def test_warning_lines_render_a_section_only_when_there_are_warnings():
    assert run_warning_lines([]) == []
    lines = run_warning_lines(run_warnings(1, 2, 0))
    assert "## Run warnings" in lines
    assert lines[-1] == ("- **pipeline.keys_short**: only 1 of at least 2 expected "
                         "keys were found")


def test_append_run_warnings_needs_an_existing_report(tmp_path):
    report = tmp_path / "report.md"
    assert append_run_warnings(report, run_warnings(1, 2, 0)) is False
    assert not report.exists()
    report.write_text("# auto-floor verdict\n")
    assert append_run_warnings(report, []) is False
    assert append_run_warnings(report, run_warnings(1, 2, 0)) is True
    text = report.read_text()
    assert text.startswith("# auto-floor verdict\n")
    assert "only 1 of at least 2 expected keys were found" in text


def test_the_runner_appends_warnings_to_the_escalation_report(tmp_path):
    from tests.test_pipeline_surface_equivalence import _write_inputs
    from tests.test_pipeline_defaults_and_partial_escalation import KEY_A, KEY_B, KEY_C, _oracle_for
    from memdiver.app.tools_pipeline_run import pipeline_run

    inputs = _write_inputs(tmp_path, _oracle_for(KEY_A, KEY_B, KEY_C))
    payload = pipeline_run(dump_paths=inputs["dumps"], output_dir=str(tmp_path / "run"),
                           oracle_path=inputs["oracle"], emit=False, expected_keys=5,
                           reduce_kwargs={"min_variance": 3000.0})
    assert (payload["exit_code"], payload["keys_found"], payload["keys_short"]) == (0, 3, True)
    report = (tmp_path / "run" / "escalate" / "report.md").read_text()
    assert report.count("## Run warnings") == 1
    assert "only 3 of at least 5 expected keys were found" in report

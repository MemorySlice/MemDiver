"""The pre-sweep oracle self-test gate and the escalation floor under ``order``.

Two fixes, pinned on the deterministic dumps of ``tests/_escalation_verdict_fixtures``
(real ``run_pipeline`` folds, real Shape-1 oracle files, no engine mocks):

* Fix 1: ``reduce.order="variance"`` forces reduce's floor to 0. Escalation's
  DEFAULT_FLOOR membership pass inherited that, so a floor-too-high key was
  labelled ``RECOVERED``. The verdict must not depend on ``order``.
* Fix 2: an oracle that fails its self-test (accepts random input) is refused
  BEFORE brute force on every surface: no hits, no plugin, a coded
  ``INCONCLUSIVE`` (``oracle``) outcome. A healthy oracle's hits and emitted
  plugin bytes are unchanged by the gate.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Dict, Optional

import numpy as np
import pytest

from memdiver.app.pipeline import oracle_gate as G
from memdiver.app.pipeline.pipeline_runner import run_pipeline, run_auto_floor_stage
from memdiver.app.tools_brute_force import ORACLE_UNHEALTHY_CODE
from memdiver.engine import brute_force as BF
from memdiver.engine import floor_policy
from memdiver.engine.auto_floor import (
    OracleHealth,
    hit_tier,
    oracle_self_test,
    run_auto_floor,
    sweep_oracle_self_test,
)
from tests._escalation_verdict_fixtures import (
    ORACLE_ALWAYS,
    ORACLE_MATCH,
    VERDICT_CASES,
    VerdictCase,
    reduce_kwargs,
    write_dumps,
    write_oracle,
)
from tests.test_pipeline_runner import KEY_BYTES, KEY_OFFSET, _FakeCtx
from tests.test_api_pipeline import tmp_env  # noqa: F401 - pytest fixture

ORDERS = ("offset", "rank", "variance")
ORACLE_RAISES_ON_WRONG_KEY = (
    "KEY = bytes(range(32))\n"
    "def verify(candidate):\n"
    "    if candidate != KEY:\n"
    "        raise ValueError('bad tag')\n"
    "    return True\n"
)


def _case(name: str) -> VerdictCase:
    return next(c for c in VERDICT_CASES if c.name == name)


def _run(tmp_path: Path, case: VerdictCase, *, order: str = "offset",
         escalate: bool = True, emit: bool = True,
         oracle_source: Optional[str] = None) -> Dict[str, Any]:
    artifact_dir = tmp_path / "artifacts"
    artifact_dir.mkdir(parents=True)
    rk = reduce_kwargs(case.min_variance)
    rk["order"] = order
    oracle = write_oracle(case, tmp_path)
    if oracle_source is not None:
        oracle.write_text(oracle_source)
    params: Dict[str, Any] = {
        "artifact_dir": str(artifact_dir),
        "source_paths": write_dumps(case, tmp_path / "dumps"),
        "reduce_kwargs": rk,
        "oracle_path": str(oracle),
        "brute_force": {"key_sizes": [32], "stride": 8, "jobs": 1, "exhaustive": True},
        "escalate": escalate,
    }
    if emit:
        params["emit"] = {"name": "p"}
    return run_pipeline(params, _FakeCtx())


def _hits(result: Dict[str, Any]) -> Dict[str, Any]:
    return json.loads(Path(result["summary"]["hits_path"]).read_text())


@pytest.fixture(scope="module")
def floor_too_high(tmp_path_factory):
    """(variance, reference) of the floor_too_high case, folded once."""
    tmp = tmp_path_factory.mktemp("fth")
    consensus = _run(tmp, _case("floor_too_high"), escalate=False,
                     emit=False)["summary"]["consensus"]
    variance = np.load(consensus["variance_path"])
    reference = Path(consensus["reference_path"]).read_bytes()
    return consensus, variance, reference


# ----------------------------------------------------------------------------- Fix 1

@pytest.mark.parametrize("order", ORDERS)
def test_run_auto_floor_verdict_does_not_depend_on_order(floor_too_high, order):
    _, variance, reference = floor_too_high
    rk = reduce_kwargs(3000.0)
    rk["order"] = order
    res = run_auto_floor(variance, reference, 4, lambda w: w == KEY_BYTES,
                         reduce_kwargs=rk, key_sizes=(32,), stride=8)
    assert (res.verdict, res.offset, hit_tier(res)) == ("FLOOR_WAS_TOO_HIGH", KEY_OFFSET, "phi0")


@pytest.mark.parametrize("order", ("offset", "variance"))
def test_the_pipeline_escalation_helper_keeps_the_floor_under_every_order(
        floor_too_high, tmp_path, order):
    consensus, _, _ = floor_too_high
    oracle = write_oracle(_case("floor_too_high"), tmp_path)
    rk = reduce_kwargs(3000.0)
    rk["order"] = order
    res = run_auto_floor_stage(
        variance_path=consensus["variance_path"],
        reference_path=consensus["reference_path"], num_dumps=4,
        oracle_path=str(oracle), reduce_kwargs=rk, key_sizes=(32,), stride=8)
    assert res.verdict == "FLOOR_WAS_TOO_HIGH"


@pytest.mark.parametrize("order", ("offset", "variance"))
def test_the_escalation_producer_keeps_the_floor_under_every_order(
        floor_too_high, tmp_path, order):
    from memdiver.app import tools_pipeline

    consensus, _, _ = floor_too_high
    rk = reduce_kwargs(3000.0)
    rk["order"] = order
    verdict = tools_pipeline.auto_floor(
        variance_path=consensus["variance_path"],
        reference_path=consensus["reference_path"],
        oracle_path=str(write_oracle(_case("floor_too_high"), tmp_path)),
        output_dir=str(tmp_path / "esc"), num_dumps=4, reduce_kwargs=rk,
        key_sizes=(32,), stride=8)
    assert (verdict["verdict"], verdict["hit_tier"]) == ("FLOOR_WAS_TOO_HIGH", "phi0")


def test_enumerate_maximal_honours_an_explicit_floor_under_variance_order(floor_too_high):
    _, variance, reference = floor_too_high
    base = reduce_kwargs(0.0)
    at = {o: floor_policy.enumerate_maximal(variance, reference, 4, {**base, "order": o},
                                            (32,), 8, min_variance=3000.0)
          for o in ("offset", "variance")}
    pairs = {o: set(zip(at[o][0].tolist(), at[o][1].tolist())) for o in at}
    assert pairs["variance"] == pairs["offset"]
    maximal = floor_policy.enumerate_maximal(variance, reference, 4,
                                             {**base, "order": "variance"}, (32,), 8)
    assert len(maximal[0]) > len(at["variance"][0])


def test_explicit_floor_kwargs_leaves_a_zero_floor_order_alone():
    kw = floor_policy._explicit_floor_kwargs({"order": "variance"}, 0.0)
    assert kw == {"order": "variance", "min_variance": 0.0}
    kw = floor_policy._explicit_floor_kwargs({"order": "variance"}, 3000.0)
    assert kw == {"order": "offset", "min_variance": 3000.0}
    assert floor_policy._explicit_floor_kwargs({"order": "rank"}, 5.0)["order"] == "rank"


# ----------------------------------------------------------------------------- the self-test

def test_sweep_self_test_flags_an_always_accept_oracle():
    health = sweep_oracle_self_test(lambda c: True, bytes(64))
    assert not health.healthy and not health.negatives_ok
    assert "always-True" in health.detail


def test_sweep_self_test_passes_a_matching_oracle():
    assert sweep_oracle_self_test(lambda c: c == KEY_BYTES, bytes(64)).healthy


def test_sweep_self_test_treats_a_raise_as_a_reject_like_the_sweep():
    def raises(candidate):
        if candidate != KEY_BYTES:
            raise ValueError("bad tag")
        return True
    assert sweep_oracle_self_test(raises, bytes(64)).healthy
    assert not oracle_self_test(raises, bytes(64)).healthy  # escalation stays strict


def test_sweep_self_test_flags_a_nondeterministic_oracle():
    state = {"n": 0}

    def flaky(candidate):
        state["n"] += 1
        return state["n"] == 10  # first determinism probe only
    health = sweep_oracle_self_test(flaky, bytes(64))
    assert not health.healthy and not health.deterministic


# ----------------------------------------------------------------------------- engine

def _candidates(tmp_path: Path) -> Path:
    path = tmp_path / "candidates.json"
    path.write_text(json.dumps({"regions": [{"offset": 0, "length": 1024}]}))
    return path


def _oracle_file(tmp_path: Path, source: str) -> Path:
    path = tmp_path / "oracle.py"
    path.write_text(source)
    os.chmod(path, 0o600)
    return path


def _reference() -> bytes:
    ref = bytearray(np.random.default_rng(7).integers(0, 256, 1024, dtype=np.uint8).tobytes())
    ref[KEY_OFFSET:KEY_OFFSET + 32] = KEY_BYTES
    return bytes(ref)


@pytest.mark.parametrize("jobs", (1, 2))
def test_run_brute_force_refuses_an_always_accept_oracle(tmp_path, jobs):
    result = BF.run_brute_force(_candidates(tmp_path), _reference(),
                                _oracle_file(tmp_path, ORACLE_ALWAYS), stride=8, jobs=jobs)
    assert result.refused and result.hits == [] and result.total_candidates == 0
    assert result.exit_code == BF.EXIT_ORACLE_UNHEALTHY == 3
    d = result.to_dict()
    assert (d["verdict"], d["inconclusive_reason"]) == ("INCONCLUSIVE", "oracle")
    assert d["oracle_health"]["healthy"] is False


@pytest.mark.parametrize("source", (ORACLE_MATCH, ORACLE_RAISES_ON_WRONG_KEY),
                         ids=("match", "raises_on_wrong_key"))
def test_run_brute_force_passes_a_healthy_oracle_unchanged(tmp_path, source):
    result = BF.run_brute_force(_candidates(tmp_path), _reference(),
                                _oracle_file(tmp_path, source), stride=8, jobs=1)
    assert not result.refused and [h.offset for h in result.hits] == [KEY_OFFSET]
    d = result.to_dict()
    assert d["oracle_health"]["healthy"] is True
    assert "verdict" not in d and "inconclusive_reason" not in d


def test_run_nsweep_refuses_an_always_accept_oracle():
    from memdiver.engine.nsweep import run_nsweep

    class _Src:
        def __init__(self, data):
            self.data, self.size = data, len(data)

        def read_all(self):
            return self.data
    sources = [_Src(_reference()) for _ in range(3)]
    result = run_nsweep(sources, n_values=[2, 3], reduce_kwargs={"min_variance": 0.0},
                        oracle=lambda c: True, escalate=True, stride=8)
    assert result.points == [] and result.first_hit_n is None
    d = result.to_dict()
    assert (d["verdict"], d["inconclusive_reason"]) == ("INCONCLUSIVE", "oracle")
    assert d["escalation"]["verdict"] == "INCONCLUSIVE"
    assert d["escalation"]["inconclusive_reason"] == "oracle"


# ----------------------------------------------------------------------------- runner

@pytest.mark.parametrize("order", ("offset", "variance"))
def test_pipeline_refuses_an_always_accept_oracle(tmp_path, order, monkeypatch):
    from memdiver.app import tools_pipeline

    def _no_second_oracle_run(**_kw):
        raise AssertionError("escalation must reuse the failed self-test")
    monkeypatch.setattr(tools_pipeline, "auto_floor", _no_second_oracle_run)
    result = _run(tmp_path, _case("inconclusive"), order=order)
    summary = result["summary"]
    hits = _hits(result)
    assert (hits["verified_count"], hits["hits"], hits["total_candidates"]) == (0, [], 0)
    assert hits["inconclusive_reason"] == "oracle"
    gate = summary["oracle_self_test"]
    assert gate["code"] == ORACLE_UNHEALTHY_CODE and gate["verdict"] == "INCONCLUSIVE"
    assert gate["oracle_health"]["healthy"] is False
    assert summary["plugin_path"] is None
    assert summary["emit"]["refusal"]["code"] == G.REFUSAL_ORACLE_UNHEALTHY
    assert (summary["escalation"]["verdict"],
            summary["escalation"]["inconclusive_reason"]) == ("INCONCLUSIVE", "oracle")
    names = {a["name"] for a in result["artifacts"]}
    assert "vol3_plugin" not in names and "escalate_verdict" in names
    assert not (tmp_path / "artifacts" / "emit_plugin").exists()
    persisted = result["record_summary"]
    assert persisted["oracle_self_test"]["code"] == ORACLE_UNHEALTHY_CODE
    assert persisted["emit"]["refusal"]["code"] == G.REFUSAL_ORACLE_UNHEALTHY
    assert persisted["escalation"]["inconclusive_reason"] == "oracle"


def test_pipeline_without_escalation_still_reports_the_refusal(tmp_path):
    result = _run(tmp_path, _case("inconclusive"), order="variance", escalate=False)
    assert "escalation" not in result["summary"]
    assert result["record_summary"]["oracle_self_test"]["code"] == ORACLE_UNHEALTHY_CODE


@pytest.mark.parametrize("order", ("offset", "variance"))
def test_a_healthy_oracle_emits_byte_identical_plugin_with_the_gate(tmp_path, order,
                                                                     monkeypatch):
    # min_variance=100 lets brute force itself hit under BOTH orders.
    case = VerdictCase("hit_mv100", "", "random", ORACLE_MATCH, 100.0)
    gated = _run(tmp_path / "gated", case, order=order)
    monkeypatch.setattr(BF, "_pre_sweep_oracle_health", lambda *a: OracleHealth())
    ungated = _run(tmp_path / "ungated", case, order=order)
    plugin_a = Path(gated["summary"]["plugin_path"]).read_bytes()
    plugin_b = Path(ungated["summary"]["plugin_path"]).read_bytes()
    assert plugin_a == plugin_b
    assert [h["offset"] for h in _hits(gated)["hits"]] == [KEY_OFFSET]
    assert _hits(gated)["hits"] == _hits(ungated)["hits"]
    assert "oracle_self_test" not in gated["summary"]


# ----------------------------------------------------------------------------- surfaces

def _always_accept_run_inputs(tmp_path: Path):
    case = _case("inconclusive")
    dumps = write_dumps(case, tmp_path / "dumps")
    return dumps, write_oracle(case, tmp_path)


def _assert_inconclusive_payload(out: Dict[str, Any]) -> None:
    assert (out["verdict"], out["verdict_source"], out["verdict_reason"]) == (
        "INCONCLUSIVE", "brute_force", "oracle")
    assert out["exit_code"] == 3 and out["verified_count"] == 0 and out["hits"] == []
    assert out["plugin_path"] is None
    assert out["oracle_self_test"]["code"] == ORACLE_UNHEALTHY_CODE
    assert out["emit"]["refusal"]["code"] == G.REFUSAL_ORACLE_UNHEALTHY


def test_library_pipeline_run_reports_the_refusal(tmp_path):
    from memdiver.app.tools_pipeline_run import pipeline_run

    dumps, oracle = _always_accept_run_inputs(tmp_path)
    out = pipeline_run(dump_paths=dumps, output_dir=str(tmp_path / "run"),
                       oracle_path=str(oracle),
                       reduce_kwargs={**reduce_kwargs(0.0), "order": "variance"}, stride=8)
    _assert_inconclusive_payload(out)


def _mcp_tool(name: str):
    pytest.importorskip("mcp")
    from memdiver.mcp_server.server import create_server
    return {t.name: t for t in create_server()._tool_manager.list_tools()}[name]


def test_mcp_pipeline_run_reports_the_refusal(tmp_path):
    dumps, oracle = _always_accept_run_inputs(tmp_path)
    out = json.loads(_mcp_tool("pipeline_run").fn(
        dump_paths=dumps, output_dir=str(tmp_path / "run"), oracle_path=str(oracle),
        reduce_kwargs={**reduce_kwargs(0.0), "order": "variance"}, stride=8))
    _assert_inconclusive_payload(out)


def test_mcp_brute_force_reports_the_refusal(tmp_path):
    out = json.loads(_mcp_tool("brute_force").fn(
        candidates_path=str(_candidates(tmp_path)),
        reference_path=str(_reference_file(tmp_path)),
        oracle_path=str(_oracle_file(tmp_path, ORACLE_ALWAYS)),
        output_dir=str(tmp_path / "bf"), stride=8, jobs=1))
    assert (out["verified_count"], out["hits"], out["exit_code"]) == (0, [], 3)
    assert out["inconclusive_reason"] == "oracle"
    assert [w["code"] for w in out["warnings"]] == [ORACLE_UNHEALTHY_CODE]


def _reference_file(tmp_path: Path) -> Path:
    path = tmp_path / "reference.bin"
    path.write_bytes(_reference())
    return path


def test_cli_pipeline_run_exits_inconclusive(tmp_path, capsys):
    from memdiver.cli import _build_parser, _cmd_pipeline

    dumps, oracle = _always_accept_run_inputs(tmp_path)
    out_file = tmp_path / "out.json"
    args = _build_parser().parse_args([
        "pipeline", "run", *dumps, "--output-dir", str(tmp_path / "run"),
        "--oracle", str(oracle), "--min-variance", "0", "--stride", "8",
        "-o", str(out_file)])
    assert _cmd_pipeline(args) == 3
    _assert_inconclusive_payload(json.loads(out_file.read_text()))


def test_cli_brute_force_exits_inconclusive(tmp_path, capsys):
    from memdiver.cli import _build_parser
    from memdiver.cli.pipeline import _cmd_brute_force

    out = tmp_path / "hits.json"
    args = _build_parser().parse_args([
        "brute-force", "--candidates", str(_candidates(tmp_path)),
        "--dump", str(_reference_file(tmp_path)),
        "--oracle", str(_oracle_file(tmp_path, ORACLE_ALWAYS)),
        "--stride", "8", "--jobs", "1", "-o", str(out)])
    assert _cmd_brute_force(args) == 3
    assert json.loads(out.read_text())["inconclusive_reason"] == "oracle"
    err = capsys.readouterr().err
    assert "oracle failed its self-test" in err and ORACLE_UNHEALTHY_CODE not in err


def test_cli_search_reduce_accepts_variance_order():
    from memdiver.cli import _build_parser

    args = _build_parser().parse_args([
        "search-reduce", "--state", "s.json", "--reference-dump", "r.bin",
        "--order", "variance", "-o", "c.json"])
    assert args.order == "variance"
    default = _build_parser().parse_args([
        "search-reduce", "--state", "s.json", "--reference-dump", "r.bin",
        "-o", "c.json"])
    assert default.order == "rank"     # the shared DEFAULT_CANDIDATE_ORDER


# ----------------------------------------------------------------------------- REST

def test_rest_pipeline_run_reports_the_refusal(tmp_env, tmp_path):
    """POST /api/pipeline/run with an armed always-accept oracle: no hits, no plugin."""
    from fastapi.testclient import TestClient

    from memdiver.api.main import create_app
    from tests.test_api_pipeline import _wait_terminal

    dumps, _ = _always_accept_run_inputs(tmp_path)
    with TestClient(create_app()) as client:
        r = client.post("/api/oracles/upload",
                        files={"file": ("a.py", ORACLE_ALWAYS.encode(), "text/x-python")})
        assert r.status_code == 200, r.text
        oracle_id, sha = r.json()["id"], r.json()["sha256"]
        assert client.post(f"/api/oracles/{oracle_id}/arm",
                           json={"sha256": sha}).status_code == 200
        r = client.post("/api/pipeline/run", json={
            "source_paths": dumps, "oracle_id": oracle_id,
            "reduce": {**reduce_kwargs(0.0), "order": "variance"},
            "brute_force": {"key_sizes": [32], "stride": 8, "jobs": 1},
            "escalate": True, "emit": {"name": "p"},
        })
        assert r.status_code == 200, r.text
        task_id = r.json()["task_id"]
        record = _wait_terminal(client, task_id)
        assert record["status"] == "succeeded", record
        run_summary = record["run_summary"]
        assert run_summary["oracle_self_test"]["code"] == ORACLE_UNHEALTHY_CODE
        assert run_summary["emit"]["refusal"]["code"] == G.REFUSAL_ORACLE_UNHEALTHY
        assert run_summary["escalation"]["inconclusive_reason"] == "oracle"
        names = {a["name"] for a in record["artifacts"]}
        assert "vol3_plugin" not in names
        hits = client.get(f"/api/pipeline/runs/{task_id}/artifacts/hits").json()
        assert (hits["verified_count"], hits["inconclusive_reason"]) == (0, "oracle")


def test_nsweep_report_names_the_refusal(tmp_path):
    from memdiver.app.reports import write_nsweep_artifacts
    from memdiver.engine.nsweep import NSweepResult

    result = NSweepResult(total_dumps=3, inconclusive_reason="oracle",
                          oracle_health=OracleHealth(
                              negatives_ok=False, healthy=False,
                              detail="oracle accepts random input (always-True?)").to_dict())
    paths = write_nsweep_artifacts(result, tmp_path)
    report = json.loads(Path(paths["json"]).read_text())
    assert report["inconclusive_reason"] == "oracle"
    assert report["headline"].startswith("Inconclusive: the oracle failed its self-test")

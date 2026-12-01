"""Shared pipeline defaults (order=rank, escalate on) and escalation on too few keys.

* Every surface derives its candidate order and escalation default from
  ``app.vocabulary`` (``DEFAULT_CANDIDATE_ORDER`` / ``DEFAULT_ESCALATE``), and
  every surface can still turn escalation off and pick any order.
* ``expected_keys``: with two keys, one above and one below the shipped floor,
  brute force finds one; escalation then finds the other, merges it into the
  hit set, and the run verdict is ``FLOOR_WAS_TOO_HIGH``. Without
  ``expected_keys`` the old rule holds (one hit -> no escalation).
"""

from __future__ import annotations

import inspect
import json
import os
from pathlib import Path
from typing import Any, Dict, List, Optional

import numpy as np
import pytest

from memdiver.app.pipeline.pipeline_runner import run_pipeline
from memdiver.app.vocabulary import CANDIDATE_ORDERS, DEFAULT_CANDIDATE_ORDER, DEFAULT_ESCALATE
from memdiver.engine.auto_floor import run_auto_floor
from tests._escalation_verdict_fixtures import reduce_kwargs
from tests.test_api_pipeline_scudo import client, oracle_id, submitted  # noqa: F401 - fixtures
from tests.test_pipeline_runner import DILUTED_DELTA, KEY_BYTES, KEY_OFFSET, _FakeCtx, _make_raw_dump

KEY_A = KEY_BYTES                       # high variance: above the shipped floor
KEY_B = bytes(range(100, 132))          # diluted: below the shipped floor
KEY_B_OFFSET = 640
NUM_DUMPS = 4
TWO_KEY_ORACLE = (
    f"KEYS = {{bytes.fromhex({KEY_A.hex()!r}), bytes.fromhex({KEY_B.hex()!r})}}\n"
    "def verify(candidate):\n"
    "    return candidate in KEYS\n"
)


# ----------------------------------------------------------------------------- fixtures

def _two_key_dump(index: int) -> bytes:
    """Dump 0 holds both keys; KEY_A flips by 128 (variance 4096), KEY_B barely moves."""
    key_a = KEY_A if index % 2 == 0 else bytes((b + 128) & 0xFF for b in KEY_A)
    buf = bytearray(_make_raw_dump(seed=0 if index == 0 else 1000 + index, key_bytes=key_a))
    key_b = KEY_B if index == 0 else bytes((b + DILUTED_DELTA) & 0xFF for b in KEY_B)
    buf[KEY_B_OFFSET:KEY_B_OFFSET + 32] = key_b
    return bytes(buf)


@pytest.fixture
def two_keys(tmp_path: Path) -> Dict[str, Any]:
    dumps = []
    for index in range(NUM_DUMPS):
        path = tmp_path / "dumps" / f"dump_{index}.bin"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(_two_key_dump(index))
        dumps.append(str(path))
    oracle = tmp_path / "oracle.py"
    oracle.write_text(TWO_KEY_ORACLE)
    os.chmod(oracle, 0o600)
    return {"dumps": dumps, "oracle": str(oracle), "tmp": tmp_path}


def _run(two_keys: Dict[str, Any], *, expected_keys: Optional[int] = None,
         escalate: Optional[bool] = None, emit: bool = True) -> Dict[str, Any]:
    artifact_dir = two_keys["tmp"] / f"artifacts_{expected_keys}_{escalate}"
    artifact_dir.mkdir()
    params: Dict[str, Any] = {
        "artifact_dir": str(artifact_dir), "source_paths": two_keys["dumps"],
        "reduce_kwargs": reduce_kwargs(3000.0), "oracle_path": two_keys["oracle"],
        "brute_force": {"key_sizes": [32], "stride": 8, "jobs": 1, "exhaustive": True},
    }
    if expected_keys is not None:
        params["expected_keys"] = expected_keys
    if escalate is not None:
        params["escalate"] = escalate
    if emit:
        params["emit"] = {"name": "p"}
    result = run_pipeline(params, _FakeCtx())
    result["artifact_dir"] = artifact_dir
    return result


def _hits(result: Dict[str, Any]) -> List[Dict[str, Any]]:
    return json.loads(Path(result["summary"]["hits_path"]).read_text())["hits"]


# ----------------------------------------------------------------------------- escalate on partial

def test_without_expected_keys_one_hit_does_not_escalate(two_keys):
    result = _run(two_keys)
    assert [h["offset"] for h in _hits(result)] == [KEY_OFFSET]
    assert "escalation" not in result["summary"]
    verdict = result["summary"]["run_verdict"]
    assert (verdict["verdict"], verdict["verdict_source"]) == ("RECOVERED", "brute_force")
    assert (verdict["keys_found"], verdict["expected_keys"]) == (1, None)


def test_expected_keys_escalates_for_the_key_below_the_floor(two_keys):
    result = _run(two_keys, expected_keys=2)
    summary = result["summary"]
    brute = json.loads((result["artifact_dir"] / "brute_force" / "hits.json").read_text())
    assert brute["verified_count"] == 1                     # the floor missed KEY_B

    hits = _hits(result)
    assert summary["hits_path"].endswith("escalate/hits.json")
    assert [h["offset"] for h in hits] == [KEY_OFFSET, KEY_B_OFFSET]   # sorted by offset
    assert [h["key_hex"] for h in hits] == [KEY_A.hex(), KEY_B.hex()]  # no duplicates
    assert "source" not in hits[0] and hits[1]["source"] == "escalate"
    assert hits[1]["verdict"] == "FLOOR_WAS_TOO_HIGH" and hits[1]["verified"] is True

    escalation = summary["escalation"]
    assert escalation["known_keys"] == 1
    assert (escalation["verdict"], escalation["offset"]) == ("FLOOR_WAS_TOO_HIGH", KEY_B_OFFSET)
    verdict = summary["run_verdict"]
    assert (verdict["verdict"], verdict["verdict_source"], verdict["exit_code"]) == (
        "FLOOR_WAS_TOO_HIGH", "escalate", 0)
    assert (verdict["keys_found"], verdict["expected_keys"]) == (2, 2)

    assert summary["plugin_path"] and Path(summary["plugin_path"]).is_file()
    names = {a["name"] for a in result["artifacts"]}
    assert {"hits", "escalate_hits", "vol3_plugin"} <= names


def test_expected_keys_already_met_does_not_escalate(two_keys):
    result = _run(two_keys, expected_keys=1, emit=False)
    assert "escalation" not in result["summary"]
    assert len(_hits(result)) == 1


def test_more_expected_keys_than_exist_still_reports_what_was_found(two_keys):
    result = _run(two_keys, expected_keys=3, emit=False)   # only two keys exist
    assert len(_hits(result)) == 2
    verdict = result["summary"]["run_verdict"]
    assert (verdict["verdict"], verdict["keys_found"]) == ("FLOOR_WAS_TOO_HIGH", 2)


def test_a_partial_escalation_that_finds_nothing_keeps_the_brute_force_verdict(two_keys):
    Path(two_keys["oracle"]).write_text(
        f"KEY = bytes.fromhex({KEY_A.hex()!r})\ndef verify(c):\n    return c == KEY\n")
    result = _run(two_keys, expected_keys=2)
    summary = result["summary"]
    assert summary["escalation"]["verdict"] == "ABSENT"
    assert summary["escalation"]["known_keys"] == 1
    assert summary["hits_path"].endswith("brute_force/hits.json")   # nothing merged
    verdict = summary["run_verdict"]
    assert (verdict["verdict"], verdict["verdict_source"]) == ("RECOVERED", "brute_force")
    assert "no additional key (ABSENT)" in verdict["verdict_reason"]
    assert (verdict["keys_found"], verdict["expected_keys"]) == (1, 2)
    assert summary["plugin_path"]


def test_escalate_off_ignores_expected_keys(two_keys):
    result = _run(two_keys, expected_keys=2, escalate=False, emit=False)
    assert "escalation" not in result["summary"]
    assert len(_hits(result)) == 1


def test_escalate_is_on_by_default_in_the_runner(two_keys, tmp_path):
    from tests._escalation_verdict_fixtures import VERDICT_CASES, write_dumps, write_oracle

    case = next(c for c in VERDICT_CASES if c.name == "floor_too_high")
    artifact_dir = tmp_path / "default_run"
    artifact_dir.mkdir()
    result = run_pipeline({
        "artifact_dir": str(artifact_dir),
        "source_paths": write_dumps(case, tmp_path / "d"),
        "reduce_kwargs": reduce_kwargs(case.min_variance),
        "oracle_path": str(write_oracle(case, tmp_path)),
        "brute_force": {"key_sizes": [32], "stride": 8, "jobs": 1, "exhaustive": True},
    }, _FakeCtx())
    assert result["summary"]["escalation"]["verdict"] == "FLOOR_WAS_TOO_HIGH"


# ----------------------------------------------------------------------------- engine

def _consensus(two_keys) -> Dict[str, Any]:
    return _run(two_keys, escalate=False, emit=False)["summary"]["consensus"]


def test_engine_skips_known_keys_and_collects_several(two_keys):
    consensus = _consensus(two_keys)
    variance = np.load(consensus["variance_path"])
    reference = Path(consensus["reference_path"]).read_bytes()
    oracle = lambda w: w in (KEY_A, KEY_B)  # noqa: E731
    kwargs = dict(reduce_kwargs=reduce_kwargs(3000.0), key_sizes=(32,), stride=8)

    first = run_auto_floor(variance, reference, NUM_DUMPS, oracle, **kwargs)
    assert (first.verdict, first.offset, len(first.hits)) == ("RECOVERED", KEY_OFFSET, 1)

    extra = run_auto_floor(variance, reference, NUM_DUMPS, oracle, known_keys=[KEY_A], **kwargs)
    assert (extra.verdict, extra.offset, extra.known_keys) == (
        "FLOOR_WAS_TOO_HIGH", KEY_B_OFFSET, 1)

    both = run_auto_floor(variance, reference, NUM_DUMPS, oracle, max_hits=2, **kwargs)
    assert [h["verdict"] for h in both.hits] == ["RECOVERED", "FLOOR_WAS_TOO_HIGH"]
    # The deciding hit is the one below the floor; the single verdict says so.
    assert (both.verdict, both.offset) == ("FLOOR_WAS_TOO_HIGH", KEY_B_OFFSET)


def test_engine_rejects_a_zero_max_hits():
    with pytest.raises(ValueError):
        run_auto_floor(np.zeros(64), bytes(64), 4, lambda w: False, max_hits=0)


# ----------------------------------------------------------------------------- default parity

def _mcp_tools() -> Dict[str, Any]:
    pytest.importorskip("mcp")
    from memdiver.mcp_server.server import create_server

    return {t.name: t.fn for t in create_server()._tool_manager.list_tools()}


def _default(fn, name: str) -> Any:
    return inspect.signature(fn).parameters[name].default


def test_the_shared_defaults_are_rank_and_escalate_on():
    assert DEFAULT_CANDIDATE_ORDER == "rank" and DEFAULT_CANDIDATE_ORDER in CANDIDATE_ORDERS
    assert DEFAULT_ESCALATE is True


def test_every_surface_shares_the_candidate_order_default():
    from memdiver.api.models import AnalysisCandidatesRequest
    from memdiver.api.routers.pipeline import AutoFloorRunRequest, ReduceParams
    from memdiver.app import tools_candidates, tools_search_reduce
    from memdiver.cli import _build_parser

    parser = _build_parser()
    cli_sr = parser.parse_args(["search-reduce", "--state", "s", "--reference-dump", "r",
                                "-o", "c"])
    mcp = _mcp_tools()
    defaults = {
        "rest.reduce": ReduceParams().order,
        "rest.auto_floor.reduce": AutoFloorRunRequest(
            variance_path="v", reference_dump="r", oracle_id="o", num_dumps=2).reduce.order,
        "rest.analyze_candidates": AnalysisCandidatesRequest(dump_paths=["a"]).order,
        "mcp.search_reduce": _default(mcp["search_reduce"], "order"),
        "mcp.analyze_candidates": _default(mcp["analyze_candidates"], "order"),
        "cli.search_reduce": cli_sr.order,
        "app.search_reduce": _default(tools_search_reduce.search_reduce, "order"),
        "app.analyze_candidates": _default(tools_candidates.analyze_candidates, "order"),
    }
    assert set(defaults.values()) == {DEFAULT_CANDIDATE_ORDER}, defaults


def test_every_order_stays_selectable():
    from memdiver.api.routers.pipeline import ReduceParams
    from memdiver.cli import _build_parser

    parser = _build_parser()
    for order in CANDIDATE_ORDERS:
        assert ReduceParams(order=order).order == order
        assert parser.parse_args(["search-reduce", "--state", "s", "--reference-dump", "r",
                                  "--order", order, "-o", "c"]).order == order
        run = parser.parse_args(["pipeline", "run", "a", "b", "--output-dir", "o",
                                 "--oracle", "x.py", "--order", order])
        from memdiver.cli.pipeline_run import pipeline_run_kwargs

        assert pipeline_run_kwargs(run, ["a", "b"])["reduce_kwargs"] == {"order": order}


def test_every_pipeline_surface_shares_the_escalate_default():
    """Unset escalation resolves to ``DEFAULT_ESCALATE`` for a positional run.

    The library / CLI / MCP ``pipeline_run`` take ``None`` ("not specified") so
    a heap-block method can tell the default (silently off) from an explicit
    request (refused); ``resolve_escalate`` turns that ``None`` back into the
    shared default for the positional method. REST keeps the boolean default and
    tells an explicit request apart by ``model_fields_set``.
    """
    from memdiver.api.routers.pipeline import PipelineRunRequest
    from memdiver.app import tools_pipeline_run
    from memdiver.app.heap_block_options import resolve_escalate
    from memdiver.app.pipeline.pipeline_runner import PipelineState
    from memdiver.cli import _build_parser

    run = _build_parser().parse_args(["pipeline", "run", "a", "b", "--output-dir", "o",
                                      "--oracle", "x.py"])
    unset = {
        "mcp": _default(_mcp_tools()["pipeline_run"], "escalate"),
        "cli": run.escalate,
        "app": _default(tools_pipeline_run.pipeline_run, "escalate"),
    }
    assert set(unset.values()) == {None}, unset
    defaults = {
        "rest": PipelineRunRequest(source_paths=["a"], oracle_id="o").escalate,
        "positional_unset": resolve_escalate(None, heap_blocks=False),
        "runner": PipelineState.__dataclass_fields__["escalate"].default,
    }
    assert set(defaults.values()) == {DEFAULT_ESCALATE}, defaults
    assert resolve_escalate(None, heap_blocks=True) is False
    assert _default(_mcp_tools()["pipeline_run"], "expected_keys") is None
    assert PipelineRunRequest(source_paths=["a"], oracle_id="o").expected_keys is None


# ----------------------------------------------------------------------------- turning it off

def test_cli_can_turn_escalation_off_and_set_expected_keys():
    from memdiver.cli import _build_parser
    from memdiver.cli.pipeline_run import pipeline_run_kwargs

    args = _build_parser().parse_args(["pipeline", "run", "a", "b", "--output-dir", "o",
                                       "--oracle", "x.py", "--no-escalate",
                                       "--expected-keys", "2"])
    kwargs = pipeline_run_kwargs(args, ["a", "b"])
    assert (kwargs["escalate"], kwargs["expected_keys"]) == (False, 2)


def test_mcp_forwards_escalate_off_and_expected_keys(monkeypatch):
    from memdiver.app import tools_pipeline_run

    captured: Dict[str, Any] = {}
    monkeypatch.setattr(tools_pipeline_run, "pipeline_run",
                        lambda **kw: captured.update(kw) or {})
    _mcp_tools()["pipeline_run"](dump_paths=["a", "b"], output_dir="o", oracle_path="x.py",
                                 escalate=False, expected_keys=2)
    assert (captured["escalate"], captured["expected_keys"]) == (False, 2)


def test_library_rejects_a_zero_expected_keys(tmp_path):
    from memdiver.app import tools_pipeline_run
    from memdiver.core.service_errors import CapabilityError

    with pytest.raises(CapabilityError):
        tools_pipeline_run.pipeline_run(dump_paths=["a", "b"], output_dir=str(tmp_path),
                                        oracle_path="x.py", expected_keys=0)


def _post(client, oracle_id, tmp_path, **body):  # noqa: F811 - fixture names
    paths = []
    for index in range(2):
        path = tmp_path / f"src_{index}.bin"
        path.write_bytes(bytes(64))
        paths.append(str(path))
    return client.post("/api/pipeline/run", json={
        "source_paths": paths, "oracle_id": oracle_id, **body})


def test_rest_escalates_by_default(client, oracle_id, submitted, tmp_path):  # noqa: F811
    assert _post(client, oracle_id, tmp_path).status_code == 200
    assert submitted["params"]["escalate"] is True
    assert submitted["params"]["expected_keys"] is None
    assert submitted["params"]["reduce_kwargs"]["order"] == DEFAULT_CANDIDATE_ORDER
    assert "escalate" in submitted["stage_names"]


def test_rest_can_turn_escalation_off(client, oracle_id, submitted, tmp_path):  # noqa: F811
    response = _post(client, oracle_id, tmp_path, escalate=False, expected_keys=2)
    assert response.status_code == 200, response.text
    assert submitted["params"]["escalate"] is False
    assert submitted["params"]["expected_keys"] == 2
    assert "escalate" not in submitted["stage_names"]


def test_rest_rejects_a_zero_expected_keys(client, oracle_id, submitted, tmp_path):  # noqa: F811
    assert _post(client, oracle_id, tmp_path, expected_keys=0).status_code == 422


# ----------------------------------------------------------------------------- expected_keys is a minimum

KEY_C = bytes(range(40, 72))            # a second diluted key (no wrap), below the floor too
KEY_C_OFFSET = 896


def _three_key_dump(index: int) -> bytes:
    buf = bytearray(_two_key_dump(index))
    key_c = KEY_C if index == 0 else bytes((b + DILUTED_DELTA) & 0xFF for b in KEY_C)
    buf[KEY_C_OFFSET:KEY_C_OFFSET + 32] = key_c
    return bytes(buf)


def _oracle_for(*keys: bytes) -> str:
    listed = ", ".join(f"bytes.fromhex({k.hex()!r})" for k in keys)
    return f"KEYS = {{{listed}}}\ndef verify(candidate):\n    return candidate in KEYS\n"


@pytest.fixture
def three_keys(two_keys: Dict[str, Any]) -> Dict[str, Any]:
    """KEY_A above the floor, KEY_B and KEY_C below it; the oracle accepts all three."""
    for index, path in enumerate(two_keys["dumps"]):
        Path(path).write_bytes(_three_key_dump(index))
    Path(two_keys["oracle"]).write_text(_oracle_for(KEY_A, KEY_B, KEY_C))
    return two_keys


def test_expected_keys_is_a_minimum_and_every_extra_key_is_kept(three_keys):
    result = _run(three_keys, expected_keys=2)
    brute = json.loads((result["artifact_dir"] / "brute_force" / "hits.json").read_text())
    assert brute["verified_count"] == 1                     # only KEY_A above the floor

    hits = _hits(result)
    # Two missing keys exist although only one was "missing": both are kept.
    assert [h["offset"] for h in hits] == [KEY_OFFSET, KEY_B_OFFSET, KEY_C_OFFSET]
    assert [h["key_hex"] for h in hits] == [KEY_A.hex(), KEY_B.hex(), KEY_C.hex()]
    assert [h.get("source") for h in hits] == [None, "escalate", "escalate"]
    escalation = result["summary"]["escalation"]
    assert len(escalation["hits"]) == 2 and escalation["known_keys"] == 1
    verdict = result["summary"]["run_verdict"]
    assert (verdict["keys_found"], verdict["expected_keys"]) == (3, 2)   # above the minimum
    assert verdict["verdict"] == "FLOOR_WAS_TOO_HIGH"


def test_an_escalation_after_no_hit_keeps_every_key_it_finds(three_keys):
    """Without ``expected_keys`` the trigger stays "no hit", and every key found is kept."""
    Path(three_keys["oracle"]).write_text(_oracle_for(KEY_B, KEY_C))   # KEY_A rejected
    result = _run(three_keys, emit=False)
    brute = json.loads((result["artifact_dir"] / "brute_force" / "hits.json").read_text())
    assert brute["verified_count"] == 0
    hits = _hits(result)
    assert [h["offset"] for h in hits] == [KEY_B_OFFSET, KEY_C_OFFSET]
    assert len({h["key_hex"] for h in hits}) == 2                       # deduplicated
    verdict = result["summary"]["run_verdict"]
    assert (verdict["keys_found"], verdict["expected_keys"]) == (2, None)


def test_escalation_collects_without_a_cap(three_keys, monkeypatch):
    """The escalate stage asks the sweep for every key (``max_hits=None``)."""
    from memdiver.app import tools_pipeline

    real, seen = tools_pipeline.auto_floor, []
    monkeypatch.setattr(tools_pipeline, "auto_floor",
                        lambda **kw: seen.append(kw.get("max_hits", "unset")) or real(**kw))
    Path(three_keys["oracle"]).write_text(_oracle_for(KEY_B, KEY_C))   # KEY_A rejected
    _run(three_keys, expected_keys=2, emit=False)
    assert seen == [None]


def test_engine_max_hits_none_collects_every_key_within_the_budget(three_keys):
    consensus = _consensus(three_keys)
    variance = np.load(consensus["variance_path"])
    reference = Path(consensus["reference_path"]).read_bytes()
    keys = (KEY_A, KEY_B, KEY_C)
    kwargs = dict(reduce_kwargs=reduce_kwargs(3000.0), key_sizes=(32,), stride=8)

    every = run_auto_floor(variance, reference, NUM_DUMPS, lambda w: w in keys,
                           max_hits=None, **kwargs)
    assert sorted(h["offset"] for h in every.hits) == [KEY_OFFSET, KEY_B_OFFSET, KEY_C_OFFSET]
    # No early stop: a first-hit sweep tests fewer candidates than the full one.
    first = run_auto_floor(variance, reference, NUM_DUMPS, lambda w: w in keys, **kwargs)
    assert len(first.hits) == 1 and first.tried < every.tried

    extra = run_auto_floor(variance, reference, NUM_DUMPS, lambda w: w in keys,
                           known_keys=[KEY_A], max_hits=None, **kwargs)
    assert sorted(h["offset"] for h in extra.hits) == [KEY_B_OFFSET, KEY_C_OFFSET]

    # The oracle budget still applies: the self-test costs 10 calls, 2 are left.
    capped = run_auto_floor(variance, reference, NUM_DUMPS, lambda w: w in keys,
                            max_hits=None, oracle_budget=12, **kwargs)
    assert capped.tried <= 2
    assert len(capped.hits) <= 2


def test_engine_max_hits_rejects_zero_but_accepts_none():
    with pytest.raises(ValueError, match="or None"):
        run_auto_floor(np.zeros(64), bytes(64), 4, lambda w: False, max_hits=-1)
    result = run_auto_floor(np.zeros(64), bytes(64), 4, lambda w: False, max_hits=None)
    assert result.hits == []


def test_every_surface_describes_expected_keys_as_a_minimum():
    from memdiver.api.routers.pipeline import PipelineRunRequest
    from memdiver.app import tools_pipeline_run
    from memdiver.cli import _build_parser

    schema = PipelineRunRequest.model_json_schema()["properties"]["expected_keys"]
    assert "at least" in schema["description"].lower()
    assert "at least" in (_mcp_tools()["pipeline_run"].__doc__ or "")
    assert "at least" in (tools_pipeline_run.pipeline_run.__doc__ or "")
    run = _build_parser()._subparsers._group_actions[0].choices["pipeline"]
    help_text = run.format_help() + "".join(
        a.format_help() for a in run._subparsers._group_actions[0].choices.values())
    assert "At least N distinct keys" in help_text

"""One pipeline run, four surfaces, one answer.

The library (``app.tools_pipeline_run.pipeline_run``), the CLI
(``memdiver pipeline run``), the MCP ``pipeline_run`` tool (in-process) and the
REST ``POST /api/pipeline/run`` (TestClient, armed registry oracle) run the
same synthetic input and must agree on: verdict, verdict source, exit code,
distinct keys found, expected keys, final hit offsets, the floor reduce
actually applied (value + source), the escalation's brute-force floor, and the
emitted plugin's sha256.

Scenarios (the three-key dumps of
``tests/test_pipeline_defaults_and_partial_escalation``):

* ``default``           - nothing but dumps + oracle: order ``rank``, the
  N-scaled floor (N=4 -> 0, source ``auto_n``), escalation on.
* ``expected_2``        - ``expected_keys=2`` with the defaults.
* ``expected_2_floor``  - ``expected_keys=2`` and an explicit floor of 3000:
  brute force finds one key, escalation adds the other two (merged hits).
* ``always_accept``     - an oracle that accepts everything: refused before
  brute force, no hits, no plugin, INCONCLUSIVE (exit 3).
* ``shortfall``         - ``expected_keys=5`` but only three keys exist: the
  verdict stays a hit (exit 0), ``keys_short`` is true and every surface
  carries the ``pipeline.keys_short`` warning.
* ``many_keys``         - a loose oracle (accepts any window holding an 8-byte
  chunk of KEY_B / KEY_C) passes the self-test, so escalation adds far more
  keys than ``expected_keys + 3``: the ``pipeline.escalation_many_keys``
  warning.

Every surface must also agree on ``keys_short`` and the warnings (code +
message); the CLI additionally prints each warning on stderr.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

import pytest

from tests._escalation_verdict_fixtures import ORACLE_ALWAYS
from tests.test_api_pipeline import _wait_terminal, tmp_env  # noqa: F401 - fixture
from tests.test_pipeline_defaults_and_partial_escalation import (
    KEY_A,
    KEY_B,
    KEY_B_OFFSET,
    KEY_C,
    KEY_C_OFFSET,
    NUM_DUMPS,
    _oracle_for,
    _three_key_dump,
)
from tests.test_pipeline_runner import KEY_OFFSET

#: Accepts any 32-byte window that holds an 8-byte chunk of KEY_B or KEY_C: it
#: rejects random probes (passes the self-test) but verifies dozens of wrong keys.
LOOSE_ORACLE = (
    f"CHUNKS = [k[i:i + 8] for k in (bytes.fromhex({KEY_B.hex()!r}), "
    f"bytes.fromhex({KEY_C.hex()!r})) for i in range(25)]\n"
    "def verify(candidate):\n"
    "    return any(c in candidate for c in CHUNKS)\n"
)

ALL_KEY_OFFSETS = [KEY_OFFSET, KEY_B_OFFSET, KEY_C_OFFSET]
SURFACES = ("library", "cli", "mcp", "rest")


# ----------------------------------------------------------------------------- inputs

def _write_inputs(root: Path, oracle_source: str) -> Dict[str, Any]:
    dumps: List[str] = []
    for index in range(NUM_DUMPS):
        path = root / "dumps" / f"dump_{index}.bin"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(_three_key_dump(index))
        dumps.append(str(path))
    oracle = root / "oracle.py"
    oracle.write_text(oracle_source)
    os.chmod(oracle, 0o600)
    return {"dumps": dumps, "oracle": str(oracle), "source": oracle_source}


SCENARIOS: Dict[str, Dict[str, Any]] = {
    "default": {"oracle": _oracle_for(KEY_A, KEY_B, KEY_C), "expected_keys": None,
                "min_variance": None},
    "expected_2": {"oracle": _oracle_for(KEY_A, KEY_B, KEY_C), "expected_keys": 2,
                   "min_variance": None},
    "expected_2_floor": {"oracle": _oracle_for(KEY_A, KEY_B, KEY_C), "expected_keys": 2,
                         "min_variance": 3000.0},
    "always_accept": {"oracle": ORACLE_ALWAYS, "expected_keys": None, "min_variance": None},
    "shortfall": {"oracle": _oracle_for(KEY_A, KEY_B, KEY_C), "expected_keys": 5,
                  "min_variance": 3000.0},
    "many_keys": {"oracle": LOOSE_ORACLE, "expected_keys": 1, "min_variance": 3000.0},
}


# ----------------------------------------------------------------------------- normalisation

def _sha256(path: Optional[str]) -> Optional[str]:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest() if path else None


def _observed(*, verdict: Dict[str, Any], hits: List[Dict[str, Any]],
              candidates: Dict[str, Any], escalation: Optional[Dict[str, Any]],
              plugin_sha: Optional[str]) -> Dict[str, Any]:
    thresholds = candidates.get("thresholds") or {}
    return {
        "verdict": verdict.get("verdict"),
        "verdict_source": verdict.get("verdict_source"),
        "exit_code": verdict.get("exit_code"),
        "keys_found": verdict.get("keys_found"),
        "expected_keys": verdict.get("expected_keys"),
        "keys_short": verdict.get("keys_short"),
        "warnings": [(w["code"], w["message"]) for w in verdict.get("warnings") or []],
        "hit_offsets": sorted(int(h["offset"]) for h in hits),
        "floor": thresholds.get("min_variance"),
        "floor_source": thresholds.get("min_variance_source"),
        "escalation_floor": (escalation or {}).get("brute_force_floor"),
        "escalation_floor_source": (escalation or {}).get("brute_force_floor_source"),
        "plugin_sha256": plugin_sha,
    }


def _from_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Library / CLI / MCP share the ``pipeline_run`` payload shape."""
    out_dir = Path(payload["output_dir"])
    candidates = json.loads((out_dir / "search_reduce" / "candidates.json").read_text())
    return _observed(verdict=payload, hits=payload["hits"], candidates=candidates,
                     escalation=payload["summary"].get("escalation"),
                     plugin_sha=_sha256(payload.get("plugin_path")))


# ----------------------------------------------------------------------------- surfaces

def _library(inputs, out_dir: Path, scenario) -> Dict[str, Any]:
    from memdiver.app.tools_pipeline_run import pipeline_run

    reduce = ({"min_variance": scenario["min_variance"]}
              if scenario["min_variance"] is not None else None)
    return _from_payload(pipeline_run(
        dump_paths=inputs["dumps"], output_dir=str(out_dir), oracle_path=inputs["oracle"],
        reduce_kwargs=reduce, expected_keys=scenario["expected_keys"]))


def _cli(inputs, out_dir: Path, scenario) -> Dict[str, Any]:
    from memdiver.cli import _build_parser, _cmd_pipeline

    out_file = out_dir.parent / f"{out_dir.name}.json"
    argv = ["pipeline", "run", *inputs["dumps"], "--output-dir", str(out_dir),
            "--oracle", inputs["oracle"], "-o", str(out_file)]
    if scenario["expected_keys"] is not None:
        argv += ["--expected-keys", str(scenario["expected_keys"])]
    if scenario["min_variance"] is not None:
        argv += ["--min-variance", str(scenario["min_variance"])]
    stderr = io.StringIO()
    with contextlib.redirect_stderr(stderr):
        code = _cmd_pipeline(_build_parser().parse_args(argv))
    payload = json.loads(out_file.read_text())
    assert code == payload["exit_code"]
    for warning in payload["warnings"]:
        assert f"warning: {warning['message']}" in stderr.getvalue()
    return _from_payload(payload)


def _mcp(inputs, out_dir: Path, scenario) -> Dict[str, Any]:
    pytest.importorskip("mcp")
    from memdiver.mcp_server.server import create_server

    tool = {t.name: t for t in create_server()._tool_manager.list_tools()}["pipeline_run"]
    kwargs: Dict[str, Any] = {"dump_paths": inputs["dumps"], "output_dir": str(out_dir),
                              "oracle_path": inputs["oracle"]}
    if scenario["expected_keys"] is not None:
        kwargs["expected_keys"] = scenario["expected_keys"]
    if scenario["min_variance"] is not None:
        kwargs["reduce_kwargs"] = {"min_variance": scenario["min_variance"]}
    return _from_payload(json.loads(tool.fn(**kwargs)))


def _rest(inputs, _out_dir: Path, scenario) -> Dict[str, Any]:
    from fastapi.testclient import TestClient

    from memdiver.api.main import create_app

    with TestClient(create_app()) as client:
        r = client.post("/api/oracles/upload", files={
            "file": ("oracle.py", inputs["source"].encode(), "text/x-python")})
        assert r.status_code == 200, r.text
        oracle_id, sha = r.json()["id"], r.json()["sha256"]
        assert client.post(f"/api/oracles/{oracle_id}/arm",
                           json={"sha256": sha}).status_code == 200
        body: Dict[str, Any] = {"source_paths": inputs["dumps"], "oracle_id": oracle_id,
                                # The web UI always sends emit; the library's default
                                # plugin name is the EmitParams default too.
                                "emit": {}}
        if scenario["expected_keys"] is not None:
            body["expected_keys"] = scenario["expected_keys"]
        if scenario["min_variance"] is not None:
            body["reduce"] = {"min_variance": scenario["min_variance"]}
        r = client.post("/api/pipeline/run", json=body)
        assert r.status_code == 200, r.text
        task_id = r.json()["task_id"]
        record = _wait_terminal(client, task_id, timeout=120.0)
        assert record["status"] == "succeeded", record
        # The task record is not a key-bearing place (hits.json artifacts are).
        assert "key_hex" not in json.dumps(record)

        def artifact(name: str) -> bytes:
            resp = client.get(f"/api/pipeline/runs/{task_id}/artifacts/{name}")
            assert resp.status_code == 200, (name, resp.text)
            return resp.content

        names = {a["name"] for a in record["artifacts"]}
        hits_name = "escalate_hits" if "escalate_hits" in names else "hits"
        summary = record.get("run_summary") or {}
        plugin = artifact("vol3_plugin") if "vol3_plugin" in names else None
        return _observed(
            verdict=summary.get("run_verdict") or {},
            hits=json.loads(artifact(hits_name)).get("hits", []),
            candidates=json.loads(artifact("candidates")),
            escalation=summary.get("escalation"),
            plugin_sha=hashlib.sha256(plugin).hexdigest() if plugin else None)


RUNNERS: Dict[str, Callable[..., Dict[str, Any]]] = {
    "library": _library, "cli": _cli, "mcp": _mcp, "rest": _rest}


def _run_all(root: Path, scenario: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    inputs = _write_inputs(root, scenario["oracle"])
    return {surface: RUNNERS[surface](inputs, root / f"run_{surface}", scenario)
            for surface in SURFACES}


def _assert_identical(observed: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    reference = observed["library"]
    for surface, values in observed.items():
        assert values == reference, (surface, values, reference)
    return reference


# ----------------------------------------------------------------------------- tests

@pytest.mark.parametrize("name", list(SCENARIOS))
def test_every_surface_reports_the_same_run(tmp_env, tmp_path, name):  # noqa: F811
    result = _assert_identical(_run_all(tmp_path / name, SCENARIOS[name]))
    expected = EXPECTED[name]
    for key, value in expected.items():
        assert result[key] == value, (name, key, result)
    if name == "always_accept":
        assert result["plugin_sha256"] is None
    else:
        assert result["plugin_sha256"]
    if name == "many_keys":
        # The loose oracle rejects KEY_A, so every key came from escalation.
        added = result["keys_found"]
        assert result["verdict_source"] == "escalate" and added > 1 + 3
        assert result["warnings"] == [(
            "pipeline.escalation_many_keys",
            f"escalation added {added} keys \u2014 check that the oracle rejects wrong keys")]


SHORTFALL_WARNING = ("pipeline.keys_short",
                     "only 3 of at least 5 expected keys were found")

EXPECTED: Dict[str, Dict[str, Any]] = {
    # N=4 dumps -> the N-scaled floor is 0: brute force alone finds all three.
    "default": {"verdict": "RECOVERED", "verdict_source": "brute_force", "exit_code": 0,
                "keys_found": 3, "expected_keys": None, "hit_offsets": ALL_KEY_OFFSETS,
                "floor": 0.0, "floor_source": "auto_n", "keys_short": None,
                "warnings": []},
    "expected_2": {"verdict": "RECOVERED", "verdict_source": "brute_force", "exit_code": 0,
                   "keys_found": 3, "expected_keys": 2, "hit_offsets": ALL_KEY_OFFSETS,
                   "floor": 0.0, "floor_source": "auto_n", "keys_short": False,
                   "warnings": []},
    # Explicit 3000 hides KEY_B/KEY_C; escalation keeps BOTH (at least 2, not exactly).
    "expected_2_floor": {"verdict": "FLOOR_WAS_TOO_HIGH", "verdict_source": "escalate",
                         "exit_code": 0, "keys_found": 3, "expected_keys": 2,
                         "hit_offsets": ALL_KEY_OFFSETS, "floor": 3000.0,
                         "floor_source": "explicit", "escalation_floor": 3000.0,
                         "escalation_floor_source": "explicit", "keys_short": False,
                         "warnings": []},
    "always_accept": {"verdict": "INCONCLUSIVE", "exit_code": 3, "hit_offsets": [],
                      "keys_found": 0, "keys_short": None, "warnings": []},
    # A shortfall keeps the hit verdict and exit 0; it is a flag + warning only.
    "shortfall": {"verdict": "FLOOR_WAS_TOO_HIGH", "verdict_source": "escalate",
                  "exit_code": 0, "keys_found": 3, "expected_keys": 5,
                  "hit_offsets": ALL_KEY_OFFSETS, "keys_short": True,
                  "warnings": [SHORTFALL_WARNING]},
    "many_keys": {"exit_code": 0, "expected_keys": 1, "keys_short": False},
}


# ----------------------------------------------------------------------------- reused output dir

def test_a_rerun_into_the_same_output_dir_drops_the_stale_merged_hit_set(tmp_path):
    """Library / CLI / MCP let a caller reuse ``output_dir``. A previous run's
    ``escalate/hits.json`` must not outlive a rerun that merged nothing, or the
    signature preview / refine (``final_hits_path``) read keys of the old run."""
    from memdiver.app.pipeline.escalation_hits import final_hits_path
    from memdiver.app.tools_pipeline_run import pipeline_run

    inputs = _write_inputs(tmp_path, _oracle_for(KEY_A, KEY_B, KEY_C))
    out_dir = tmp_path / "run"
    common = dict(dump_paths=inputs["dumps"], output_dir=str(out_dir),
                  oracle_path=inputs["oracle"], emit=False,
                  reduce_kwargs={"min_variance": 3000.0})
    first = pipeline_run(expected_keys=2, **common)
    assert first["summary"]["hits_path"].endswith("escalate/hits.json")

    second = pipeline_run(escalate=False, **common)
    assert second["summary"]["hits_path"].endswith("brute_force/hits.json")
    assert str(final_hits_path(out_dir)) == second["summary"]["hits_path"]


# ----------------------------------------------------------------------------- windows_heap

#: Three separately started Windows processes (synthetic segment-heap ``.msl``):
#: the secret sits in a different LFH slot at a different heap base per run.
WINHEAP_RUNS = 3


def _winheap_inputs(root: Path) -> Dict[str, Any]:
    from tests.fixtures.generate_winheap_msl_fixtures import secret_value, write_winheap_msl_runs

    dumps = [str(p) for p in write_winheap_msl_runs(root / "dumps", WINHEAP_RUNS)]
    # The reference is the first dump: an oracle that accepts its secret only.
    source = (f"SECRET = bytes.fromhex({secret_value(1).hex()!r})\n"
              "def verify(candidate):\n"
              "    return candidate[:len(SECRET)] == SECRET\n")
    oracle = root / "oracle.py"
    oracle.write_text(source)
    os.chmod(oracle, 0o600)
    return {"dumps": dumps, "oracle": str(oracle), "source": source}


def _winheap_observed(observed: Dict[str, Any], candidates: Dict[str, Any],
                      summary: Dict[str, Any]) -> Dict[str, Any]:
    from memdiver.app.pipeline_method import METHOD_FIELDS

    return {**observed,
            "method": candidates.get("method"),
            "method_record": {k: summary.get(k) for k in METHOD_FIELDS},
            "regions": [(r.get("offset"), r.get("length")) for r in candidates["regions"]]}


def _winheap_from_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    out_dir = Path(payload["output_dir"])
    candidates = json.loads((out_dir / "search_reduce" / "candidates.json").read_text())
    return _winheap_observed(_from_payload(payload), candidates, payload)


#: The heap runners' ``method``: an explicit heap method, or ``None`` for auto.
HeapMethod = Optional[str]


def _winheap_library(inputs, out_dir: Path, method: HeapMethod = "windows_heap",
                     ) -> Dict[str, Any]:
    from memdiver.app.tools_pipeline_run import pipeline_run

    return _winheap_from_payload(pipeline_run(
        dump_paths=inputs["dumps"], output_dir=str(out_dir), oracle_path=inputs["oracle"],
        method=method))


def _winheap_cli(inputs, out_dir: Path, method: HeapMethod = "windows_heap",
                 ) -> Dict[str, Any]:
    from memdiver.cli import _build_parser, _cmd_pipeline

    out_file = out_dir.parent / f"{out_dir.name}.json"
    argv = ["pipeline", "run", *inputs["dumps"], "--output-dir", str(out_dir),
            "--oracle", inputs["oracle"], "-o", str(out_file)]
    if method is not None:
        argv += ["--method", method]
    with contextlib.redirect_stderr(io.StringIO()):
        code = _cmd_pipeline(_build_parser().parse_args(argv))
    payload = json.loads(out_file.read_text())
    assert code == payload["exit_code"]
    return _winheap_from_payload(payload)


def _winheap_mcp(inputs, out_dir: Path, method: HeapMethod = "windows_heap",
                 ) -> Dict[str, Any]:
    pytest.importorskip("mcp")
    from memdiver.mcp_server.server import create_server

    tool = {t.name: t for t in create_server()._tool_manager.list_tools()}["pipeline_run"]
    return _winheap_from_payload(json.loads(tool.fn(
        dump_paths=inputs["dumps"], output_dir=str(out_dir), oracle_path=inputs["oracle"],
        method=method or "auto")))


def _winheap_rest(inputs, _out_dir: Path, method: HeapMethod = "windows_heap",
                  ) -> Dict[str, Any]:
    from fastapi.testclient import TestClient

    from memdiver.api.main import create_app

    with TestClient(create_app()) as client:
        r = client.post("/api/oracles/upload", files={
            "file": ("oracle.py", inputs["source"].encode(), "text/x-python")})
        assert r.status_code == 200, r.text
        oracle_id, sha = r.json()["id"], r.json()["sha256"]
        assert client.post(f"/api/oracles/{oracle_id}/arm",
                           json={"sha256": sha}).status_code == 200
        # No emit: the heap method refuses a plugin request. Auto sends no method.
        r = client.post("/api/pipeline/run", json={
            "source_paths": inputs["dumps"], "oracle_id": oracle_id,
            **({method: {}} if method else {})})
        assert r.status_code == 200, r.text
        task_id = r.json()["task_id"]
        record = _wait_terminal(client, task_id, timeout=120.0)
        assert record["status"] == "succeeded", record

        def artifact(name: str) -> bytes:
            resp = client.get(f"/api/pipeline/runs/{task_id}/artifacts/{name}")
            assert resp.status_code == 200, (name, resp.text)
            return resp.content

        names = {a["name"] for a in record["artifacts"]}
        assert "vol3_plugin" not in names and "escalate_hits" not in names
        summary = record.get("run_summary") or {}
        candidates = json.loads(artifact("candidates"))
        return _winheap_observed(_observed(
            verdict=summary.get("run_verdict") or {},
            hits=json.loads(artifact("hits")).get("hits", []),
            candidates=candidates, escalation=summary.get("escalation"),
            plugin_sha=None), candidates, summary)


WINHEAP_RUNNERS: Dict[str, Callable[..., Dict[str, Any]]] = {
    "library": _winheap_library, "cli": _winheap_cli, "mcp": _winheap_mcp,
    "rest": _winheap_rest}


def test_every_surface_reports_the_same_windows_heap_run(tmp_env, tmp_path):  # noqa: F811
    """``method=windows_heap``: heap blocks instead of a positional consensus, then
    the same brute force -- one answer on every surface, no escalation, no plugin."""
    from memdiver.app.tools_pipeline_windows import WINDOWS_HEAP_METHOD
    from tests.fixtures.generate_winheap_msl_fixtures import SECRET_SIZE

    inputs = _winheap_inputs(tmp_path)
    result = _assert_identical({
        surface: WINHEAP_RUNNERS[surface](inputs, tmp_path / f"winheap_{surface}")
        for surface in SURFACES})
    assert result["method"] == WINDOWS_HEAP_METHOD
    assert result["verdict"] == "RECOVERED" and result["exit_code"] == 0
    assert result["verdict_source"] == "brute_force"
    assert result["keys_found"] == 1 and len(result["hit_offsets"]) == 1
    # The hit is the reference's secret block: one of the kept regions holds it.
    (offset,) = result["hit_offsets"]
    assert any(start <= offset and offset + SECRET_SIZE <= start + length
               for start, length in result["regions"])
    assert result["plugin_sha256"] is None and result["escalation_floor"] is None


# ----------------------------------------------------------------------------- scudo

#: Three Android cold boots (synthetic Scudo ``.msl``): the secret chunk sits in
#: a different slot at a different primary-region base per run.
SCUDO_RUNS = 3


def _scudo_inputs(root: Path) -> Dict[str, Any]:
    from tests.fixtures.generate_scudo_msl_fixtures import android_secret, write_android_scudo_runs

    dumps = [str(p) for p in write_android_scudo_runs(root / "dumps", SCUDO_RUNS)]
    source = (f"SECRET = bytes.fromhex({android_secret(0).hex()!r})\n"
              "def verify(candidate):\n"
              "    return candidate[:len(SECRET)] == SECRET\n")
    oracle = root / "oracle.py"
    oracle.write_text(source)
    os.chmod(oracle, 0o600)
    return {"dumps": dumps, "oracle": str(oracle), "source": source}


@pytest.mark.parametrize("method", ["scudo", None])
def test_every_surface_reports_the_same_scudo_run(tmp_env, tmp_path, method):  # noqa: F811
    """``method=scudo`` (and ``auto`` on an Android Scudo cohort): Scudo chunks
    instead of a positional consensus -- one answer and one method record on
    every surface, no escalation, no plugin."""
    from memdiver.app.pipeline_method import (
        auto_method_record, detect_pipeline_method, explicit_method_record,
    )

    inputs = _scudo_inputs(tmp_path)
    result = _assert_identical({
        surface: WINHEAP_RUNNERS[surface](inputs, tmp_path / f"scudo_{surface}", method)
        for surface in SURFACES})
    expected = (explicit_method_record("scudo") if method else
                auto_method_record(detect_pipeline_method(inputs["dumps"])))
    assert expected["method_reason_code"] == ("method.requested" if method else "method.scudo")
    assert result["method_record"] == expected
    assert result["verdict"] == "RECOVERED" and result["exit_code"] == 0
    assert result["keys_found"] == 1 and len(result["hit_offsets"]) == 1
    (offset,) = result["hit_offsets"]
    assert any(start <= offset < start + length for start, length in result["regions"])
    assert result["plugin_sha256"] is None and result["escalation_floor"] is None


# ----------------------------------------------------------------------------- heap-block refusals
#
# ``method=windows_heap`` (and ``scudo``) has no positional
# consensus: an EXPLICIT escalation or plugin request is refused with ONE code
# and message on every surface (``app.heap_block_options``), while leaving them
# unset silently resolves both to off.

def _refusal(exc: Any) -> Dict[str, Any]:
    return {"code": exc.code, "message": exc.message, "category": exc.category.name}


def _winheap_refusal_library(inputs, out_dir: Path, request: str,
                             method: str = "windows_heap") -> Dict[str, Any]:
    from memdiver.app.tools_pipeline_run import pipeline_run
    from memdiver.core.service_errors import CapabilityError

    with pytest.raises(CapabilityError) as exc_info:
        pipeline_run(dump_paths=inputs["dumps"], output_dir=str(out_dir),
                     oracle_path=inputs["oracle"], method=method, **_KW_REQUEST[request])
    return _refusal(exc_info.value)


#: The library / MCP spelling of an explicit request; ``anchor`` is a plugin request
#: with a template a heap method's own emitter (Scudo) does not honour.
_KW_REQUEST = {"escalate": {"escalate": True}, "emit": {"emit": True},
               "anchor": {"emit": True, "emit_template": "anchor"}}
#: The CLI spelling of the same requests.
_CLI_REQUEST = {"escalate": ["--escalate"], "emit": ["--emit"],
                "anchor": ["--emit", "--template", "anchor"]}


def _winheap_refusal_cli(inputs, out_dir: Path, request: str,
                         method: str = "windows_heap") -> Dict[str, Any]:
    from memdiver.cli import _build_parser, _cmd_pipeline
    from memdiver.cli._shared import to_cli_exit
    from memdiver.core.service_errors import CapabilityError

    argv = ["pipeline", "run", *inputs["dumps"], "--output-dir", str(out_dir),
            "--oracle", inputs["oracle"], "--method", method, *_CLI_REQUEST[request]]
    with pytest.raises(CapabilityError) as exc_info:
        _cmd_pipeline(_build_parser().parse_args(argv))
    # What ``memdiver`` prints for it (the CLI backstop in ``cli.main``).
    stderr = io.StringIO()
    assert to_cli_exit(exc_info.value, stream=stderr) != 0
    assert exc_info.value.message in stderr.getvalue()
    return _refusal(exc_info.value)


def _winheap_refusal_mcp(inputs, out_dir: Path, request: str,
                         method: str = "windows_heap") -> Dict[str, Any]:
    pytest.importorskip("mcp")
    from memdiver.mcp_server.server import create_server

    # The registered tool presents the refusal as its JSON error body.
    tool = {t.name: t for t in create_server()._tool_manager.list_tools()}["pipeline_run"]
    body = json.loads(tool.fn(dump_paths=inputs["dumps"], output_dir=str(out_dir),
                              oracle_path=inputs["oracle"], method=method,
                              **_KW_REQUEST[request]))
    return {"code": body["code"], "message": body["error"], "category": body["category"]}


def _rest_refusal(inputs, extra: Dict[str, Any]) -> Dict[str, Any]:
    from fastapi.testclient import TestClient

    from memdiver.api.main import create_app

    with TestClient(create_app()) as client:
        r = client.post("/api/oracles/upload", files={
            "file": ("oracle.py", inputs["source"].encode(), "text/x-python")})
        assert r.status_code == 200, r.text
        oracle_id, sha = r.json()["id"], r.json()["sha256"]
        assert client.post(f"/api/oracles/{oracle_id}/arm",
                           json={"sha256": sha}).status_code == 200
        r = client.post("/api/pipeline/run", json={
            "source_paths": inputs["dumps"], "oracle_id": oracle_id, **extra})
        assert r.status_code == 400, r.text
        body = r.json()
        return {"code": body["code"], "message": body["error"], "category": body["category"]}


#: The REST spelling of an explicit request (the web UI's emit block is an object).
_REST_REQUEST = {"escalate": {"escalate": True}, "emit": {"emit": {}},
                 "anchor": {"emit": {"template": "anchor"}}}


def _winheap_refusal_rest(inputs, _out_dir: Path, request: str,
                          method: str = "windows_heap") -> Dict[str, Any]:
    return _rest_refusal(inputs, {method: {}, **_REST_REQUEST[request]})


WINHEAP_REFUSAL_RUNNERS: Dict[str, Callable[..., Dict[str, Any]]] = {
    "library": _winheap_refusal_library, "cli": _winheap_refusal_cli,
    "mcp": _winheap_refusal_mcp, "rest": _winheap_refusal_rest}


@pytest.mark.parametrize("request_name", ["escalate", "emit"])
def test_windows_heap_refuses_an_explicit_escalate_or_emit_identically(
    tmp_env, tmp_path, request_name,  # noqa: F811
):
    from memdiver.app import tools_pipeline_windows as tpw

    inputs = _winheap_inputs(tmp_path)
    refused = {surface: WINHEAP_REFUSAL_RUNNERS[surface](
        inputs, tmp_path / f"refused_{surface}", request_name) for surface in SURFACES}
    reference = _assert_identical(refused)
    for surface in SURFACES:
        assert not (tmp_path / f"refused_{surface}").exists(), surface
    if request_name == "escalate":
        assert reference == {
            "code": tpw.UNSUPPORTED_OPTION_CODE, "category": "INVALID_INPUT",
            "message": ("the Windows heap method compares whole heap blocks and has no "
                        "positional consensus, so these options do not apply: escalate")}
    else:
        assert reference == {"code": tpw.PLUGIN_UNSUPPORTED_CODE, "category": "INVALID_INPUT",
                             "message": tpw.PLUGIN_UNSUPPORTED_MESSAGE}


@pytest.mark.parametrize("request_name", ["escalate", "anchor"])
def test_scudo_refuses_an_explicit_escalate_or_anchor_plugin_identically(
    tmp_env, tmp_path, request_name,  # noqa: F811
):
    """Scudo is a pipeline method on every surface: its refusal is the shared one.

    Scudo has its own plugin (``scudo_block``, template ``auto``): a plain plugin
    request runs it, the variance-anchor template is refused alike everywhere."""
    from memdiver.app import tools_pipeline_android as tpa
    from memdiver.app.heap_block_options import refuse_heap_block_options
    from memdiver.core.service_errors import CapabilityError

    with pytest.raises(CapabilityError) as exc_info:
        refuse_heap_block_options("scudo", plugin=request_name == "anchor",
                                  options=[request_name] if request_name == "escalate" else [],
                                  template="anchor" if request_name == "anchor" else None)
    shared = _refusal(exc_info.value)
    inputs = _scudo_inputs(tmp_path)
    refused = {surface: WINHEAP_REFUSAL_RUNNERS[surface](
        inputs, tmp_path / f"refused_{surface}", request_name, "scudo") for surface in SURFACES}
    assert _assert_identical(refused) == shared
    for surface in SURFACES:
        assert not (tmp_path / f"refused_{surface}").exists(), surface
    assert shared["code"] == (tpa.UNSUPPORTED_OPTION_CODE if request_name == "escalate"
                              else tpa.PLUGIN_UNSUPPORTED_CODE)


def test_windows_heap_unset_escalate_and_emit_resolve_to_off(
    tmp_env, tmp_path, monkeypatch,  # noqa: F811
):
    """Unset on every surface: the run succeeds without escalation or a plugin."""
    from memdiver.app import tools_pipeline_run

    runner_params: Dict[str, Dict[str, Any]] = {}
    real_run = tools_pipeline_run._run

    def recording_run(params, ctx):
        runner_params[Path(params["artifact_dir"]).name] = dict(params)
        return real_run(params, ctx)

    monkeypatch.setattr(tools_pipeline_run, "_run", recording_run)
    inputs = _winheap_inputs(tmp_path)
    result = _assert_identical({
        surface: WINHEAP_RUNNERS[surface](inputs, tmp_path / f"unset_{surface}")
        for surface in SURFACES})
    assert result["verdict"] == "RECOVERED"
    assert result["plugin_sha256"] is None and result["escalation_floor"] is None
    # The library / CLI / MCP all reach the shared runner with both resolved off
    # (REST asserts the same on its artifacts in ``_winheap_rest``).
    assert set(runner_params) == {f"unset_{s}" for s in ("library", "cli", "mcp")}
    for params in runner_params.values():
        assert params["escalate"] is False and "emit" not in params


# ----------------------------------------------------------------------------- memory-proof oracle
#
# The stock ``derived-state`` format oracle proves an AES key from the memory it
# was found in. Before the sweep gave it that memory, every surface reported 0
# keys; now library / CLI / MCP / REST must all prove the live key -- one answer.

MEMORY_KEY_SIZE = 16
MEMORY_KEY_OFFSET = 0x3000
MEMORY_DUMP_SIZE = 0x10000


def _memory_key(index: int) -> bytes:
    return hashlib.sha256(f"memdiver-memory-oracle-{index}".encode()).digest()[:MEMORY_KEY_SIZE]


def _memory_inputs(root: Path) -> Dict[str, Any]:
    """Four dumps, one static background, a fresh AES key + its live schedule in each."""
    import random

    from memdiver.vol3plugins.linux.secrets import aes

    background = random.Random(11).randbytes(MEMORY_DUMP_SIZE)
    dumps: List[str] = []
    for index in range(NUM_DUMPS):
        data = bytearray(background)
        schedule = aes.expand_key(_memory_key(index))
        data[MEMORY_KEY_OFFSET:MEMORY_KEY_OFFSET + len(schedule)] = schedule
        path = root / "dumps" / f"dump_{index}.bin"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(bytes(data))
        dumps.append(str(path))
    return {"dumps": dumps}


def _memory_observed(observed: Dict[str, Any], out: Dict[str, Any]) -> Dict[str, Any]:
    context = dict(out.get("memory_context") or {})
    context.pop("screen_s", None)
    context.pop("verify_s", None)
    if "screen_fallback" in context:  # its wall-clock is not an answer
        context["screen_fallback"] = {k: v for k, v in context["screen_fallback"].items()
                                      if k != "seconds"}
    copies = [(int(h["offset"]), h.get("encoding"), h.get("same_key_as"))
              for h in out.get("hits") or [] if h.get("encoding")]
    return {**observed, "memory_context": context, "key_copies": copies}


def _memory_from_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    hits = json.loads((Path(payload["output_dir"]) / "brute_force" / "hits.json").read_text())
    return _memory_observed(_from_payload(payload), hits)


#: The stock-oracle run of :func:`_memory_inputs`; the screen-fallback and
#: swapped-copy runs below vary it.
AES_MEMORY_SPEC: Dict[str, Any] = {"kind": "derived-state", "params": {"chain": "aes"},
                                   "key_size": MEMORY_KEY_SIZE, "expected_keys": None}


def _memory_library(inputs, out_dir: Path, spec=AES_MEMORY_SPEC) -> Dict[str, Any]:
    from memdiver.app.tools_pipeline_run import pipeline_run

    return _memory_from_payload(pipeline_run(
        dump_paths=inputs["dumps"], output_dir=str(out_dir), oracle_kind=spec["kind"],
        oracle_params=spec["params"], key_sizes=[spec["key_size"]], escalate=False,
        expected_keys=spec["expected_keys"]))


def _memory_cli(inputs, out_dir: Path, spec=AES_MEMORY_SPEC) -> Dict[str, Any]:
    from memdiver.cli import _build_parser, _cmd_pipeline

    out_file = out_dir.parent / f"{out_dir.name}.json"
    argv = ["pipeline", "run", *inputs["dumps"], "--output-dir", str(out_dir),
            "--oracle-kind", spec["kind"],
            *[f"--oracle-param={k}={v}" for k, v in spec["params"].items()],
            "--key-sizes", str(spec["key_size"]), "--no-escalate", "-o", str(out_file)]
    if spec["expected_keys"] is not None:
        argv += ["--expected-keys", str(spec["expected_keys"])]
    with contextlib.redirect_stderr(io.StringIO()):
        code = _cmd_pipeline(_build_parser().parse_args(argv))
    payload = json.loads(out_file.read_text())
    assert code == payload["exit_code"]
    return _memory_from_payload(payload)


def _memory_mcp(inputs, out_dir: Path, spec=AES_MEMORY_SPEC) -> Dict[str, Any]:
    pytest.importorskip("mcp")
    from memdiver.mcp_server.server import create_server

    tool = {t.name: t for t in create_server()._tool_manager.list_tools()}["pipeline_run"]
    return _memory_from_payload(json.loads(tool.fn(
        dump_paths=inputs["dumps"], output_dir=str(out_dir), oracle_kind=spec["kind"],
        oracle_params=spec["params"], key_sizes=[spec["key_size"]], escalate=False,
        expected_keys=spec["expected_keys"])))


def _memory_rest(inputs, _out_dir: Path, spec=AES_MEMORY_SPEC) -> Dict[str, Any]:
    from fastapi.testclient import TestClient

    from memdiver.api.main import create_app

    with TestClient(create_app()) as client:
        r = client.post(f"/api/oracles/formats/{spec['kind']}", json={"params": spec["params"]})
        assert r.status_code == 200, r.text
        oracle_id, sha = r.json()["id"], r.json()["sha256"]
        r = client.post(f"/api/oracles/{oracle_id}/arm", json={"sha256": sha})
        assert r.status_code == 200, r.text
        r = client.post("/api/pipeline/run", json={
            "source_paths": inputs["dumps"], "oracle_id": oracle_id,
            "brute_force": {"key_sizes": [spec["key_size"]]}, "escalate": False, "emit": {},
            **({"expected_keys": spec["expected_keys"]}
               if spec["expected_keys"] is not None else {})})
        assert r.status_code == 200, r.text
        task_id = r.json()["task_id"]
        record = _wait_terminal(client, task_id, timeout=120.0)
        assert record["status"] == "succeeded", record

        def artifact(name: str) -> bytes:
            resp = client.get(f"/api/pipeline/runs/{task_id}/artifacts/{name}")
            assert resp.status_code == 200, (name, resp.text)
            return resp.content

        names = {a["name"] for a in record["artifacts"]}
        summary = record.get("run_summary") or {}
        hits = json.loads(artifact("hits"))
        plugin = artifact("vol3_plugin") if "vol3_plugin" in names else None
        return _memory_observed(_observed(
            verdict=summary.get("run_verdict") or {}, hits=hits.get("hits", []),
            candidates=json.loads(artifact("candidates")),
            escalation=summary.get("escalation"),
            plugin_sha=hashlib.sha256(plugin).hexdigest() if plugin else None), hits)


MEMORY_RUNNERS: Dict[str, Callable[..., Dict[str, Any]]] = {
    "library": _memory_library, "cli": _memory_cli, "mcp": _memory_mcp,
    "rest": _memory_rest}


def test_every_surface_proves_a_key_with_the_stock_memory_oracle(tmp_env, tmp_path):  # noqa: F811
    """``derived-state`` (no sample, no BYO wrapper): the sweep binds the reference
    memory, so every surface proves the reference's live key, with one memory record."""
    inputs = _memory_inputs(tmp_path)
    result = _assert_identical({
        surface: MEMORY_RUNNERS[surface](inputs, tmp_path / f"memory_{surface}")
        for surface in SURFACES})
    assert result["verdict"] == "RECOVERED" and result["exit_code"] == 0
    assert result["keys_found"] == 1 and result["hit_offsets"] == [MEMORY_KEY_OFFSET]
    context = result["memory_context"]
    assert context["oracle"] == "derived-state" and context["proven"] == 1
    assert context["memory_bytes"] == MEMORY_DUMP_SIZE
    assert set(context["screens"]) == {"aes-schedule"}


# ----------------------------------------------------------------------------- screen fallback
# A chacha20-poly1305 key whose cipher state was wiped (no ``expand 32-byte k``
# before its halves) is dropped by the ``chacha-sigma-state`` screen, but a
# packet it sealed is resident: only the unscreened fallback proves it, and
# every surface must report that fallback identically.

CHACHA_KEY_SIZE = 64
#: The reduce keeps the whole synthetic dump (one static background), and the
#: fallback re-tests in sweep order within its default budget
#: (``DEFAULT_SCREEN_FALLBACK_BUDGET`` oracle calls): the key sits in its first windows.
CHACHA_KEY_OFFSET = 4
CHACHA_PACKET_OFFSET = 0xA000
CHACHA_MEMORY_SPEC: Dict[str, Any] = {"kind": "packet-residue", "params": {"protocol": "ssh"},
                                      "key_size": CHACHA_KEY_SIZE, "expected_keys": None}


def _chacha_key(index: int) -> bytes:
    return hashlib.sha512(f"memdiver-chacha-{index}".encode()).digest()


def _wiped_chacha_inputs(root: Path) -> Dict[str, Any]:
    """Four dumps: a fresh chacha key (no sigma state) and a wire packet it sealed."""
    import random

    pytest.importorskip("cryptography")
    from tests import _ssh_chacha_fixtures as F

    background = random.Random(13).randbytes(MEMORY_DUMP_SIZE)
    dumps: List[str] = []
    for index in range(NUM_DUMPS):
        data = bytearray(background)
        key = _chacha_key(index)
        data[CHACHA_KEY_OFFSET:CHACHA_KEY_OFFSET + CHACHA_KEY_SIZE] = key
        packet = F.wire(key)
        data[CHACHA_PACKET_OFFSET:CHACHA_PACKET_OFFSET + len(packet)] = packet
        path = root / "dumps" / f"chacha_{index}.bin"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(bytes(data))
        dumps.append(str(path))
    return {"dumps": dumps}


def test_every_surface_finds_a_wiped_sigma_key_by_the_screen_fallback(
        tmp_env, tmp_path):  # noqa: F811
    inputs = _wiped_chacha_inputs(tmp_path)
    result = _assert_identical({
        surface: MEMORY_RUNNERS[surface](inputs, tmp_path / f"chacha_{surface}",
                                         CHACHA_MEMORY_SPEC)
        for surface in SURFACES})
    assert result["keys_found"] == 1 and result["hit_offsets"] == [CHACHA_KEY_OFFSET]
    fallback = result["memory_context"]["screen_fallback"]
    assert fallback["ran"] is True and fallback["reason"] == "no_key"
    assert fallback["keys_added"] == 1 and fallback["candidates"] > 0


# ----------------------------------------------------------------------------- swapped copy
# An AES key kept naturally AND as a word-swapped schedule (libtomcrypt rk[])
# proves two windows: two hit rows (the copy marked) but ONE key everywhere.

SWAPPED_SCHEDULE_OFFSET = 0x8000


def _swapped_aes_inputs(root: Path) -> Dict[str, Any]:
    import random

    from memdiver.vol3plugins.linux.secrets import aes

    background = random.Random(17).randbytes(MEMORY_DUMP_SIZE)
    dumps: List[str] = []
    for index in range(NUM_DUMPS):
        data = bytearray(background)
        key = _memory_key(index)
        data[MEMORY_KEY_OFFSET:MEMORY_KEY_OFFSET + MEMORY_KEY_SIZE] = key
        swapped = aes.swap_words(aes.expand_key(key))
        data[SWAPPED_SCHEDULE_OFFSET:SWAPPED_SCHEDULE_OFFSET + len(swapped)] = swapped
        path = root / "dumps" / f"swapped_{index}.bin"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(bytes(data))
        dumps.append(str(path))
    return {"dumps": dumps}


def test_every_surface_counts_a_swapped_aes_copy_as_the_same_key(
        tmp_env, tmp_path):  # noqa: F811
    inputs = _swapped_aes_inputs(tmp_path)
    spec = {**AES_MEMORY_SPEC, "expected_keys": 1}
    result = _assert_identical({
        surface: MEMORY_RUNNERS[surface](inputs, tmp_path / f"swapped_{surface}", spec)
        for surface in SURFACES})
    assert result["keys_found"] == 1 and result["keys_short"] is False
    assert result["hit_offsets"] == [MEMORY_KEY_OFFSET, SWAPPED_SCHEDULE_OFFSET]
    assert result["key_copies"] == [(SWAPPED_SCHEDULE_OFFSET, "swapped", MEMORY_KEY_OFFSET)]


# ----------------------------------------------------------------------------- heap policy
#
# Four planted glibc-heap ``.msl`` dumps (``tests.test_candidate_pipeline_heap``):
# N=4 resolves the floor to 0, so an unset heap_policy becomes ``user_data``
# (``app.pipeline.heap_policy_auto``). Every surface must report the same
# effective policy, its source and the user_data fallback.

#: name -> (planted span the oracle accepts, heap_policy, min_variance)
HEAP_SCENARIOS: Dict[str, Dict[str, Any]] = {
    "auto": {"span": "key", "heap_policy": None, "min_variance": None},
    # The top chunk is no user data: user_data drops it, the fallback finds it.
    "fallback": {"span": "wild", "heap_policy": None, "min_variance": None},
    "explicit": {"span": "key", "heap_policy": "annotate", "min_variance": None},
    "floor": {"span": "key", "heap_policy": None, "min_variance": 1.0},
}

_FALLBACK_FIELDS = ("eligible", "ran", "reason", "regions", "bytes", "candidates",
                    "budget", "truncated", "hits", "keys_added")


def _heap_inputs(root: Path, span: str) -> Dict[str, Any]:
    import random

    from tests.test_candidate_pipeline_heap import _spans, write_corpus

    dumps, heap = write_corpus(root / "dumps")
    _va, length = _spans(heap)[span]
    key = random.Random(span).randbytes(length)[:32]
    source = (f"K = bytes.fromhex({key.hex()!r})\n"
              "def verify(candidate):\n    return candidate == K\n")
    oracle = root / "oracle.py"
    oracle.write_text(source)
    os.chmod(oracle, 0o600)
    return {"dumps": dumps, "oracle": str(oracle), "source": source}


def _heap_observed(fields: Dict[str, Any], hits: List[Dict[str, Any]],
                   verdict: Dict[str, Any]) -> Dict[str, Any]:
    fallback = fields.get("heap_fallback") or {}
    return {"effective": fields.get("heap_policy_effective"),
            "source": fields.get("heap_policy_source"),
            "fallback": {k: fallback.get(k) for k in _FALLBACK_FIELDS},
            "hits": sorted((int(h["offset"]), h.get("source")) for h in hits),
            "verdict": verdict.get("verdict"), "keys_found": verdict.get("keys_found")}


def _heap_reduce(scenario) -> Optional[Dict[str, Any]]:
    reduce = {k: scenario[k] for k in ("heap_policy", "min_variance") if scenario[k] is not None}
    return reduce or None


def _heap_from_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    return _heap_observed(payload, payload["hits"], payload)


def _heap_library(inputs, out_dir: Path, scenario) -> Dict[str, Any]:
    from memdiver.app.tools_pipeline_run import pipeline_run

    return _heap_from_payload(pipeline_run(
        dump_paths=inputs["dumps"], output_dir=str(out_dir), oracle_path=inputs["oracle"],
        reduce_kwargs=_heap_reduce(scenario)))


def _heap_cli(inputs, out_dir: Path, scenario) -> Dict[str, Any]:
    from memdiver.cli import _build_parser, _cmd_pipeline

    out_file = out_dir.parent / f"{out_dir.name}.json"
    argv = ["pipeline", "run", *inputs["dumps"], "--output-dir", str(out_dir),
            "--oracle", inputs["oracle"], "-o", str(out_file)]
    if scenario["heap_policy"] is not None:
        argv += ["--heap-policy", scenario["heap_policy"]]
    if scenario["min_variance"] is not None:
        argv += ["--min-variance", str(scenario["min_variance"])]
    with contextlib.redirect_stderr(io.StringIO()):
        _cmd_pipeline(_build_parser().parse_args(argv))
    return _heap_from_payload(json.loads(out_file.read_text()))


def _heap_mcp(inputs, out_dir: Path, scenario) -> Dict[str, Any]:
    pytest.importorskip("mcp")
    from memdiver.mcp_server.server import create_server

    tool = {t.name: t for t in create_server()._tool_manager.list_tools()}["pipeline_run"]
    kwargs: Dict[str, Any] = {"dump_paths": inputs["dumps"], "output_dir": str(out_dir),
                              "oracle_path": inputs["oracle"]}
    if _heap_reduce(scenario):
        kwargs["reduce_kwargs"] = _heap_reduce(scenario)
    return _heap_from_payload(json.loads(tool.fn(**kwargs)))


def _heap_rest(inputs, _out_dir: Path, scenario) -> Dict[str, Any]:
    from fastapi.testclient import TestClient

    from memdiver.api.main import create_app

    with TestClient(create_app()) as client:
        r = client.post("/api/oracles/upload", files={
            "file": ("oracle.py", inputs["source"].encode(), "text/x-python")})
        assert r.status_code == 200, r.text
        oracle_id, sha = r.json()["id"], r.json()["sha256"]
        assert client.post(f"/api/oracles/{oracle_id}/arm",
                           json={"sha256": sha}).status_code == 200
        body: Dict[str, Any] = {"source_paths": inputs["dumps"], "oracle_id": oracle_id,
                                "emit": {}}
        if _heap_reduce(scenario):
            body["reduce"] = _heap_reduce(scenario)
        r = client.post("/api/pipeline/run", json=body)
        assert r.status_code == 200, r.text
        task_id = r.json()["task_id"]
        record = _wait_terminal(client, task_id, timeout=120.0)
        assert record["status"] == "succeeded", record
        assert "key_hex" not in json.dumps(record)
        names = {a["name"] for a in record["artifacts"]}
        hits_name = "escalate_hits" if "escalate_hits" in names else "hits"
        resp = client.get(f"/api/pipeline/runs/{task_id}/artifacts/{hits_name}")
        assert resp.status_code == 200, resp.text
        summary = record.get("run_summary") or {}
        return _heap_observed(summary, resp.json().get("hits", []),
                              summary.get("run_verdict") or {})


HEAP_RUNNERS: Dict[str, Callable[..., Dict[str, Any]]] = {
    "library": _heap_library, "cli": _heap_cli, "mcp": _heap_mcp, "rest": _heap_rest}


@pytest.mark.parametrize("name", list(HEAP_SCENARIOS))
def test_every_surface_reports_the_same_heap_policy(tmp_env, tmp_path, name):  # noqa: F811
    from memdiver.heap import analyze as heap_analyze

    heap_analyze.clear_heap_cache()
    scenario = HEAP_SCENARIOS[name]
    inputs = _heap_inputs(tmp_path, scenario["span"])
    result = _assert_identical({
        surface: HEAP_RUNNERS[surface](inputs, tmp_path / f"heap_{surface}", scenario)
        for surface in SURFACES})
    assert result["verdict"] == "RECOVERED" and result["keys_found"] == 1
    expected = {"auto": ("user_data", "auto_floor0"), "fallback": ("user_data", "auto_floor0"),
                "explicit": ("annotate", "explicit"), "floor": ("annotate", "default")}[name]
    assert (result["effective"], result["source"]) == expected
    fallback = result["fallback"]
    assert fallback["eligible"] is (expected[1] == "auto_floor0")
    if name == "fallback":
        assert fallback["ran"] is True and fallback["reason"] == "no_key"
        assert fallback["keys_added"] == 1 and fallback["candidates"] > 0
        assert [source for _offset, source in result["hits"]] == ["heap_fallback"]
    else:
        assert fallback["ran"] is False
        assert [source for _offset, source in result["hits"]] == [None]


# ----------------------------------------------------------------------------- method record
#
# ``method`` unset is ``auto`` on every surface (``app.pipeline_method``): the
# library / CLI / MCP payload and the REST run summary must carry the SAME
# ``method_effective`` / ``method_source`` / ``method_reason``, whether auto
# picked the method from the dumps or the caller named it.

def _method_fields(source: Dict[str, Any]) -> Dict[str, Any]:
    from memdiver.app.pipeline_method import METHOD_FIELDS

    return {k: source.get(k) for k in METHOD_FIELDS}


def _method_from_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    # The payload's top-level record is the summary's: one record, not two.
    assert _method_fields(payload) == _method_fields(payload["summary"])
    return {**_method_fields(payload), "verdict": payload.get("verdict")}


def _method_library(inputs, out_dir: Path, method: Optional[str]) -> Dict[str, Any]:
    from memdiver.app.tools_pipeline_run import pipeline_run

    kwargs = {} if method is None else {"method": method}
    return _method_from_payload(pipeline_run(
        dump_paths=inputs["dumps"], output_dir=str(out_dir), oracle_path=inputs["oracle"],
        **kwargs))


def _method_cli(inputs, out_dir: Path, method: Optional[str]) -> Dict[str, Any]:
    from memdiver.cli import _build_parser, _cmd_pipeline

    out_file = out_dir.parent / f"{out_dir.name}.json"
    argv = ["pipeline", "run", *inputs["dumps"], "--output-dir", str(out_dir),
            "--oracle", inputs["oracle"], "-o", str(out_file)]
    if method is not None:
        argv += ["--method", method]
    stderr = io.StringIO()
    with contextlib.redirect_stderr(stderr):
        _cmd_pipeline(_build_parser().parse_args(argv))
    payload = json.loads(out_file.read_text())
    assert (f"method={payload['method_effective']} ({payload['method_source']})"
            in stderr.getvalue())
    return _method_from_payload(payload)


def _method_mcp(inputs, out_dir: Path, method: Optional[str]) -> Dict[str, Any]:
    pytest.importorskip("mcp")
    from memdiver.mcp_server.server import create_server

    tool = {t.name: t for t in create_server()._tool_manager.list_tools()}["pipeline_run"]
    kwargs = {} if method is None else {"method": method}
    return _method_from_payload(json.loads(tool.fn(
        dump_paths=inputs["dumps"], output_dir=str(out_dir), oracle_path=inputs["oracle"],
        **kwargs)))


def _method_rest(inputs, _out_dir: Path, method: Optional[str]) -> Dict[str, Any]:
    from fastapi.testclient import TestClient

    from memdiver.api.main import create_app
    from memdiver.app.pipeline_method import METHOD_POSITIONAL

    with TestClient(create_app()) as client:
        r = client.post("/api/oracles/upload", files={
            "file": ("oracle.py", inputs["source"].encode(), "text/x-python")})
        assert r.status_code == 200, r.text
        oracle_id, sha = r.json()["id"], r.json()["sha256"]
        assert client.post(f"/api/oracles/{oracle_id}/arm",
                           json={"sha256": sha}).status_code == 200
        body: Dict[str, Any] = {"source_paths": inputs["dumps"], "oracle_id": oracle_id}
        if method is not None:
            body["method"] = method
        if method == METHOD_POSITIONAL:
            body["emit"] = {}  # the library's default plugin, as the web UI sends it
        r = client.post("/api/pipeline/run", json=body)
        assert r.status_code == 200, r.text
        record = _wait_terminal(client, r.json()["task_id"], timeout=120.0)
        assert record["status"] == "succeeded", record
        summary = record.get("run_summary") or {}
        return {**_method_fields(summary),
                "verdict": (summary.get("run_verdict") or {}).get("verdict")}


METHOD_RUNNERS: Dict[str, Callable[..., Dict[str, Any]]] = {
    "library": _method_library, "cli": _method_cli, "mcp": _method_mcp,
    "rest": _method_rest}


def test_every_surface_records_the_same_auto_method_on_windows_dumps(
    tmp_env, tmp_path,  # noqa: F811
):
    from memdiver.app.pipeline_method import auto_method_record, detect_pipeline_method

    inputs = _winheap_inputs(tmp_path)
    result = _assert_identical({
        surface: METHOD_RUNNERS[surface](inputs, tmp_path / f"auto_{surface}", None)
        for surface in SURFACES})
    record = auto_method_record(detect_pipeline_method(inputs["dumps"]))
    assert record["method_reason_code"] == "method.windows_heap"
    assert record["method_reason_params"] == {"heap_kinds": ["segment_heap"]}
    assert result == {**record, "verdict": "RECOVERED"}


def test_every_surface_records_the_same_explicit_positional_method(
    tmp_env, tmp_path,  # noqa: F811
):
    inputs = _write_inputs(tmp_path, _oracle_for(KEY_A, KEY_B, KEY_C))
    result = _assert_identical({
        surface: METHOD_RUNNERS[surface](inputs, tmp_path / f"positional_{surface}",
                                         "positional")
        for surface in SURFACES})
    assert result == {"method_effective": "positional", "method_source": "explicit",
                      "method_reason": "requested", "method_reason_code": "method.requested",
                      "method_reason_params": {}, "verdict": "RECOVERED"}


def test_every_surface_suggests_what_auto_detects(tmp_env, tmp_path):  # noqa: F811
    from fastapi.testclient import TestClient

    from memdiver.api.main import create_app
    from memdiver.app.pipeline_method import detect_pipeline_method
    from memdiver.cli import _build_parser, _cmd_pipeline

    pytest.importorskip("mcp")
    from memdiver.mcp_server.server import create_server

    tool = {t.name: t for t in create_server()._tool_manager.list_tools()}[
        "suggest_pipeline_method"]
    cohorts = {"windows": _winheap_inputs(tmp_path / "win")["dumps"],
               "raw": _write_inputs(tmp_path / "raw", ORACLE_ALWAYS)["dumps"]}
    with TestClient(create_app()) as client:
        for name, dumps in cohorts.items():
            detected = detect_pipeline_method(dumps)
            out_file = tmp_path / f"suggest_{name}.json"
            with contextlib.redirect_stderr(io.StringIO()):
                assert _cmd_pipeline(_build_parser().parse_args(
                    ["pipeline", "suggest-method", *dumps, "-o", str(out_file)])) == 0
            r = client.post("/api/pipeline/method-suggestion", json={"dump_paths": dumps})
            assert r.status_code == 200, r.text
            surfaces = {"cli": json.loads(out_file.read_text()),
                        "mcp": json.loads(tool.fn(dump_paths=dumps)), "rest": r.json()}
            for surface, payload in surfaces.items():
                assert payload == detected, (name, surface)
    assert detect_pipeline_method(cohorts["windows"])["method"] == "windows_heap"
    assert detect_pipeline_method(cohorts["raw"])["method"] == "positional"

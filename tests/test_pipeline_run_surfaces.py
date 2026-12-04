"""L2: the proven emit template and ``pipeline.run`` on its surfaces.

* ``emit_plugin`` stage, ``template="proven"``: a first-party format oracle routes one
  key per capture (the verified key + each other dump's, ``app.pipeline.emit_peers``,
  mocked here) to ``synthesize_vol3_plugin`` (mocked); any other oracle is a NAMED
  refusal in the stage result. ``auto`` (the default) falls back to the anchor plugin
  with the reason; ``anchor`` never synthesizes.
* ``pipeline_run`` (library), ``memdiver pipeline run`` (CLI) and the MCP tool
  ``pipeline_run``: kwargs, oracle resolution, the escalation verdict, exit codes.
"""

from __future__ import annotations

import base64
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List

import pytest

from memdiver.app import tools_pipeline_run as T
from memdiver.app.pipeline import emit_proven as EP
from memdiver.app.pipeline import pipeline_runner as R
from memdiver.core.service_errors import CapabilityError, ErrorCategory
from memdiver.engine.resources.builtin_oracle import BUILTIN_ORACLE_PATH

KEY_HEX = bytes(range(32)).hex()
SAMPLE = b"MDX25519PUB1" + bytes(32)
FORMAT_CONFIG = {"resource_type": "format:x25519-pubkey",
                 "sample_b64": base64.b64encode(SAMPLE).decode("ascii"),
                 "params": {"public_key": "00" * 32}}


@dataclass
class _Ctx:
    cancel: bool = False
    events: List[Dict[str, Any]] = field(default_factory=list)
    task_id: str = "t"

    def emit(self, event_type: str, **fields: Any) -> None:
        self.events.append({"type": event_type, **fields})

    def is_cancelled(self) -> bool:
        return self.cancel

    def stage_end(self) -> Dict[str, Any]:
        return [e for e in self.events if e["type"] == "stage_end"][-1]


@pytest.fixture
def hits_path(tmp_path):
    path = tmp_path / "hits.json"
    path.write_text(json.dumps({"hits": [{"offset": 0, "length": 32, "key_hex": "aa" * 32},
                                         {"offset": 64, "length": 32, "key_hex": KEY_HEX}]}))
    return path


@pytest.fixture
def synth(monkeypatch, tmp_path):
    """``synthesize_vol3_plugin`` replaced: records kwargs, writes a fake emission dir."""
    calls: List[Dict[str, Any]] = []

    def fake(**kwargs):
        calls.append(kwargs)
        kwargs["on_progress"](0.5, "half way")
        temp = tmp_path / "synth_tmp"
        temp.mkdir(exist_ok=True)
        files = []
        for suffix in (".py", ".recipe.json", ".yar"):
            files.append(temp / f"{kwargs['name']}{suffix}")
            files[-1].write_text(f"# {suffix}\n")
        calls[-1]["sample_bytes"] = Path(kwargs["oracle_sample_path"][0]).read_bytes()
        return {"source": "SECRET SOURCE", "recipe": {"key_sha256": "x"}, "oracle": {},
                "self_test": None, "proven": False, "proven_hits": 1,
                "verdicts": [{"name": "d0.bin", "proven": True, "vol_command": f"vol -p {temp}"},
                             {"name": "d1.bin", "proven": False, "vol_command": "v"}],
                "export_files": [str(f) for f in files], "stored": None,
                "vol_command": f"vol -p {temp} -f d0.bin", "plugin_dir": str(temp),
                "diagnostics": [{"code": "synth.vol3_plugin.plugin_dir_is_temporary"},
                                {"code": "vol3_recipe.single_dump"}]}
    monkeypatch.setattr("memdiver.app.vol3_synth.synthesize_vol3_plugin", fake)
    return calls


@pytest.fixture(autouse=True)
def peers(monkeypatch):
    """``emit_peers.dump_keys`` replaced: d0 = the verified key, d1 = its own key proven
    by the format oracle with its own sample (``state["keys"]`` overrides)."""
    from memdiver.app.pipeline import emit_peers as P
    state: Dict[str, Any] = {"calls": [], "keys": None}

    def fake(reference_key, dump_paths, *, kind, params, samples, is_cancelled=None,
             key_material=None):
        state["calls"].append({"key": reference_key, "dumps": dump_paths, "kind": kind,
                               "params": params, "samples": samples,
                               "key_material": key_material})
        if state["keys"] is not None:
            return state["keys"]
        return [P.DumpKey(0, dump_paths[0], P.PROOF_BRUTE_FORCE, "bf", reference_key,
                          samples[0]),
                P.DumpKey(1, dump_paths[1], P.PROOF_FORMAT, "fmt", b"\x11" * 32, "/s1")]
    monkeypatch.setattr(P, "dump_keys", fake)
    return state


def _emit(hits_path, tmp_path, params, oracle_path, oracle_config, ctx=None):
    ctx = ctx or _Ctx()
    artifacts: List[Dict[str, Any]] = []
    summary: Dict[str, Any] = {}
    out = R._run_emit_plugin(
        hits_path, tmp_path / "ref.bin", params, ctx=ctx, artifact_dir=tmp_path / "art",
        artifacts=artifacts,
        proven=EP.ProvenEmitInputs(["d0.bin", "d1.bin"], oracle_path, oracle_config, summary))
    return out, ctx, artifacts, summary


# ----------------------------------------------------------------------------- emit: proven

def test_proven_template_synthesizes_with_the_hit_key(hits_path, tmp_path, synth):
    out, ctx, artifacts, summary = _emit(
        hits_path, tmp_path, {"name": "plug", "hit_index": 1, "template": "proven"},
        Path(BUILTIN_ORACLE_PATH), FORMAT_CONFIG)
    (kw,) = synth
    assert kw["key_hex"] == [KEY_HEX, "11" * 32] and kw["oracle_kind"] == "x25519-pubkey"
    assert kw["oracle_sample_path"][1] == "/s1" and "hit" not in kw
    assert kw["dump_paths"] == ["d0.bin", "d1.bin"] and kw["name"] == "plug"
    assert kw["oracle_params"] == FORMAT_CONFIG["params"] and kw["sample_bytes"] == SAMPLE
    art = tmp_path / "art" / "emit_plugin"
    assert out == art / "plug.py" and out.is_file() and not (tmp_path / "synth_tmp").exists()
    assert [a["name"] for a in artifacts] == [
        "vol3_plugin", "vol3_plugin_recipe", "vol3_yara_rule", "vol3_plugin_proof"]
    emit = summary["emit"]
    assert (emit["template"], emit["proven"], emit["proven_targets"]) == (
        "proven", False, ["d0.bin"])
    assert [k["proof"] for k in emit["keys"]] == ["brute_force", "format_oracle"]
    assert "template_requested" not in emit
    proof = json.loads((art / "plug_proof.json").read_text())
    assert "source" not in proof and str(tmp_path / "synth_tmp") not in json.dumps(proof)
    assert [d["code"] for d in proof["diagnostics"]] == ["vol3_recipe.single_dump"]
    end = ctx.stage_end()
    assert end["extra"]["template"] == "proven" and end["extra"]["plugin_path"] == str(out)
    assert {"type": "progress", "stage": "emit_plugin", "pct": 0.5, "msg": "half way"} \
        in ctx.events


@pytest.mark.parametrize("oracle_path, config", [
    (None, None),                                              # a pcap run
    ("/tmp/byo_oracle.py", {"resource_type": "format:x25519-pubkey"}),  # BYO script
    (BUILTIN_ORACLE_PATH, {"resource_type": "tls-pcap"}),      # builtin, not a format
    (BUILTIN_ORACLE_PATH, {"resource_type": "format:no-such-kind"}),
])
def test_proven_template_refuses_a_non_format_oracle(hits_path, tmp_path, synth,
                                                     oracle_path, config):
    out, ctx, artifacts, summary = _emit(
        hits_path, tmp_path, {"template": "proven"},
        Path(oracle_path) if oracle_path else None, config)
    assert out is None and not synth and not artifacts
    refusal = summary["emit"]["refusal"]
    assert refusal["code"] == EP.REFUSAL_NOT_FORMAT_ORACLE
    extra = ctx.stage_end()["extra"]
    assert extra["skipped"] is True and extra["refusal"] == refusal


def test_proven_template_reports_a_synthesis_refusal(hits_path, tmp_path, monkeypatch):
    def refuse(**kwargs):
        raise CapabilityError("context too random", category=ErrorCategory.PRECONDITION,
                              code="synth.vol3_plugin.high_entropy_context")
    monkeypatch.setattr("memdiver.app.vol3_synth.synthesize_vol3_plugin", refuse)
    out, _ctx, _arts, summary = _emit(hits_path, tmp_path, {"template": "proven"},
                                      Path(BUILTIN_ORACLE_PATH), FORMAT_CONFIG)
    refusal = summary["emit"]["refusal"]
    assert out is None and refusal["code"] == EP.REFUSAL_SYNTHESIS
    assert refusal["cause"] == "synth.vol3_plugin.high_entropy_context"


def test_proven_template_translates_cancel(hits_path, tmp_path, monkeypatch):
    from memdiver.engine.progress import Cancelled

    def cancelled(**kwargs):
        raise Cancelled()
    monkeypatch.setattr("memdiver.app.vol3_synth.synthesize_vol3_plugin", cancelled)
    with pytest.raises(R._CancelledByContext):
        _emit(hits_path, tmp_path, {"template": "proven"},
              Path(BUILTIN_ORACLE_PATH), FORMAT_CONFIG)


def test_anchor_template_never_synthesizes(hits_path, tmp_path, synth, monkeypatch):
    seen = []
    monkeypatch.setattr("memdiver.app.tools_pipeline.emit_plugin",
                        lambda **kw: seen.append(kw))
    for params in ({"name": "p", "template": "anchor"},) * 2:
        _out, _ctx, artifacts, summary = _emit(hits_path, tmp_path, params,
                                               Path(BUILTIN_ORACLE_PATH), FORMAT_CONFIG)
        assert summary == {} and artifacts[0]["name"] == "vol3_plugin"
    hooks = ("on_progress", "is_cancelled")
    assert not synth
    assert [{k: v for k, v in kw.items() if k not in hooks} for kw in seen] == [
        {k: v for k, v in seen[0].items() if k not in hooks}] * 2


def test_emit_params_template_default_and_choices():
    from pydantic import ValidationError

    from memdiver.api.routers.pipeline import EmitParams
    assert EmitParams().template == "auto"
    assert EmitParams(template="anchor").template == "anchor"
    assert EmitParams(template="proven").template == "proven"
    with pytest.raises(ValidationError):
        EmitParams(template="other")


@pytest.mark.parametrize("name", ["chatgpt_Load-Cpu", "9lives", "Größe", "a b"])
def test_emit_params_refuses_a_plugin_name_that_is_no_identifier(name):
    """A 422 at submit, not a run that fails in emit_plugin after the memory proof."""
    from pydantic import ValidationError

    from memdiver.api.routers.pipeline import EmitParams, PipelineRunRequest
    with pytest.raises(ValidationError, match="Python identifier"):
        EmitParams(name=name)
    with pytest.raises(ValidationError) as caught:
        PipelineRunRequest(source_paths=["a", "b"], emit={"name": name})
    assert ("emit", "EmitParams", "name") in [e["loc"] for e in caught.value.errors()]


def test_emit_params_trims_the_plugin_name_and_reads_blank_as_the_default():
    from memdiver.api.routers.pipeline import EmitParams
    assert EmitParams(name=" chatgpt_Load_Cpu ").name == "chatgpt_Load_Cpu"
    assert EmitParams(name="  ").name == EmitParams().name == "memdiver_plugin"


def test_a_bad_plugin_name_is_a_422_that_does_not_echo_it():
    from fastapi.testclient import TestClient

    from memdiver.api.main import create_app
    with TestClient(create_app()) as client:
        r = client.post("/api/pipeline/run", json={
            "source_paths": ["a.msl", "b.msl"], "emit": {"name": "probe-name-7f3a"}})
    assert r.status_code == 422, r.text
    assert any(e["loc"][-1] == "name" and "Python identifier" in e["msg"]
               for e in r.json()["detail"])
    assert "probe-name-7f3a" not in r.text


# ----------------------------------------------------------------------------- producer

@pytest.fixture
def dumps(tmp_path):
    paths = []
    for i in range(2):
        path = tmp_path / f"d{i}.bin"
        path.write_bytes(bytes(64))
        paths.append(str(path))
    return paths


@pytest.fixture
def runner(monkeypatch, tmp_path):
    """``run_pipeline`` replaced: records params; the summary comes from ``state``."""
    state: Dict[str, Any] = {"calls": [], "verified": 1, "escalation": None}

    def fake(params, ctx):
        state["calls"].append(params)
        ctx.emit("stage_start", stage="consensus")
        hits = tmp_path / "hits.json"
        hits.write_text(json.dumps({"verified_count": state["verified"], "hits": [
            {"offset": 8, "key_hex": "ab", "neighborhood_variance": [1.0]}]}))
        summary = {"hits_path": str(hits), "plugin_path": "/p.py"}
        if state["escalation"]:
            summary["escalation"] = state["escalation"]
        return {"artifacts": [{"name": "hits"}], "summary": summary}
    monkeypatch.setattr(R, "run_pipeline", fake)
    return state


def test_producer_builds_runner_params_for_a_format_oracle(dumps, tmp_path, runner):
    events = []
    out = T.pipeline_run(dump_paths=dumps, output_dir=str(tmp_path / "o"),
                         oracle_kind="x25519-pubkey", oracle_params={"public_key": "11" * 32},
                         emit_template="proven", key_sizes=(32, 16), stride=4,
                         nsweep_n_values=[2], on_progress=lambda e, **f: events.append(e))
    (params,) = runner["calls"]
    assert params["oracle_path"] == BUILTIN_ORACLE_PATH and params["pcap_path"] is None
    assert params["oracle_config"]["resource_type"] == "format:x25519-pubkey"
    assert params["emit"]["template"] == "proven" and params["escalate"] is True
    assert params["brute_force"]["key_sizes"] == [32, 16] and params["brute_force"]["stride"] == 4
    # The N-sweep inherits the brute force's settings and the run's reduce
    # (``app.pipeline.run_setup``); no reduce given is ``{}``, the runner's default.
    assert params["nsweep"] == {"n_values": [2], "key_sizes": [32, 16], "stride": 4,
                                "exhaustive": True, "reduce_kwargs": {}}
    assert events == ["stage_start"]
    assert (out["verdict"], out["verdict_label"], out["verdict_source"], out["exit_code"]) == (
        "RECOVERED", "Recovered", "brute_force", 0)
    assert out["hits"] == [{"offset": 8, "key_hex": "ab"}] and out["plugin_path"] == "/p.py"


@pytest.mark.parametrize("verdict, label, code", [
    ("FLOOR_WAS_TOO_HIGH", "Floor too high", 0),
    ("ABSENT", "Absent", 2),
    ("INCONCLUSIVE", "Inconclusive", 3),
])
def test_producer_reports_the_escalation_verdict(dumps, tmp_path, runner, verdict, label, code):
    runner["verified"] = 0
    runner["escalation"] = {"verdict": verdict, "inconclusive_reason": None}
    out = T.pipeline_run(dump_paths=dumps, output_dir=str(tmp_path), oracle_path="/o.py")
    assert (out["verdict"], out["verdict_label"], out["verdict_source"], out["exit_code"]) == (
        verdict, label, "escalate", code)


def test_producer_without_escalation_has_no_verdict(dumps, tmp_path, runner):
    runner["verified"] = 0
    pcap = tmp_path / "c.pcap"
    pcap.write_bytes(b"x")
    out = T.pipeline_run(dump_paths=dumps, output_dir=str(tmp_path), pcap_path=str(pcap),
                         emit=False)
    assert out["verdict"] is None and out["exit_code"] == 3 and "pcap" in out["verdict_reason"]
    assert "emit" not in runner["calls"][0]


@pytest.mark.parametrize("kwargs, category", [
    ({"oracle_path": "/o.py", "pcap_path": "/c.pcap"}, ErrorCategory.INVALID_INPUT),
    ({}, ErrorCategory.INVALID_INPUT),
    ({"oracle_path": "/o.py", "emit_template": "fancy"}, ErrorCategory.INVALID_INPUT),
    ({"oracle_kind": "no-such-format"}, ErrorCategory.INVALID_INPUT),
    ({"pcap_path": "/no/such.pcap"}, ErrorCategory.NOT_FOUND),
])
def test_producer_refuses_bad_input_before_running(dumps, tmp_path, runner, kwargs, category):
    with pytest.raises(CapabilityError) as info:
        T.pipeline_run(dump_paths=dumps, output_dir=str(tmp_path), **kwargs)
    assert info.value.category == category and not runner["calls"]


def test_producer_needs_two_existing_dumps(dumps, tmp_path, runner):
    with pytest.raises(CapabilityError, match="at least 2"):
        T.pipeline_run(dump_paths=dumps[:1], output_dir=str(tmp_path), oracle_path="/o.py")
    with pytest.raises(CapabilityError) as info:
        T.pipeline_run(dump_paths=[dumps[0], "/no/dump"], output_dir=str(tmp_path),
                       oracle_path="/o.py")
    assert info.value.category == ErrorCategory.NOT_FOUND


def test_producer_translates_cancel(dumps, tmp_path, monkeypatch):
    def cancelled(params, ctx):
        raise RuntimeError("pipeline cancelled")
    monkeypatch.setattr(R, "run_pipeline", cancelled)
    with pytest.raises(CapabilityError) as info:
        T.pipeline_run(dump_paths=dumps, output_dir=str(tmp_path), oracle_path="/o.py",
                       is_cancelled=lambda: True)
    assert info.value.code == "cancelled"


def test_producer_runs_the_real_pipeline(tmp_path):
    """Recover a test key from four dumps and emit an anchor plugin."""
    from tests.test_pipeline_runner import KEY_BYTES, _make_raw_dump
    import numpy as np

    paths = []
    for i in range(4):
        key = KEY_BYTES if i == 0 else bytes(
            np.random.default_rng(1000 + i).integers(0, 256, 32, dtype=np.uint8))
        path = tmp_path / f"dump_{i}.bin"
        path.write_bytes(_make_raw_dump(seed=0 if i == 0 else 1000 + i, key_bytes=key))
        paths.append(str(path))
    oracle = tmp_path / "oracle.py"
    oracle.write_text("KEY = bytes(range(32))\ndef verify(candidate):\n"
                      "    return candidate == KEY\n")
    os.chmod(oracle, 0o600)
    out = T.pipeline_run(
        dump_paths=paths, output_dir=str(tmp_path / "run"), oracle_path=str(oracle),
        reduce_kwargs={"min_variance": 100.0, "entropy_window": 16, "entropy_threshold": 3.5,
                       "min_region": 8, "alignment": 8, "block_size": 16}, stride=8)
    assert out["verdict_label"] == "Recovered" and out["verified_count"] == 1
    assert out["hits"][0]["key_hex"] == KEY_BYTES.hex()
    assert Path(out["plugin_path"]).is_file()
    # ``auto`` with a BYO oracle: the anchor plugin, the reason as an ``info`` fallback.
    emit = out["emit"]
    assert (emit["template"], emit["template_requested"]) == ("anchor", "auto")
    assert emit["fallback"]["code"] == EP.FALLBACK_ANCHOR
    assert emit["fallback"]["cause"] == EP.REFUSAL_NOT_FORMAT_ORACLE
    assert emit["fallback"]["severity"] == "info" and out["warnings"] == []


# ----------------------------------------------------------------------------- library / registry

def test_library_and_capability():
    from memdiver import services
    from memdiver.app.capabilities import CAPABILITIES
    assert services.pipeline_run is T.pipeline_run and "pipeline_run" in services.__all__
    cap = next(c for c in CAPABILITIES if c.name == "pipeline.run")
    assert cap.producer == "memdiver.app.tools_pipeline_run.pipeline_run"
    assert set(cap.surfaces) == {"library", "cli", "web", "mcp"}


# ----------------------------------------------------------------------------- CLI

@pytest.fixture
def producer(monkeypatch):
    calls = []
    payload = {"verdict": "ABSENT", "verdict_label": "Absent", "verdict_reason": "r",
               "verified_count": 0, "plugin_path": None, "exit_code": 2}

    def fake(**kwargs):
        calls.append(kwargs)
        return dict(payload)
    monkeypatch.setattr(T, "pipeline_run", fake)
    return calls


def test_cli_maps_argv_to_producer_kwargs(producer, dumps, tmp_path, capsys):
    from memdiver.cli import _build_parser, _cmd_pipeline
    out_file = tmp_path / "out.json"
    args = _build_parser().parse_args([
        "pipeline", "run", *dumps, "--output-dir", str(tmp_path / "o"),
        "--oracle-kind", "gocryptfs-gcm", "--oracle-sample", "/vault",
        "--oracle-param", "x=1", "--template", "proven", "--key-sizes", "32,16",
        "--stride", "4", "--min-variance", "100", "--no-escalate", "--n-values", "2,3",
        "--name", "plug", "--first-hit", "-o", str(out_file)])
    assert _cmd_pipeline(args) == 2
    (kw,) = producer
    assert kw["dump_paths"] == dumps and kw["oracle_kind"] == "gocryptfs-gcm"
    assert (kw["oracle_sample_path"], kw["oracle_params"]) == ("/vault", {"x": 1})
    # No --emit / --no-emit: "not given" (None), resolved by the producer.
    assert (kw["emit_template"], kw["plugin_name"], kw["emit"]) == ("proven", "plug", None)
    assert kw["key_sizes"] == [32, 16] and kw["reduce_kwargs"] == {"min_variance": 100.0}
    assert (kw["escalate"], kw["exhaustive"], kw["nsweep_n_values"]) == (False, False, [2, 3])
    assert json.loads(out_file.read_text())["verdict_label"] == "Absent"
    assert "Absent" in capsys.readouterr().err


def test_cli_defaults(producer, dumps, tmp_path, capsys):
    from memdiver.cli import _build_parser, _cmd_pipeline
    args = _build_parser().parse_args(["pipeline", "run", *dumps, "--output-dir", "o",
                                       "--oracle", "/o.py"])
    _cmd_pipeline(args)
    (kw,) = producer
    # Unset flags reach the producer as None ("not given"); it resolves them
    # (DEFAULT_ESCALATE / plugin on for the positional method).
    assert (kw["emit_template"], kw["escalate"], kw["emit"], kw["reduce_kwargs"]) == (
        "auto", None, None, None)
    assert kw["nsweep_n_values"] is None and kw["oracle_path"] == "/o.py"


def test_cli_group_without_action_is_usage(capsys):
    from memdiver.cli import _build_parser, _cmd_pipeline
    assert _cmd_pipeline(_build_parser().parse_args(["pipeline"])) == 1


# ----------------------------------------------------------------------------- MCP

def _tool():
    pytest.importorskip("mcp")
    from memdiver.mcp_server.server import create_server
    server = create_server()
    return server, {t.name: t for t in server._tool_manager.list_tools()}["pipeline_run"]


def test_mcp_tool_is_registered_write_once_and_calls_the_producer(producer):
    from memdiver.mcp_server.tool_policy import classify_tools, gate_access
    server, tool = _tool()
    out = json.loads(tool.fn(dump_paths=["a", "b"], output_dir="/o", oracle_kind="luks",
                             emit_template="proven"))
    (kw,) = producer
    assert out["verdict_label"] == "Absent"
    assert kw["dump_paths"] == ["a", "b"] and kw["oracle_kind"] == "luks"
    assert kw["emit_template"] == "proven" and kw["key_sizes"] == (32,)
    cls = classify_tools(server)["pipeline_run"]
    assert cls.access == "write" and gate_access(cls) == "write_once"

"""``analysis.discover`` on its four surfaces (plan J4), with a mocked producer.

CLI ``memdiver vol3 discover`` (argv -> producer kwargs, exit code), REST ``POST
/api/vol3/discover`` (a job: kwargs, remote guards, progress, cancel), the job runner, and
the MCP tool ``vol3_discover`` (registered, WRITE, forwards to the producer).
"""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from memdiver.app import tools_discover as T
from memdiver.core.service_result import ServiceResult

PAYLOAD = {"verdict": "recovered", "verdict_reason": "ok", "key_slots": [{"rank": 1}],
           "members": [{"pid": 1, "proven": [{"key_id": "ab"}]}], "synthesis": None}


@pytest.fixture
def producer(monkeypatch):
    calls = []

    def fake(**kwargs):
        calls.append(kwargs)
        if kwargs.get("on_progress"):
            kwargs["on_progress"](0.5, "half way")
        return ServiceResult.ok(dict(PAYLOAD))
    monkeypatch.setattr(T, "discover_keys_result", fake)
    return calls


# ----------------------------------------------------------------------------- library / registry

def test_library_and_capability():
    from memdiver import services
    from memdiver.app.capabilities import CAPABILITIES
    assert services.discover_keys_result is T.discover_keys_result
    assert "discover_keys_result" in services.__all__
    cap = next(c for c in CAPABILITIES if c.name == "analysis.discover")
    assert cap.producer == "memdiver.app.tools_discover.discover_keys_result"
    assert set(cap.surfaces) == {"library", "cli", "web", "mcp"}


# ----------------------------------------------------------------------------- CLI

def _cli(argv, capsys):
    from memdiver.cli import _build_parser, _cmd_vol3
    rc = _cmd_vol3(_build_parser().parse_args(["vol3", "discover", *argv]))
    return rc, capsys.readouterr()


def test_cli_image_form_maps_to_producer_kwargs(producer, capsys):
    rc, out = _cli(["--image", "img.lime", "--comm", "dropbear", "--pids", "11,12",
                    "--group", "1", "--include-parent", "--top", "5", "--no-propagate",
                    "--source", "keyscan", "--oracle-kind", "derived-state",
                    "--oracle-param", "chain=aes", "--no-residue", "--length", "16",
                    "--budget", "9", "--include-keys", "--synthesize", "plug",
                    "--hold-out", "12", "-s", "/sym", "--json"], capsys)
    (kw,) = producer
    assert rc == 0 and json.loads(out.out)["verdict"] == "recovered" and "half way" in out.err
    assert (kw["image_path"], kw["comm"], kw["pids"], kw["group"], kw["dump_paths"]) == (
        "img.lime", "dropbear", [11, 12], 1, None)
    assert (kw["include_parent"], kw["top"], kw["propagate"]) == (True, 5, False)
    assert kw["sources"] == ("keyscan",) and kw["oracle_params"] == {"chain": "aes"}
    assert (kw["residue"], kw["image_sample"], kw["lengths"], kw["budget_s"]) == (
        False, None, [16], 9.0)
    assert (kw["include_keys"], kw["synthesize"], kw["synth_name"], kw["hold_out"]) == (
        True, True, "plug", 12)
    assert kw["synth_options"] == {"symbol_dirs": ["/sym"]}


def test_cli_dumps_form_defaults_and_exit_code(producer, capsys, monkeypatch):
    rc, out = _cli(["a.msl", "b.msl"], capsys)
    (kw,) = producer
    assert rc == 0 and "Result: RECOVERED" in out.out
    assert kw["dump_paths"] == ["a.msl", "b.msl"] and kw["image_path"] is None
    assert kw["synthesize"] is False and "sources" not in kw and kw["synth_options"] is None
    monkeypatch.setitem(PAYLOAD, "verdict", "none_proven")
    assert _cli(["a.msl", "b.msl"], capsys)[0] == 3


# ----------------------------------------------------------------------------- REST

class _FakeManager:
    def __init__(self, root):
        self.artifact_store = SimpleNamespace(root=root)
        self.submitted = []

    def submit(self, *, kind, params, runner_dotted, stage_names=None):
        self.submitted.append({"kind": kind, "params": params, "runner": runner_dotted,
                               "stages": stage_names})
        return SimpleNamespace(task_id="t" * 32, status=SimpleNamespace(value="pending"))


@pytest.fixture
def client(monkeypatch, tmp_path):
    from fastapi.testclient import TestClient

    from memdiver.api.config import get_settings
    from memdiver.api.main import create_app
    monkeypatch.delenv("MEMDIVER_ALLOWED_ROOTS", raising=False)
    monkeypatch.setenv("MEMDIVER_UPLOAD_DIR", str(tmp_path / "uploads"))
    get_settings.cache_clear()
    yield TestClient(create_app())
    get_settings.cache_clear()


@pytest.fixture
def manager(monkeypatch, tmp_path):
    fake = _FakeManager(str(tmp_path / "tasks"))
    monkeypatch.setattr("memdiver.api.routers.vol3.task_manager_or_503", lambda: fake)
    return fake


def test_rest_submits_a_job(client, manager, producer):
    r = client.post("/api/vol3/discover", json={
        "image_path": "/img.lime", "comm": "dropbear", "synthesize": True,
        "synth_options": {"verify_on": ["msl"], "symbol_dirs": ["/sym"]}})
    assert r.status_code == 200 and r.json() == {"task_id": "t" * 32, "status": "pending"}
    assert not producer
    (job,) = manager.submitted
    assert job["kind"] == "vol3_discover" and job["stages"] == ["vol3_discover"]
    assert job["runner"] == "memdiver.app.pipeline.vol3_discover_task_runner.run_discover_job"
    kw = job["params"]["kwargs"]
    assert kw["image_path"] == "/img.lime" and kw["comm"] == "dropbear"
    assert kw["sources"] == list(T.SOURCES) and kw["top"] == T.DEFAULT_TOP
    assert kw["synth_options"] == {"verify_on": ("msl",), "symbol_dirs": ["/sym"]}
    assert "include_keys" not in kw


@pytest.mark.parametrize("body, status, marker", [
    ({"comm": "x"}, 400, "discover.input_form"),
    ({"image_path": "/i", "dump_paths": ["a", "b"]}, 400, "discover.input_form"),
    ({"dump_paths": ["a"] * 17}, 400, "discover.too_many_dumps"),
    ({"image_path": "/i", "synth_options": {"vol_bin": "/x"}}, 400,
     "discover.synth_option_refused"),
    ({"image_path": "/i", "include_keys": True}, 422, "include_keys"),
])
def test_rest_refuses_before_any_job(client, manager, producer, body, status, marker):
    r = client.post("/api/vol3/discover", json=body)
    assert r.status_code == status and marker in r.text, r.text
    assert not manager.submitted


def test_rest_contains_a_case_path(client, manager, producer, tmp_path):
    r = client.post("/api/vol3/discover", json={"image_path": "/i",
                                                "case_dir": str(tmp_path / "out")})
    assert r.status_code == 403 and not manager.submitted



def test_rest_resolves_a_synth_case_name_to_its_directory(client, manager, producer, monkeypatch, tmp_path):
    """The web UI sends the case NAME; the synthesizer needs the directory (as --synth-case resolves it)."""
    from memdiver.analysis.case import Case
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    case = Case.init("corpus-siblings")
    r = client.post("/api/vol3/discover", json={
        "image_path": "/img.lime", "pids": [1, 2], "case_dir": "corpus-siblings", "synthesize": True,
        "synth_name": "memdiver_all", "synth_options": {"case_dir": "corpus-siblings"}})
    assert r.status_code == 200, r.text
    (job,) = manager.submitted
    assert job["params"]["kwargs"]["synth_options"] == {"case_dir": str(case.dir)}


def test_rest_refuses_an_unknown_synth_case_before_any_job(client, manager, producer, monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    r = client.post("/api/vol3/discover", json={
        "image_path": "/i", "synthesize": True, "synth_options": {"case_dir": "no-such-case"}})
    assert r.status_code == 400 and "case.not_a_case" in r.text, r.text
    assert not manager.submitted


def test_rest_contains_a_synth_case_path(client, manager, producer, tmp_path):
    r = client.post("/api/vol3/discover", json={
        "image_path": "/i", "synthesize": True, "synth_options": {"case_dir": str(tmp_path / "out")}})
    assert r.status_code == 403 and not manager.submitted


def test_blank_synth_case_is_dropped():
    from memdiver.app.discover_surface import checked_synth_options
    assert checked_synth_options({"case_dir": " ", "symbol_dirs": ["/s"]}) == {"symbol_dirs": ["/s"]}


class _Ctx:
    def __init__(self, cancel_after=None):
        self.events, self._cancel_after = [], cancel_after

    def emit(self, event_type, **fields):
        self.events.append({"type": event_type, **fields})

    def is_cancelled(self):
        progress = sum(e["type"] == "progress" for e in self.events)
        return self._cancel_after is not None and progress >= self._cancel_after


def test_runner_progress_artifact_and_summary(producer, tmp_path):
    from memdiver.app.pipeline.vol3_discover_task_runner import run_discover_job
    ctx = _Ctx()
    result = run_discover_job({"kwargs": {"image_path": "/i"},
                               "artifact_dir": str(tmp_path / "art")}, ctx)
    artifact = tmp_path / "art" / result["artifacts"][0]["relpath"]
    assert result["artifacts"][0]["name"] == "vol3_discover_result"
    assert json.loads(artifact.read_text()) == result["summary"] == PAYLOAD
    assert {"type": "progress", "stage": "vol3_discover", "pct": 0.5,
            "msg": "half way"} in ctx.events
    assert callable(producer[0]["is_cancelled"]) and producer[0]["image_path"] == "/i"


def test_runner_cancel_is_the_task_cancel_event(monkeypatch, tmp_path):
    from memdiver.app.pipeline.vol3_discover_task_runner import run_discover_job
    seen = []

    def fake(**kwargs):
        kwargs["on_progress"](0.1, "member 1/3")
        seen.append(kwargs["is_cancelled"]())
        T.raise_if_cancelled(kwargs["is_cancelled"])
        raise AssertionError("not cancelled")
    monkeypatch.setattr(T, "discover_keys_result", fake)
    ctx = _Ctx(cancel_after=1)
    with pytest.raises(RuntimeError, match="cancelled"):
        run_discover_job({"kwargs": {}, "artifact_dir": str(tmp_path)}, ctx)
    assert seen == [True] and {"type": "error", "error": "cancelled"} in ctx.events


def test_runner_reports_a_refusal_code(monkeypatch, tmp_path):
    from memdiver.app.pipeline.vol3_discover_task_runner import run_discover_job
    from memdiver.core.service_errors import CapabilityError, ErrorCategory

    def fake(**kwargs):
        raise CapabilityError("nope", category=ErrorCategory.INVALID_INPUT, code="x.y")
    monkeypatch.setattr(T, "discover_keys_result", fake)
    ctx = _Ctx()
    with pytest.raises(ValueError, match="nope"):
        run_discover_job({"kwargs": {}, "artifact_dir": str(tmp_path)}, ctx)
    assert ctx.events[-1]["extra"] == {"code": "x.y", "category": "INVALID_INPUT"}


# ----------------------------------------------------------------------------- MCP

def _tool():
    pytest.importorskip("mcp")
    from memdiver.mcp_server.server import create_server
    server = create_server()
    return server, {t.name: t for t in server._tool_manager.list_tools()}["vol3_discover"]


def test_mcp_tool_is_registered_write_and_calls_the_producer(producer):
    from memdiver.mcp_server.tool_policy import classify_tools
    server, tool = _tool()
    out = json.loads(tool.fn(image_path="/img.lime", comm="dropbear", include_keys=True,
                             synthesize=True, synth_options={"verify_on": ["msl"]}))
    (kw,) = producer
    assert out["verdict"] == "recovered"
    assert kw["image_path"] == "/img.lime" and kw["include_keys"] is True
    assert kw["synth_options"] == {"verify_on": ("msl",)} and kw["sources"] == list(T.SOURCES)
    assert classify_tools(server)["vol3_discover"].access == "write"


def test_mcp_tool_refuses_code_exec_synth_options(producer):
    _, tool = _tool()
    out = tool.fn(image_path="/i", synth_options={"vol_bin": "/x"})
    assert "discover.synth_option_refused" in out and not producer


@pytest.mark.parametrize(("flags", "stdout_text", "stderr_text"), [
    ([], True, False),
    (["-o"], True, False),
    (["--json"], False, False),
    (["--json", "-o"], False, True),
    (["--json", "--quiet", "-o"], False, False),
])
def test_cli_report_streams(flags, stdout_text, stderr_text, tmp_path, producer, capsys):
    report = tmp_path / "report.json"
    argv = ["a.msl", "b.msl", *flags]
    if "-o" in flags:
        argv.append(str(report))
    rc, captured = _cli(argv, capsys)
    assert rc == 0
    assert ("Result: RECOVERED" in captured.out) == stdout_text
    assert ("Result: RECOVERED" in captured.err) == stderr_text
    assert ("half way" in captured.err) == ("--quiet" not in flags)
    if "-o" in flags:
        assert json.loads(report.read_text()) == PAYLOAD
        if "--json" in flags:
            assert captured.out == ""
    elif "--json" in flags:
        assert json.loads(captured.out) == PAYLOAD


def test_cli_does_not_report_unwritten_json(tmp_path, producer, capsys):
    with pytest.raises(SystemExit) as exc:
        _cli(["a.msl", "b.msl", "--json", "-o", str(tmp_path)], capsys)
    assert exc.value.code == 1
    assert "cannot write output" in capsys.readouterr().err


def test_details_match_capture_paths_and_report_failed_proof():
    from memdiver.cli.vol3_discover_report import format_report

    paths = ["/one/same.msl", "/two/same.msl"]
    payload = {**PAYLOAD, "members": [{"pid": i, "path": path} for i, path in enumerate(paths)],
               "synthesis": {"status": "done", "plugin_path": "/tmp/plugin.py",
                             "labels": [{"label": "key_1"}], "result": {"proven": False,
                             "verdicts": [
                                 {"dump_path": paths[1], "held_out": False, "proven": True,
                                  "labels": {"key_1": {"proven": True}}},
                                 {"dump_path": paths[0], "held_out": True, "proven": False,
                                  "labels": {"key_1": {"proven": False}}},
                             ]}}}
    report = format_report(payload, details=True)
    assert "Result: RECOVERED" in report
    assert "Plugin written:      plugin" in report
    assert "0\theld-out\tsame.msl\tFAIL" in report
    assert "1\tlearning\tsame.msl\tPASS" in report


def test_cli_excludes_expanded_schedules_from_key_counts_and_lengths():
    from memdiver.cli.vol3_discover_report import format_report

    member = {"proven": [{"length": 32}, {"length": 240, "schedule_of": "enc_1"}]}
    report = format_report({**PAYLOAD, "members": [member], "synthesis": {"status": "done"}})
    assert "Proven key records:  1" in report
    assert "Proven key lengths:  32 bytes" in report

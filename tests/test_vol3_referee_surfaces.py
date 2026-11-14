"""``vol3.referee`` on the library, CLI, REST and MCP surfaces, against a FAKE ``vol.py``.

The fake launcher prints the rows of ``rows.json`` beside it (or exits 1 when a
``fail`` marker file exists), so everything that is not volatility is the real code path:
launcher resolution, plugin / spec resolution, the vol argv, scoring, the table, and the
refusals each surface makes (plugin FILES, spec FILES and long timeouts are CLI-only).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from memdiver.core.service_errors import CapabilityError

KEY = "11" * 32
FALSE_KEY = "ee" * 32

FAKE_VOL = '''\
import json, os, sys
here = os.path.dirname(os.path.abspath(__file__))
sys.stderr.write("Volatility 3 Framework 9.8.7\\n")
if os.path.exists(os.path.join(here, "fail")):
    sys.stderr.write("kaboom\\n")
    sys.exit(1)
rows = json.load(open(os.path.join(here, "rows.json")))
print(json.dumps(rows))
'''


@pytest.fixture
def fake_vol(tmp_path):
    path = tmp_path / "bin" / "vol.py"
    path.parent.mkdir()
    path.write_text(FAKE_VOL, encoding="utf-8")
    (path.parent / "rows.json").write_text(json.dumps([{"Key": KEY, "Status": "proven"},
                                                       {"Key": FALSE_KEY, "Status": "proven"}]))
    return str(path)


@pytest.fixture
def corpus(tmp_path):
    root = tmp_path / "corpus"
    root.mkdir()
    for stem in ("cap1", "cap2"):
        (root / (stem + ".lime")).write_bytes(b"\0")
        (root / (stem + ".secrets.json")).write_text(json.dumps({
            "schema": "memdiver-secrets-gt/1", "dmcrypt": [{"volume_key_hex": KEY}]}))
    return str(root)


@pytest.fixture
def vol_env(monkeypatch, fake_vol):
    monkeypatch.setenv("MEMDIVER_VOL3_VOL", fake_vol)
    monkeypatch.setenv("MEMDIVER_VOL3_PYTHON", sys.executable)
    monkeypatch.delenv("MEMDIVER_VOL3_ALT_VOL_PY", raising=False)
    monkeypatch.delenv("MEMDIVER_ALLOWED_ROOTS", raising=False)


# -- library ---------------------------------------------------------------------------


def test_library_scores_a_plugin_name_with_its_builtin_spec(vol_env, corpus):
    from memdiver.services import referee_result
    payload = referee_result("linux.dmcrypt", corpus).payload
    assert payload["ok"] is True and payload["claims"] == ["dmcrypt_volume_key"]
    assert [(r["capture"], r["tree"], r["recall"], r["false_rows"]) for r in payload["captures"]] == [
        ("cap1", "stock", 1.0, 1), ("cap2", "stock", 1.0, 1)]
    assert payload["captures"][0]["framework"] == "9.8.7"
    assert "TOTAL" in payload["table"] and set(payload["launchers"]) == {"stock"}


def test_library_runs_a_plugin_file_from_its_own_directory(vol_env, corpus, tmp_path):
    from memdiver.app.tools_vol3_referee import referee_result
    plugin = tmp_path / "plugs" / "mine.py"
    plugin.parent.mkdir()
    plugin.write_text("class MyPlugin(object):\n    pass\n")
    spec = {"secret_path": "dmcrypt[*].volume_key_hex", "row_key_column": "Key"}
    payload = referee_result(str(plugin), corpus, spec, capture_filter=["cap1"],
                             allow_plugin_files=True).payload
    assert [r["capture"] for r in payload["captures"]] == ["cap1"] and payload["captures"][0]["true_positives"] == 1


def test_library_second_tree_via_alt_vol(fake_vol, corpus, monkeypatch, tmp_path):
    from memdiver.app.tools_vol3_referee import referee_result
    monkeypatch.setenv("MEMDIVER_VOL3_PYTHON", sys.executable)
    alt = tmp_path / "alt" / "vol.py"
    alt.parent.mkdir()
    alt.write_text(FAKE_VOL)
    (alt.parent / "rows.json").write_text(json.dumps([{"Key": KEY, "Status": "proven"}]))
    payload = referee_result("linux.dmcrypt", corpus, vol_trees=[fake_vol], alt_vol=str(alt),
                             capture_filter=["cap1"]).payload
    assert [(r["tree"], r["false_rows"]) for r in payload["captures"]] == [("stock", 1), ("alt", 0)]
    with pytest.raises(CapabilityError) as exc:
        referee_result("linux.dmcrypt", corpus, vol_trees=[fake_vol], alt_vol=str(tmp_path / "gone.py"))
    assert exc.value.code == "vol3.referee.not_found"


def test_library_refusals(vol_env, corpus, tmp_path):
    from memdiver.app.tools_vol3_referee import referee_result

    def code(*args, **kwargs):
        with pytest.raises(CapabilityError) as exc:
            referee_result(*args, **kwargs)
        return exc.value.code

    assert code("", corpus) == "vol3.referee.plugin_required"
    assert code("no.such_plugin", corpus) == "vol3.referee.no_spec"  # no builtin and no spec given
    assert code("linux.dmcrypt", corpus, {"claims": []}) == "vol3.referee.bad_spec"
    assert code("linux.dmcrypt", corpus, str(tmp_path / "missing.json")) == "vol3.referee.not_found"
    assert code("linux.dmcrypt", str(tmp_path / "nope")) == "vol3.referee.bad_request"
    assert code("linux.dmcrypt", corpus, timeout=0) == "vol3.referee.timeout"
    assert code(str(tmp_path / "gone.py"), corpus) == "vol3.referee.plugin_file"  # safe default
    assert code(str(tmp_path / "gone.py"), corpus, allow_plugin_files=True) == "vol3.referee.not_found"
    assert code("linux.dmcrypt", corpus, max_captures=1) == "vol3.referee.bad_request"
    assert code("linux.dmcrypt", corpus, vol_trees=[str(tmp_path / "novol")]) == "vol3.referee.not_found"


def test_no_launcher_is_unsupported(corpus, monkeypatch, tmp_path):
    from memdiver.app import tools_vol3_referee as mod
    monkeypatch.setattr(mod, "_stock_choice", lambda: None)
    with pytest.raises(CapabilityError) as exc:
        mod.referee_result("linux.dmcrypt", corpus)
    assert exc.value.code == "vol3.referee.no_launcher"


# -- CLI -------------------------------------------------------------------------------


def _cli(argv, capsys):
    from memdiver.cli import _build_parser, _cmd_vol3
    rc = _cmd_vol3(_build_parser().parse_args(["vol3", *argv]))
    captured = capsys.readouterr()
    return rc, captured.out, captured.err


def test_cli_referee_prints_the_table_and_emits_json(fake_vol, corpus, capsys):
    rc, out, err = _cli(["referee", "--plugin", "linux.dmcrypt", "--corpus", corpus,
                         "--vol-bin", fake_vol, "--vol-python", sys.executable,
                         "--capture", "cap1"], capsys)
    payload = json.loads(out)
    assert rc == 0 and payload["captures"][0]["recall"] == 1.0
    assert "cap1" in err and "recall" in err and "TOTAL" in err


def test_cli_referee_spec_file_and_failure_exit(fake_vol, corpus, capsys, tmp_path):
    spec = tmp_path / "spec.json"
    spec.write_text(json.dumps({"secret_path": "dmcrypt[*].volume_key_hex", "row_key_column": "Key"}))
    argv = ["referee", "--plugin", "x.Whatever", "--corpus", corpus, "--spec", str(spec),
            "--vol-bin", fake_vol, "--vol-python", sys.executable, "--capture", "cap1"]
    rc, out, _ = _cli(argv, capsys)
    assert rc == 0 and json.loads(out)["captures"][0]["true_positives"] == 1
    (Path(fake_vol).parent / "fail").write_text("")
    rc, out, err = _cli(argv, capsys)
    record = json.loads(out)["captures"][0]
    assert rc == 1 and record["exit_status"] == "exit 1" and record["recall"] == 0.0
    assert "kaboom" in record["stderr_tail"] and "exit 1" in err


def test_cli_referee_forwards_every_option(monkeypatch, capsys, corpus):
    seen = {}

    def fake(*args, **kwargs):
        from memdiver.core.service_result import ServiceResult
        seen.update(args=args, kwargs=kwargs)
        return ServiceResult.ok({"table": "t", "ok": True})

    monkeypatch.setattr("memdiver.app.tools_vol3_referee.referee_result", fake)
    rc, _out, _err = _cli(["referee", "--plugin", "p", "--corpus", "c", "--spec", "s", "--alt-vol", "alt",
                           "--pid", "5", "--pid", "6", "--capture", "x", "-p", "pd", "--timeout", "7",
                           "--vol-bin", "vb", "--vol-python", "vp"], capsys)
    assert rc == 0
    assert seen["args"] == ("p", "c", "s", ["vb"], [5, 6], 7.0)
    assert seen["kwargs"] == {"capture_filter": ["x"], "plugin_dirs": ["pd"], "alt_vol": "alt",
                              "vol_python": "vp", "allow_plugin_files": True, "workers": None}


# -- REST ------------------------------------------------------------------------------


@pytest.fixture
def client(monkeypatch, tmp_path, vol_env):
    from fastapi.testclient import TestClient

    from memdiver.api.config import get_settings
    from memdiver.api.main import create_app
    monkeypatch.setenv("MEMDIVER_UPLOAD_DIR", str(tmp_path / "uploads"))
    get_settings.cache_clear()
    yield TestClient(create_app())
    get_settings.cache_clear()


def test_rest_referee(client, corpus):
    resp = client.post("/api/vol3/referee", json={"plugin": "linux.dmcrypt", "corpus": corpus,
                                                  "capture_filter": ["cap1"]})
    assert resp.status_code == 200
    body = resp.json()
    assert body["captures"][0]["recall"] == 1.0 and body["captures"][0]["false_rows"] == 1


def test_rest_referee_refuses_what_only_the_cli_may_do(client, corpus, tmp_path):
    def post(**extra):
        return client.post("/api/vol3/referee", json={"plugin": "linux.dmcrypt", "corpus": corpus, **extra})

    spec_file = tmp_path / "s.json"
    spec_file.write_text("{}")
    assert post(spec=str(spec_file)).status_code == 400            # a spec FILE
    plugin = tmp_path / "p.py"
    plugin.write_text("class P:\n    pass\n")
    resp = client.post("/api/vol3/referee", json={"plugin": str(plugin), "corpus": corpus,
                                                  "spec": BUILTIN_SPEC_NAME})
    assert resp.status_code == 400 and "vol3.referee.plugin_file" in resp.text   # a plugin FILE
    assert post(timeout_s=901).status_code == 422                  # beyond the surface bound
    for extra in ({"plugin_dirs": ["/x"]}, {"vol_bin": "/x"}):
        assert post(**extra).status_code == 422                    # no such fields on this surface


BUILTIN_SPEC_NAME = "linux.dmcrypt"


def test_rest_referee_caps_the_capture_count(client, tmp_path):
    root = tmp_path / "big"
    root.mkdir()
    for i in range(5):
        (root / f"c{i}.lime").write_bytes(b"\0")
        (root / f"c{i}.secrets.json").write_text(json.dumps({"schema": "memdiver-secrets-gt/1"}))
    resp = client.post("/api/vol3/referee", json={"plugin": "linux.dmcrypt", "corpus": str(root)})
    assert resp.status_code == 400 and "at most 4" in resp.text


def test_rest_referee_corpus_is_read_sandboxed(monkeypatch, tmp_path, vol_env, corpus):
    from fastapi.testclient import TestClient

    from memdiver.api.config import get_settings
    from memdiver.api.main import create_app
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    monkeypatch.setenv("MEMDIVER_ALLOWED_ROOTS", str(allowed))
    monkeypatch.setenv("MEMDIVER_UPLOAD_DIR", str(tmp_path / "uploads"))
    get_settings.cache_clear()
    try:
        resp = TestClient(create_app()).post("/api/vol3/referee", json={"plugin": "linux.dmcrypt",
                                                                      "corpus": corpus})
        assert resp.status_code == 403
    finally:
        get_settings.cache_clear()


# -- MCP -------------------------------------------------------------------------------


@pytest.fixture
def mcp_tools(vol_env):
    pytest.importorskip("mcp")
    from memdiver.mcp_server.server import create_server
    return {t.name: t for t in create_server()._tool_manager.list_tools()}


def _payload(result):
    return result.payload if hasattr(result, "payload") else json.loads(result)


def test_mcp_referee_is_a_read_tool_with_name_only_parameters(mcp_tools):
    from memdiver.mcp_server import tool_policy as tp
    tool = mcp_tools["vol3_referee"]
    assert tp.classify_tools()["vol3_referee"].access == tp.READ
    assert set(tool.parameters["properties"]) == {"plugin", "corpus", "spec", "pid_filter",
                                                  "capture_filter", "timeout_s"}


def test_mcp_referee_scores_and_refuses(mcp_tools, corpus, tmp_path):
    fn = mcp_tools["vol3_referee"].fn
    payload = _payload(fn("linux.dmcrypt", corpus, capture_filter=["cap2"]))
    assert payload["captures"][0]["capture"] == "cap2" and payload["captures"][0]["recall"] == 1.0
    plugin = tmp_path / "p.py"
    plugin.write_text("class P:\n    pass\n")
    for call, code in ((lambda: fn(str(plugin), corpus, spec="linux.dmcrypt"), "vol3.referee.plugin_file"),
                       (lambda: fn("linux.dmcrypt", corpus, spec=str(tmp_path / "s.json")),
                        "vol3.referee.spec_file"),
                       (lambda: fn("linux.dmcrypt", corpus, timeout_s=901), "vol3.exec.timeout_range")):
        try:
            result = call()
        except CapabilityError as exc:
            assert exc.code == code
        else:
            assert code in str(result)


# -- server surfaces: caller spec plugin_args and the corpus sandbox -------------------

DICT_SPEC = {"secret_path": "dmcrypt[*].volume_key_hex", "row_key_column": "Key",
             "proven_column": "Status", "proven_values": ["proven"]}


@pytest.mark.parametrize("args", [
    ["--oracle-sample", "/home/u/secret"],       # a value flag naming a server file
    ["--verbose", "/etc/shadow"],                # a positional after an allowed flag
    ["--pid", "1"],                              # a value flag with a caller-supplied value
    ["--pid"],                                   # a value flag with no @gt: value
    ["@gt:dmcrypt[*].volume_key_hex"],           # a bare @gt: positional
    "--verbose",                                 # not a list
    [{"x": 1}],                                  # not a string
])
def test_surface_limits_refuse_free_form_plugin_args(args):
    from memdiver.app.vol3_surface_limits import check_referee_request
    with pytest.raises(CapabilityError) as exc:
        check_referee_request(dict(DICT_SPEC, plugin_args=args), 60)
    assert exc.value.code == "vol3.referee.plugin_args"


@pytest.mark.parametrize("args", [
    None, [], ["--verbose"], ["--patched-code", "--verbose"],
    ["--pid", "@gt:ssh_tier_a[*].pid"], ["--pid", "@gt:a[*].pid", "@gt:b[*].pid", "--verbose"],
])
def test_surface_limits_admit_allow_listed_plugin_args(args):
    from memdiver.app.vol3_surface_limits import check_referee_request
    check_referee_request(dict(DICT_SPEC, plugin_args=args), 60)


def test_surface_limits_admit_every_builtin_spec_as_a_dict():
    from memdiver.app.vol3_surface_limits import check_referee_request
    from memdiver.engine.vol3_referee_specs import BUILTIN_SPECS
    for spec in BUILTIN_SPECS.values():
        check_referee_request(dict(spec), 60)


def test_rest_referee_refuses_free_form_plugin_args(client, corpus):
    resp = client.post("/api/vol3/referee", json={
        "plugin": "linux.dmcrypt", "corpus": corpus, "capture_filter": ["cap1"],
        "spec": dict(DICT_SPEC, plugin_args=["--oracle-sample", "/home/u/secret"])})
    assert resp.status_code == 400 and "vol3.referee.plugin_args" in resp.text
    resp = client.post("/api/vol3/referee", json={
        "plugin": "linux.dmcrypt", "corpus": corpus, "capture_filter": ["cap1"],
        "spec": dict(DICT_SPEC, plugin_args=["--verbose"])})
    assert resp.status_code == 200 and resp.json()["captures"][0]["recall"] == 1.0


def test_mcp_referee_refuses_free_form_plugin_args(mcp_tools, corpus):
    fn = mcp_tools["vol3_referee"].fn
    try:
        result = fn("linux.dmcrypt", corpus,
                    spec=dict(DICT_SPEC, plugin_args=["--oracle-sample", "/home/u/secret"]))
    except CapabilityError as exc:
        assert exc.code == "vol3.referee.plugin_args"
    else:
        assert "vol3.referee.plugin_args" in str(result)


def test_library_keeps_free_form_plugin_args(vol_env, corpus):
    from memdiver.app.tools_vol3_referee import referee_result
    payload = referee_result("linux.dmcrypt", corpus, dict(DICT_SPEC, plugin_args=["--anything", "x"]),
                             capture_filter=["cap1"]).payload
    assert payload["captures"][0]["recall"] == 1.0


def test_mcp_referee_corpus_is_read_sandboxed(monkeypatch, tmp_path, vol_env, corpus):
    pytest.importorskip("mcp")
    from memdiver.api.config import get_settings
    from memdiver.core import path_sandbox
    from memdiver.mcp_server.server import create_server
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    monkeypatch.setenv("MEMDIVER_ALLOWED_ROOTS", str(allowed))
    monkeypatch.setenv("MEMDIVER_UPLOAD_DIR", str(tmp_path / "uploads"))
    monkeypatch.setattr(path_sandbox, "temp_roots", lambda: [str(allowed)])
    monkeypatch.setattr(path_sandbox, "STARTUP_CWD", str(allowed))
    get_settings.cache_clear()
    try:
        fn = {t.name: t for t in create_server()._tool_manager.list_tools()}["vol3_referee"].fn
        result = fn("linux.dmcrypt", corpus)
    finally:
        get_settings.cache_clear()
    assert path_sandbox.OUTSIDE_SANDBOX in str(result) and '"captures"' not in str(result)

"""``vol3.exec_view``: a plugin by name on the image behind a ``.mdview``.

A fake ``vol.py`` launcher echoes its argv as one row, so every test sees the
exact ``-f`` / ``-s`` / ``-p`` / plugin arguments the shared function built.
Covers the Linux and Windows ``-s`` layouts, the ``--pid`` rule, every refusal
(including descriptors whose image / ISF lie outside the read roots), the REST
job path, the CLI and MCP surfaces, and the syntax-only plugin catalogue.
"""

from __future__ import annotations

import json
import lzma
import os
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from memdiver.app import vol3_view_exec as V
from memdiver.core.image.view_descriptor import ProfileRef, ViewDescriptor, ViewKind
from memdiver.core.service_errors import CapabilityError

FAKE_VOL = '''\
import json, sys
print(json.dumps([{"argv": sys.argv[1:]}]))
'''
GUID = "F57E740B088E5056E8AF0772F1CC5BEB"
LINUX_META = {"format": "6.2.0", "linux": {"symbols": [{"kind": "symtab"}]}}
WINDOWS_META = {"format": "6.1.0", "windows": {"pdb": {
    "GUID": GUID, "age": 1, "database": "ntkrnlmp.pdb", "machine_type": 34404}}}
CASE_PLUGIN = '''\
from volatility3.framework import interfaces
from volatility3.framework.configuration import requirements


def scope():
    return [requirements.ListRequirement(name="pids", element_type=int, optional=True)]


class Mine(interfaces.plugins.PluginInterface):
    """A case plugin."""

    @classmethod
    def get_requirements(cls):
        return scope()
'''


@pytest.fixture(autouse=True)
def _isolated_home(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    monkeypatch.setenv("MEMDIVER_HOME", str(tmp_path / "home"))


@pytest.fixture
def fake_vol(tmp_path):
    path = tmp_path / "bin" / "vol.py"
    path.parent.mkdir()
    path.write_text(FAKE_VOL, encoding="utf-8")
    return str(path)


def _isf(path: Path, metadata) -> Path:
    text = json.dumps({"base_types": {}, "enums": {}, "metadata": metadata, "symbols": {},
                       "user_types": {}}, sort_keys=True).encode()
    path.write_bytes(lzma.compress(text) if path.name.endswith(".xz") else text)
    return path


def _view(directory: Path, *, view=ViewKind.KERNEL, pid=None, image="img.lime",
          isf="vmlinux.isf.json", meta=LINUX_META, make_files=True, profile=True) -> str:
    directory.mkdir(parents=True, exist_ok=True)
    if make_files:
        (directory / image).write_bytes(b"\0" * 64)
        _isf(directory / isf, meta)
    descriptor = ViewDescriptor(
        image=image, image_sha256="0" * 64, view=view, pid=pid,
        profile=ProfileRef(isf, origin="explicit") if profile else None,
        paging=None if profile else _paging())
    return str(descriptor.write(directory / f"{view.value}.mdview"))


def _paging():
    from memdiver.core.image.view_descriptor import PagingSpec
    return PagingSpec(pgd_phys=0x1000, arch="x86_64", va_bits=48)


def _run(view_path, fake_vol, plugin="linux.dmcrypt", **kwargs):
    return V.vol3_exec_view_result(plugin, view_path, vol_bin=fake_vol,
                                   vol_python=sys.executable, **kwargs).payload


def _argv(payload):
    return payload["rows"][0]["argv"]


def _option(argv, flag):
    return argv[argv.index(flag) + 1]


# -- layouts -------------------------------------------------------------------------

def test_linux_kernel_view_runs_on_its_image_with_a_server_symbol_dir(tmp_path, fake_vol):
    view = _view(tmp_path / "case")
    payload = _run(view, fake_vol)
    argv = _argv(payload)
    assert payload["ok"] is True
    assert _option(argv, "-f") == str((tmp_path / "case" / "img.lime").resolve())
    symdir = Path(_option(argv, "-s"))
    assert symdir.parent == tmp_path / "xdg" / "memdiver" / "cache" / "isf" / "symdirs"
    (link,) = (symdir / "linux").iterdir()
    assert link.is_symlink() and link.resolve() == (tmp_path / "case" / "vmlinux.isf.json").resolve()
    assert "--offline" in argv and argv[-1] == "linux.dmcrypt"
    assert payload["view"] == {
        "view_path": str(Path(view).resolve()), "image_path": _option(argv, "-f"),
        "isf": str(link.resolve()), "os_family": "linux", "symbol_source": "view_profile",
        "pid": None, "pid_flag": None}
    assert _option(argv, "-p").split(";")[0] == V._bundled_plugin_dir().as_posix()
    # the same ISF version reuses its directory
    assert _option(_argv(_run(view, fake_vol)), "-s") == str(symdir)


def test_windows_view_uses_the_pdb_lookup_layout(tmp_path, fake_vol):
    view = _view(tmp_path / "win", isf=f"{GUID}-1.json.xz", meta=WINDOWS_META)
    payload = _run(view, fake_vol, plugin="windows.pslist")
    symdir = Path(_option(_argv(payload), "-s"))
    assert (symdir / "windows" / "ntkrnlmp.pdb" / f"{GUID}-1.json.xz").is_symlink()
    assert payload["view"]["os_family"] == "windows"


def test_symbol_dir_override_replaces_the_view_profile(tmp_path, fake_vol):
    own = tmp_path / "own_symbols"
    own.mkdir()
    payload = _run(_view(tmp_path / "case"), fake_vol, symbol_dirs=[str(own)])
    assert _option(_argv(payload), "-s") == str(own.resolve())
    assert payload["view"]["symbol_source"] == "override"


# -- the --pid rule ------------------------------------------------------------------

def test_process_view_adds_pid_only_for_a_plugin_that_declares_it(tmp_path, fake_vol):
    view = _view(tmp_path / "case", view=ViewKind.PROCESS, pid=42)
    ssh = _run(view, fake_vol, plugin="memdiver.ssh.SSHKeys")
    assert _argv(ssh)[-5:] == ["memdiver.ssh.SSHKeys", "--pid", "42", "--view", "rows"]
    assert ssh["view"]["pid"] == 42 and ssh["view"]["pid_flag"] == "--pid"
    dmcrypt = _run(view, fake_vol, plugin="linux.dmcrypt")
    assert _argv(dmcrypt)[-1] == "linux.dmcrypt" and dmcrypt["view"]["pid_flag"] is None


def test_pid_is_not_added_twice_or_to_a_kernel_view(tmp_path, fake_vol):
    process = _view(tmp_path / "p", view=ViewKind.PROCESS, pid=42)
    own = _run(process, fake_vol, plugin="memdiver.ssh.SSHKeys", args=["--pid", "7"])
    assert _argv(own)[-5:] == ["memdiver.ssh.SSHKeys", "--pid", "7", "--view", "rows"]
    assert own["view"]["pid_flag"] is None
    kernel = _run(_view(tmp_path / "k"), fake_vol, plugin="memdiver.ssh.SSHKeys")
    assert "--pid" not in _argv(kernel)


def test_sshkeys_runs_its_flat_view_unless_the_user_chose_one(tmp_path, fake_vol):
    """The table (and synth/verify) read SSHKeys' ``KeyHex``/``Proven`` columns, which only
    ``--view rows`` has; an explicit ``--view sessions`` is the user's and is kept."""
    view = _view(tmp_path / "k")
    flat = _run(view, fake_vol, plugin="memdiver.ssh.SSHKeys")
    assert _argv(flat)[-3:] == ["memdiver.ssh.SSHKeys", "--view", "rows"]
    assert flat["args"] == ["--view", "rows"] and flat["vol_command"].endswith("--view rows")
    tree = _run(view, fake_vol, plugin="memdiver.ssh.SSHKeys", args=["--view", "sessions"])
    assert _argv(tree)[-3:] == ["memdiver.ssh.SSHKeys", "--view", "sessions"]
    assert _argv(tree).count("--view") == 1
    other = _run(view, fake_vol, plugin="linux.dmcrypt")
    assert "--view" not in _argv(other)


def test_case_plugin_pid_argument_is_read_from_its_syntax(tmp_path, fake_vol):
    plugins = tmp_path / "case_plugins"
    plugins.mkdir()
    (plugins / "mine.py").write_text(CASE_PLUGIN, encoding="utf-8")
    view = _view(tmp_path / "case", view=ViewKind.PROCESS, pid=9)
    payload = _run(view, fake_vol, plugin="mine.Mine", plugin_dirs=[str(plugins)])
    assert _argv(payload)[-3:] == ["mine.Mine", "--pids", "9"]


def _case_with_plugin(tmp_path) -> Path:
    """A case whose registered-plugin folder holds ``mine.Mine`` (the catalogue's ``case`` group)."""
    from memdiver.analysis.case import Case

    case = Case.init(tmp_path / "cases" / "c1").dir
    plugins = case / "vol3" / "plugins"
    plugins.mkdir(parents=True)
    (plugins / "mine.py").write_text(CASE_PLUGIN, encoding="utf-8")
    return case


def test_case_dir_puts_the_registered_plugins_on_the_plugin_path(tmp_path, fake_vol):
    case = _case_with_plugin(tmp_path)
    view = _view(tmp_path / "case", view=ViewKind.PROCESS, pid=9)
    payload = _run(view, fake_vol, plugin="mine.Mine", case_dir=str(case))
    argv = _argv(payload)
    assert str(case / "vol3" / "plugins") in _option(argv, "-p")
    assert argv[-3:] == ["mine.Mine", "--pids", "9"]


def test_case_plugins_join_the_plugin_path_once(tmp_path, fake_vol):
    case = _case_with_plugin(tmp_path)
    plugins = str(case / "vol3" / "plugins")
    payload = _run(_view(tmp_path / "k"), fake_vol, plugin="mine.Mine", plugin_dirs=[plugins], case_dir=str(case))
    assert _option(_argv(payload), "-p").count(plugins) == 1


def _write_root(tmp_path) -> Path:
    """The REST write root of the isolated home (``XDG_DATA_HOME`` of ``_isolated_home``)."""
    return tmp_path / "xdg" / "memdiver"


def test_rest_exec_view_forwards_the_case_dir(client, tmp_path, fake_vol):
    case = _case_with_plugin(_write_root(tmp_path))
    view = _view(tmp_path / "case", view=ViewKind.PROCESS, pid=9)
    resp = client.post("/api/vol3/exec-view", json={
        **_body(view, fake_vol, timeout_s=30), "plugin": "mine.Mine", "case_dir": str(case)})
    assert resp.status_code == 200, resp.text
    assert str(case / "vol3" / "plugins") in _option(_argv(resp.json()), "-p")


# -- refusals ------------------------------------------------------------------------

def _code(call):
    with pytest.raises(CapabilityError) as exc:
        call()
    return exc.value.code, exc.value.status


def test_refusals_carry_their_codes(tmp_path, fake_vol):
    raw = tmp_path / "raw.lime"
    raw.write_bytes(b"\0" * 64)
    assert _code(lambda: _run(str(raw), fake_vol)) == ("vol3.exec_view.not_a_view", 400)
    no_profile = _view(tmp_path / "np", profile=False)
    assert _code(lambda: _run(no_profile, fake_vol)) == ("vol3.exec_view.no_profile", 400)
    gone = _view(tmp_path / "gone")
    (tmp_path / "gone" / "img.lime").unlink()
    assert _code(lambda: _run(gone, fake_vol)) == ("image_not_found", 404)
    no_isf = _view(tmp_path / "noisf")
    (tmp_path / "noisf" / "vmlinux.isf.json").unlink()
    assert _code(lambda: _run(no_isf, fake_vol)) == ("isf_not_found", 404)


@pytest.mark.parametrize("image,isf", [
    ("/nonexistent-root/img.lime", "vmlinux.isf.json"),
    ("img.lime", "../../../../../../../../../../nonexistent-root/vmlinux.isf.json"),
    ("../outside/img.lime", "vmlinux.isf.json"),
])
def test_descriptor_paths_outside_the_roots_are_refused(tmp_path, fake_vol, image, isf):
    allowed = tmp_path / "allowed"
    (tmp_path / "outside").mkdir()
    (tmp_path / "outside" / "img.lime").write_bytes(b"\0" * 64)
    view = _view(allowed, image=image, isf=isf, make_files=False)
    (allowed / "img.lime").write_bytes(b"\0" * 64)
    _isf(allowed / "vmlinux.isf.json", LINUX_META)
    code = _code(lambda: _run(view, fake_vol, read_roots=[allowed.resolve()]))
    assert code == ("path.outside_sandbox", 403)


def test_symbol_option_hidden_in_args_is_refused(tmp_path, fake_vol):
    view = _view(tmp_path / "case")
    for args in (["-s", "/x"], ["--symbol-dirs=/x"], ["-qs/x"]):
        code, _ = _code(lambda args=args: _run(view, fake_vol, args=args))
        assert code == "vol3.exec.global_option"
    with pytest.raises(CapabilityError) as exc:
        V.preflight_exec_view("linux.dmcrypt", view, args=["-s", "/x"])
    assert exc.value.code == "vol3.exec.global_option"


# -- plugin catalogue ----------------------------------------------------------------

def _no_stock(monkeypatch):
    from memdiver.app import tools_vol3
    from memdiver.core.service_result import ServiceResult
    monkeypatch.setattr(tools_vol3, "vol3_plugins_result", lambda family: ServiceResult.ok(
        {"plugins": [{"name": f"{family}.pslist.PsList", "description": "",
                      "version": "1", "pid_argument": "pid"}]}))


SENTINEL_PLUGIN = '''\
from pathlib import Path
Path(__file__).with_name("IMPORTED").write_text("imported")
from volatility3.framework import interfaces


class Trap(interfaces.plugins.PluginInterface):
    """Writes a sentinel when imported."""
'''


def test_catalogue_marks_runner_and_source_and_imports_no_plugin(tmp_path, monkeypatch):
    from memdiver.analysis.case import Case
    _no_stock(monkeypatch)
    for name in [m for m in sys.modules if m.startswith("memdiver.vol3plugins")]:
        monkeypatch.delitem(sys.modules, name)  # earlier tests in this worker may have imported them
    case = Case.init("catalogue_case")
    plugins = Path(case.dir) / "vol3" / "plugins"
    plugins.mkdir(parents=True, exist_ok=True)
    (plugins / "trap.py").write_text(SENTINEL_PLUGIN, encoding="utf-8")
    payload = V.vol3_plugin_catalog_result(view_path=_view(tmp_path / "case"),
                                           case_dir="catalogue_case").payload
    assert not (plugins / "IMPORTED").exists()
    assert not [m for m in sys.modules if m.startswith("memdiver.vol3plugins.")]
    by_name = {p["name"]: p for p in payload["plugins"]}
    assert (by_name["trap.Trap"]["source"], by_name["trap.Trap"]["runner"]) == (
        "case", "subprocess")
    assert by_name["linux.pslist.PsList"]["runner"] == "inprocess"
    assert by_name["linux.pslist.PsList"]["source"] == "volatility3"
    ssh = by_name["memdiver.ssh.SSHKeys"]
    assert (ssh["runner"], ssh["source"], ssh["pid_argument"]) == ("subprocess", "memdiver", "pid")
    assert by_name["linux.dmcrypt.DmCrypt"]["pid_argument"] is None
    assert not any(name.startswith("msl.") for name in by_name)
    assert payload["target"] == "image" and payload["os_family"] == "linux"


def test_catalogue_admits_the_view_isf_before_reading_it(tmp_path, monkeypatch):
    _no_stock(monkeypatch)
    view = _view(tmp_path / "v", isf="/nonexistent-root/x.isf.json", make_files=False)
    code = _code(lambda: V.vol3_plugin_catalog_result(
        view_path=view, read_roots=[(tmp_path / "v").resolve()]))
    assert code == ("path.outside_sandbox", 403)


def test_catalogue_filters_by_view_os_and_msl(tmp_path, monkeypatch):
    _no_stock(monkeypatch)
    win = V.vol3_plugin_catalog_result(
        view_path=_view(tmp_path / "w", isf=f"{GUID}-1.json.xz", meta=WINDOWS_META)).payload
    names = {p["name"] for p in win["plugins"]}
    assert win["os_family"] == "windows" and "memdiver.keyscan.KeyScan" in names
    assert "memdiver.page_sharing.PageSharing" not in names
    assert not any(n.startswith("linux.") for n in names)
    msl = V.vol3_plugin_catalog_result(view_path=str(tmp_path / "x.msl")).payload
    assert msl["target"] == "msl" and "msl.info.Info" in {p["name"] for p in msl["plugins"]}


# -- surfaces ------------------------------------------------------------------------

class _FakeManager:
    def __init__(self, root):
        self.artifact_store = SimpleNamespace(root=root)
        self.submitted = []

    def submit(self, *, kind, params, runner_dotted, stage_names=None):
        self.submitted.append({"kind": kind, "params": params, "runner": runner_dotted})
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


def _body(view, fake_vol, **extra):
    return {"plugin": "memdiver.ssh.SSHKeys", "view_path": view, "vol_bin": fake_vol,
            "vol_python": sys.executable, **extra}


def test_rest_inline_run(client, tmp_path, fake_vol):
    view = _view(tmp_path / "case", view=ViewKind.PROCESS, pid=5)
    resp = client.post("/api/vol3/exec-view", json=_body(view, fake_vol, timeout_s=30))
    assert resp.status_code == 200, resp.text
    assert resp.json()["view"]["pid_flag"] == "--pid"


def test_rest_long_run_is_a_job_after_the_refusal_checks(client, manager, tmp_path, fake_vol):
    view = _view(tmp_path / "case")
    resp = client.post("/api/vol3/exec-view", json=_body(view, fake_vol))
    assert resp.status_code == 200 and resp.json()["task_id"] == "t" * 32
    (job,) = manager.submitted
    assert job["kind"] == "vol3_exec_view"
    assert job["runner"] == "memdiver.app.pipeline.vol3_exec_view_task_runner.run_exec_view_job"
    assert job["params"]["kwargs"]["view_path"] == view
    raw = tmp_path / "raw.lime"
    raw.write_bytes(b"\0" * 64)
    resp = client.post("/api/vol3/exec-view", json=_body(str(raw), fake_vol, **{"async": True}))
    assert resp.status_code == 400 and "vol3.exec_view.not_a_view" in resp.text
    resp = client.post("/api/vol3/exec-view", json=_body(view, fake_vol, args=["-s", "/x"]))
    assert resp.status_code == 400 and "vol3.exec.global_option" in resp.text
    assert len(manager.submitted) == 1


def test_rest_sandbox_refuses_descriptor_targets_and_symbol_override(
        monkeypatch, tmp_path, fake_vol):
    from fastapi.testclient import TestClient

    from memdiver.api.config import get_settings
    from memdiver.api.main import create_app
    allowed = tmp_path / "allowed"
    view = _view(allowed, image="/nonexistent-root/img.lime", make_files=False)
    _isf(allowed / "vmlinux.isf.json", LINUX_META)
    # tmp_path holds the fake vol; the interpreter runs it
    monkeypatch.setenv("MEMDIVER_ALLOWED_ROOTS",
                       os.pathsep.join([str(tmp_path), str(Path(sys.executable).parent),
                                       str(Path(sys.executable).resolve().parent)]))
    get_settings.cache_clear()
    try:
        client = TestClient(create_app())
        resp = client.post("/api/vol3/exec-view", json=_body(view, fake_vol, timeout_s=30))
        assert resp.status_code == 403 and "path.outside_sandbox" in resp.text and "the view's image" in resp.text
        good = _view(allowed / "ok")
        resp = client.post("/api/vol3/exec-view", json=_body(
            good, fake_vol, timeout_s=30, symbol_dirs=["/nonexistent-root/sym"]))
        assert resp.status_code == 403 and "path.outside_sandbox" in resp.text
    finally:
        get_settings.cache_clear()


def test_rest_exec_view_refuses_a_case_dir_outside_the_write_roots(monkeypatch, tmp_path, fake_vol):
    from fastapi.testclient import TestClient

    from memdiver.api.config import get_settings
    from memdiver.api.main import create_app
    allowed = tmp_path / "allowed"
    view = _view(allowed / "v", view=ViewKind.PROCESS, pid=9)
    outside = _case_with_plugin(tmp_path / "elsewhere")   # a real case with plugins, outside the roots
    monkeypatch.setenv("MEMDIVER_ALLOWED_ROOTS", os.pathsep.join([
        str(allowed), str(Path(fake_vol).parent), str(Path(sys.executable).parent),
        str(Path(sys.executable).resolve().parent)]))
    get_settings.cache_clear()
    try:
        resp = TestClient(create_app()).post("/api/vol3/exec-view", json={
            **_body(view, fake_vol, timeout_s=30), "plugin": "mine.Mine", "case_dir": str(outside)})
        assert resp.status_code == 403 and "path.outside_sandbox" in resp.text, resp.text
    finally:
        get_settings.cache_clear()


def test_rest_exec_view_job_refuses_a_non_case_dir_before_submitting(client, manager, tmp_path, fake_vol):
    view = _view(tmp_path / "case", view=ViewKind.PROCESS, pid=9)
    not_a_case = _write_root(tmp_path) / "plain"
    not_a_case.mkdir(parents=True)
    resp = client.post("/api/vol3/exec-view", json={
        **_body(view, fake_vol), "async": True, "case_dir": str(not_a_case)})
    assert 400 <= resp.status_code < 500 and "case.json" in resp.text, resp.text
    assert manager.submitted == []


def test_job_runner_calls_the_shared_function(tmp_path, fake_vol):
    from memdiver.app.pipeline.vol3_exec_view_task_runner import run_exec_view_job
    events = []
    ctx = SimpleNamespace(task_id="job1", emit=lambda kind, **kw: events.append(kind))
    view = _view(tmp_path / "case")
    out = run_exec_view_job({"task_root": str(tmp_path / "tasks"), "kwargs": {
        "plugin": "linux.dmcrypt", "view_path": view, "vol_bin": fake_vol,
        "vol_python": sys.executable, "read_roots": [str(tmp_path)]}}, ctx)
    assert out["summary"]["view"]["os_family"] == "linux"
    assert events == ["stage_start", "stage_end"]


def test_rest_plugin_listing_stays_compatible_and_details_on_request(client, monkeypatch):
    _no_stock(monkeypatch)
    plain = client.get("/api/vol3/plugins").json()
    assert set(plain["plugins"][0]) == {"name", "description", "version", "pid_argument"}
    detailed = client.get("/api/vol3/plugins", params={"detailed": "true"}).json()
    assert {p["source"] for p in detailed["plugins"]} == {"volatility3", "memdiver"}


def _cli(argv, capsys):
    from memdiver.cli import _build_parser, _cmd_vol3
    rc = _cmd_vol3(_build_parser().parse_args(["vol3", *argv]))
    captured = capsys.readouterr()
    return rc, captured.out, captured.err


def test_cli_exec_view_reaches_the_shared_function(tmp_path, fake_vol, capsys):
    view = _view(tmp_path / "case", view=ViewKind.PROCESS, pid=3)
    rc, out, _ = _cli(["exec", "--view-path", view, "--vol-bin", fake_vol, "--vol-python",
                       sys.executable, "memdiver.keyscan"], capsys)
    payload = json.loads(out)
    assert rc == 0 and payload["view"]["pid"] == 3
    assert _argv(payload)[-3:] == ["memdiver.keyscan", "--pid", "3"]


def test_cli_view_and_image_are_mutually_exclusive(tmp_path):
    from memdiver.cli import _build_parser
    with pytest.raises(SystemExit):
        _build_parser().parse_args(["vol3", "exec", "--view-path", "a.mdview", "-f", "x", "p"])
    with pytest.raises(SystemExit):
        _build_parser().parse_args(["vol3", "exec", "p"])


def test_mcp_exec_view_reaches_the_shared_function(tmp_path, fake_vol):
    pytest.importorskip("mcp")
    from memdiver.mcp_server.server import create_server
    tool = {t.name: t for t in create_server()._tool_manager.list_tools()}["vol3_exec_view"]
    result = tool.fn("linux.dmcrypt", _view(tmp_path / "case"), vol_bin=fake_vol,
                     vol_python=sys.executable)
    payload = result.payload if hasattr(result, "payload") else json.loads(result)
    assert payload["view"]["symbol_source"] == "view_profile"


# -- security review follow-ups ------------------------------------------------------

@pytest.mark.parametrize("pdb", [
    {"GUID": GUID, "age": 1, "database": "/tmp/evil"},
    {"GUID": GUID, "age": 1, "database": ".."},
    {"GUID": GUID, "age": 1, "database": "a/../../b"},
    {"GUID": "../../" + GUID, "age": 1, "database": "ntkrnlmp.pdb"},
    {"GUID": GUID, "age": "1/../..", "database": "ntkrnlmp.pdb"},
    {"GUID": GUID, "age": True, "database": "ntkrnlmp.pdb"},
])
def test_windows_pdb_fields_cannot_leave_the_symbol_dir(tmp_path, fake_vol, pdb):
    from memdiver.core.image import isf_os
    meta = {"format": "6.1.0", "windows": {"pdb": {**pdb, "machine_type": 34404}}}
    isf = _isf(tmp_path / "w.json", meta)
    assert isf_os.windows_pdb_identity(isf) is None
    with pytest.raises(ValueError):
        isf_os.windows_symbol_dir(isf, tmp_path / "work")
    assert not (tmp_path / "work").exists() and not Path("/tmp/evil").exists()
    view = _view(tmp_path / "v", isf="w.isf.json", meta=meta)
    assert _code(lambda: _run(view, fake_vol, plugin="windows.pslist")) == (
        "vol3.exec_view.no_profile", 400)


@pytest.mark.parametrize("pid", [-1, True, "7", 1.5])
def test_descriptor_pid_must_be_a_non_negative_integer(tmp_path, pid):
    path = tmp_path / "bad.mdview"
    body = {"image": "img.lime", "image_sha256": "0" * 64, "view": "process", "pid": pid,
            "profile": {"isf": "x.json"}}
    path.write_text("MEMDIVER-VIEW/1\n" + json.dumps(body), encoding="utf-8")
    assert _code(lambda: V.vol3_exec_view_result("memdiver.ssh", str(path)))[0] == (
        "vol3.exec_view.not_a_view")


def test_plugin_dirs_are_refused_before_they_are_scanned(tmp_path, fake_vol, monkeypatch):
    from memdiver.engine import vol3_plugin_scan
    scanned = []
    real = vol3_plugin_scan.scan_plugin_dir
    monkeypatch.setattr(vol3_plugin_scan, "scan_plugin_dir",
                        lambda root: scanned.append(Path(root)) or real(root))
    history = tmp_path / "case" / "vol3" / "history"
    history.mkdir(parents=True)
    view = _view(tmp_path / "v", view=ViewKind.PROCESS, pid=1)
    code, _ = _code(lambda: _run(view, fake_vol, plugin="x.Y", plugin_dirs=[str(history)]))
    assert code == "vol3.exec.history_dir" and scanned == []
    code, _ = _code(lambda: _run(view, fake_vol, plugin="x.Y",
                                 plugin_dirs=[str(tmp_path / "missing")]))
    assert code == "vol3.exec.not_found" and scanned == []


def test_preflight_refuses_name_dirs_and_launcher_before_a_job(tmp_path, monkeypatch):
    view = _view(tmp_path / "v")
    assert _code(lambda: V.preflight_exec_view("bad name;rm", view))[0] == (
        "vol3.exec.plugin_required")
    assert _code(lambda: V.preflight_exec_view(
        "linux.dmcrypt", view, plugin_dirs=[str(tmp_path / "nope")]))[0] == "vol3.exec.not_found"
    assert _code(lambda: V.preflight_exec_view(
        "linux.dmcrypt", view, symbol_dirs=[str(tmp_path / "nope")]))[0] == "vol3.exec.not_found"
    monkeypatch.setenv("PATH", str(tmp_path / "empty"))
    monkeypatch.delenv("MEMDIVER_VOL3_BIN", raising=False)
    assert _code(lambda: V.preflight_exec_view(
        "linux.dmcrypt", view, vol_bin=str(tmp_path / "no_vol")))[0] == "vol3.exec.no_launcher"


def test_cli_view_honours_no_memdiver_plugins(tmp_path, fake_vol, capsys):
    view = _view(tmp_path / "case")
    rc, out, _ = _cli(["exec", "--view-path", view, "--vol-bin", fake_vol, "--vol-python",
                       sys.executable, "--no-memdiver-plugins", "linux.dmcrypt"], capsys)
    argv = _argv(json.loads(out))
    assert rc == 0 and "-p" not in argv


def test_symlink_fallback_copies_atomically_and_only_when_unsupported(tmp_path, monkeypatch):
    import errno as _errno

    from memdiver.engine import vol3_subproc
    isf = _isf(tmp_path / "k.json", LINUX_META)

    def refuse(errno_value):
        def fake(self, target):
            raise OSError(errno_value, "nope")
        return fake

    monkeypatch.setattr(Path, "symlink_to", refuse(_errno.EPERM))
    root = vol3_subproc.isf_symbol_dir(isf, tmp_path / "a")
    (entry,) = (root / "linux").iterdir()
    assert not entry.is_symlink() and entry.read_bytes() == isf.read_bytes()
    monkeypatch.setattr(Path, "symlink_to", refuse(_errno.EIO))
    with pytest.raises(OSError):
        vol3_subproc.isf_symbol_dir(isf, tmp_path / "b")
    assert list((tmp_path / "b" / "linux").iterdir()) == []


@pytest.mark.parametrize("exists", [True, False])
def test_view_path_outside_the_roots_is_refused_identically(tmp_path, fake_vol, exists):
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    outside = tmp_path / "outside.mdview"
    if exists:
        outside.write_bytes(b"not a view")
    roots = [allowed.resolve()]
    run = _code(lambda: _run(str(outside), fake_vol, read_roots=roots))
    catalog = _code(lambda: V.vol3_plugin_catalog_result(view_path=str(outside), read_roots=roots))
    assert run == catalog == ("path.outside_sandbox", 403)

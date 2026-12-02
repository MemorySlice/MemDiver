"""The ``image`` view kind: a non-Linux (e.g. Windows) image analysed by ``vol`` subprocesses.

An image view names the image and its ISF but no address space. ``image open --view image``
writes it without building an in-process context (a Windows ISF would fail the Linux loader),
every in-process reader refuses it (``image_view_no_address_space``), and exec-view runs any
plugin on it with the Windows ``-s`` layout. The profile result carries ``os_family`` so a
client can choose the image view. Synthetic ISFs and a fake ``vol.py``; no corpus.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from memdiver.app import tools_image as ti
from memdiver.app import vol3_view_exec as V
from memdiver.core.image import context as C
from memdiver.core.image.view_descriptor import (NO_ADDRESS_SPACE, PagingSpec, ProfileRef,
                                                 ViewDescriptor, ViewKind, read_view_descriptor,
                                                 require_address_space)
from memdiver.core.service_errors import CapabilityError

from .test_vol3_exec_view import FAKE_VOL, GUID, LINUX_META, WINDOWS_META, _isf

SHA = "0" * 64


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


@pytest.fixture
def windows_image(tmp_path):
    """``(image, ISF)``: a tiny raw image and a Windows kernel ISF in vol's PDB naming."""
    image = tmp_path / "data" / "win10_x64.raw"
    image.parent.mkdir()
    image.write_bytes(b"\0" * 4096)
    return image, _isf(tmp_path / "data" / f"{GUID}-1.json.xz", WINDOWS_META)


@pytest.fixture
def no_in_process_context(monkeypatch):
    """Fail the test if anything builds an in-process Volatility context."""
    def refuse(*_a, **_k):
        raise AssertionError("an image view must never build an in-process context")
    monkeypatch.setattr(ti, "get_image_context", refuse)
    monkeypatch.setattr(C, "get_image_context", refuse)


def _open_image_view(image: Path, isf: Path, tmp_path: Path, **kwargs) -> dict:
    return ti.image_open_view_result(str(image), "image", isf=str(isf),
                                     case_dir=str(tmp_path / "case"), **kwargs).payload


# -- the descriptor ------------------------------------------------------------------

def test_image_view_needs_a_profile_and_takes_no_pid_or_paging():
    profile = ProfileRef("k.json.xz")
    with pytest.raises(ValueError, match="requires 'profile'"):
        ViewDescriptor("img.raw", SHA, ViewKind.IMAGE)
    with pytest.raises(ValueError, match="takes no 'pid'"):
        ViewDescriptor("img.raw", SHA, ViewKind.IMAGE, pid=4, profile=profile)
    with pytest.raises(ValueError, match="takes no 'paging'"):
        ViewDescriptor("img.raw", SHA, ViewKind.IMAGE, profile=profile,
                       paging=PagingSpec(0x1000, "x86_64", 48))


def test_image_view_round_trips(tmp_path):
    written = ViewDescriptor("img.raw", SHA, ViewKind.IMAGE, profile=ProfileRef("k.json.xz"))
    path = written.write(tmp_path / "img.image.mdview")
    assert json.loads(path.read_text().partition("\n")[2])["view"] == "image"
    assert read_view_descriptor(str(path))[1] == written


def test_in_process_readers_refuse_an_image_view(tmp_path, no_in_process_context):
    descriptor = ViewDescriptor("img.raw", SHA, ViewKind.IMAGE, profile=ProfileRef("k.json.xz"))
    for read in (lambda: require_address_space(descriptor),
                 lambda: C.adapter_for(descriptor, tmp_path / "v.mdview"),
                 lambda: ti._context_for(descriptor, tmp_path / "v.mdview")):
        with pytest.raises(CapabilityError) as caught:
            read()
        assert caught.value.code == NO_ADDRESS_SPACE
    for kind in (ViewKind.PHYSICAL, ViewKind.KERNEL):
        require_address_space(ViewDescriptor("i", SHA, kind, profile=ProfileRef("k")))


def test_dump_reader_refuses_an_image_view_on_open(tmp_path, windows_image, no_in_process_context):
    from memdiver.core.image.sources import Vol3LayerSource
    image, isf = windows_image
    view = _open_image_view(image, isf, tmp_path)["view_path"]
    with pytest.raises(CapabilityError) as caught:
        Vol3LayerSource(Path(view)).open()
    assert caught.value.code == NO_ADDRESS_SPACE


# -- image open --view image -------------------------------------------------------------

def test_open_image_view_with_a_windows_isf_writes_it_without_a_context(
        tmp_path, windows_image, no_in_process_context):
    image, isf = windows_image
    payload = _open_image_view(image, isf, tmp_path)
    view = Path(payload["view_path"])
    assert view.parent == tmp_path / "case" / "views"
    assert view.name.startswith("win10_x64.image.isf-") and view.suffix == ".mdview"
    descriptor = payload["descriptor"]
    assert descriptor["view"] == "image" and "pid" not in descriptor and "paging" not in descriptor
    assert descriptor["profile"]["isf"] == str(isf.resolve())


def test_open_image_view_refusals(tmp_path, windows_image, no_in_process_context):
    image, isf = windows_image
    cases = [({"pid": 4}, "pid_not_allowed"),
             ({"no_profile": True}, "no_profile_view"),
             ({"paging": {"pgd_phys": 4096, "arch": "x86_64"}}, "image_view_paging")]
    for extra, code in cases:
        with pytest.raises(CapabilityError) as caught:
            _open_image_view(image, isf, tmp_path, **extra)
        assert caught.value.code == code, extra
    with pytest.raises(CapabilityError) as caught:
        ti.image_open_view_result(str(image), "image", case_dir=str(tmp_path / "case"))
    assert caught.value.code == "profile_required"


def test_kernel_view_on_a_windows_isf_still_names_the_image_view(windows_image):
    _image, isf = windows_image
    refusal = C._profile_os_mismatch(isf, "ValueError: Symbol type not in table")
    assert refusal is not None and refusal.code == C.PROFILE_OS_MISMATCH
    assert "view 'image'" in refusal.message


def test_profile_result_reports_the_os_family(tmp_path, windows_image):
    image, isf = windows_image
    found = ti.image_profile_result(str(image), str(isf), allow_pakunoda=False).payload
    assert found["status"] == "found" and found["os_family"] == "windows"
    linux = _isf(tmp_path / "vmlinux.isf.json", LINUX_META)
    assert ti.image_profile_result(str(image), str(linux),
                                   allow_pakunoda=False).payload["os_family"] == "linux"


def test_image_job_runner_opens_an_image_view(tmp_path, windows_image, no_in_process_context):
    from memdiver.app.pipeline.image_task_runner import run_image_job
    image, isf = windows_image
    events = []
    ctx = SimpleNamespace(task_id="job1", emit=lambda kind, **kw: events.append(kind),
                          is_cancelled=lambda: False)
    out = run_image_job({"job": "open_view", "task_root": str(tmp_path / "tasks"), "args": {
        "image_path": str(image), "view": "image", "isf": str(isf),
        "case_dir": str(tmp_path / "case")}}, ctx)
    assert out["summary"]["descriptor"]["view"] == "image"
    assert events[0] == "stage_start" and events[-1] == "stage_end"


def test_cli_image_open_accepts_the_image_view():
    from memdiver.cli import _build_parser
    args = _build_parser().parse_args(["image", "open", "img.raw", "--view", "image",
                                       "--isf", "k.json.xz"])
    assert args.view == "image"


# -- exec-view on an image view ---------------------------------------------------------

def _exec(view: str, fake_vol: str, plugin: str, **kwargs) -> dict:
    return V.vol3_exec_view_result(plugin, view, vol_bin=fake_vol, vol_python=sys.executable,
                                   **kwargs).payload


def test_exec_view_runs_windows_plugins_on_an_image_view(tmp_path, windows_image, fake_vol,
                                                         no_in_process_context):
    image, isf = windows_image
    view = _open_image_view(image, isf, tmp_path)["view_path"]
    payload = _exec(view, fake_vol, "windows.pslist", read_roots=[tmp_path.resolve()])
    argv = payload["rows"][0]["argv"]
    assert argv[argv.index("-f") + 1] == str(image.resolve())
    symdir = Path(argv[argv.index("-s") + 1])
    assert (symdir / "windows" / "ntkrnlmp.pdb" / f"{GUID}-1.json.xz").is_symlink()
    assert argv[-1] == "windows.pslist"
    assert payload["view"]["os_family"] == "windows" and payload["view"]["pid"] is None
    held_out = _exec(view, fake_vol, "memdiver.ssh.SSHKeys", args=["--pid", "5996"])
    assert held_out["rows"][0]["argv"][-5:] == ["memdiver.ssh.SSHKeys", "--pid", "5996", "--view", "rows"]
    assert held_out["view"]["pid_flag"] is None


def test_exec_view_refuses_an_image_view_outside_the_read_roots(tmp_path, windows_image, fake_vol):
    image, isf = windows_image
    view = _open_image_view(image, isf, tmp_path)["view_path"]
    with pytest.raises(CapabilityError) as caught:
        _exec(view, fake_vol, "windows.pslist", read_roots=[(tmp_path / "case").resolve()])
    assert caught.value.code == "path.outside_sandbox"


def test_catalog_of_an_image_view_lists_windows_plugins(tmp_path, windows_image, monkeypatch):
    from memdiver.app import tools_vol3
    from memdiver.core.service_result import ServiceResult
    image, isf = windows_image
    view = _open_image_view(image, isf, tmp_path)["view_path"]
    monkeypatch.setattr(tools_vol3, "vol3_plugins_result", lambda family: ServiceResult.ok(
        {"plugins": [{"name": f"{family}.pslist.PsList"}]}))
    payload = V.vol3_plugin_catalog_result(view_path=view).payload
    assert payload["os_family"] == "windows" and payload["target"] == "image"
    assert payload["plugins"][0]["name"] == "windows.pslist.PsList"
    assert any(p["name"].startswith("memdiver.ssh") for p in payload["plugins"])


def test_preview_of_an_image_view_reads_only_the_descriptor(tmp_path, windows_image,
                                                            no_in_process_context):
    from memdiver.app.image_preview import image_view_preview
    image, isf = windows_image
    view = _open_image_view(image, isf, tmp_path)["view_path"]
    preview = image_view_preview(view, None)
    assert preview["view_kind"] == "image" and preview["view"]["kind"] == "image"
    assert preview["view"]["has_profile"] is True and preview["regions"] == []


def test_ram_map_refuses_an_image_view(tmp_path, windows_image, no_in_process_context):
    from memdiver.app.tools_ram_map import ram_map_inputs
    from memdiver.core.image import ram_map
    from memdiver.core.image.ram_map_navigation import resolve
    image, isf = windows_image
    view = _open_image_view(image, isf, tmp_path)["view_path"]
    case = tmp_path / "case"
    for read in (lambda: ram_map_inputs(view, Path, lambda p: p),
                 lambda: ram_map.coverage(view), lambda: ram_map.page_bytes(view, 0),
                 lambda: ram_map.index_path(view, case),
                 lambda: resolve(view, case, 0, 16, None)):
        with pytest.raises(CapabilityError) as caught:
            read()
        assert caught.value.code == NO_ADDRESS_SPACE


# -- MCP parity: vol3_exec_view takes the case whose plugins join -p ---------------------

def _mcp_exec_view():
    pytest.importorskip("mcp")
    from memdiver.mcp_server.server import create_server
    return {t.name: t for t in create_server()._tool_manager.list_tools()}["vol3_exec_view"].fn


def _payload(result):
    return result.payload if hasattr(result, "payload") else json.loads(result)


def test_mcp_exec_view_adds_the_case_plugins(tmp_path, windows_image, fake_vol, monkeypatch):
    from memdiver.analysis.case import Case
    from memdiver.api.config import get_settings
    monkeypatch.delenv("MEMDIVER_ALLOWED_ROOTS", raising=False)
    get_settings.cache_clear()
    image, isf = windows_image
    view = _open_image_view(image, isf, tmp_path)["view_path"]
    case = Case.init(tmp_path / "cases" / "c1").dir
    (case / "vol3" / "plugins").mkdir(parents=True)
    payload = _payload(_mcp_exec_view()("windows.pslist", view, vol_bin=fake_vol,
                                        vol_python=sys.executable, case_dir=str(case)))
    argv = payload["rows"][0]["argv"]
    assert str(case / "vol3" / "plugins") in argv[argv.index("-p") + 1]


def test_mcp_exec_view_refuses_a_case_outside_the_sandbox(tmp_path, windows_image, fake_vol,
                                                          monkeypatch):
    image, isf = windows_image
    view = _open_image_view(image, isf, tmp_path)["view_path"]
    from memdiver.api.config import get_settings
    monkeypatch.setenv("MEMDIVER_ALLOWED_ROOTS", str(tmp_path))
    get_settings.cache_clear()   # the settings are cached: the sandbox must see this root
    try:
        answer = _mcp_exec_view()("windows.pslist", view, vol_bin=fake_vol, vol_python=sys.executable,
                                  case_dir="/nonexistent-root/case")
    finally:
        get_settings.cache_clear()
    assert "path.outside_sandbox" in str(answer), answer

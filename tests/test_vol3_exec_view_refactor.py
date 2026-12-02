"""Shared helpers behind ``vol3 exec-view``: view admission, symbol-dir layout, pid flag,
the task-runner error event and the export pruning."""

from __future__ import annotations

import os
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from memdiver.app import vol3_exports
from memdiver.app import vol3_view_exec as V
from memdiver.app.pipeline.progress_emitter import emit_capability_error
from memdiver.app.view_admission import admit_view_files, admit_view_target
from memdiver.core.image import isf_os
from memdiver.core.image.view_descriptor import ViewKind
from memdiver.core.path_sandbox import path_denial
from memdiver.core.service_errors import CapabilityError, ErrorCategory
from memdiver.engine.vol3_subproc import has_flag

from tests.test_vol3_exec_view import _isolated_home, _view  # noqa: F401


def _view_without(directory: Path, missing: str, **kwargs) -> str:
    """A view whose *missing* file (``img.lime`` or ``vmlinux.isf.json``) is gone."""
    view = _view(directory, **kwargs)
    (directory / missing).unlink()
    return view


def _refusal_of(call):
    with pytest.raises(CapabilityError) as caught:
        call()
    return caught.value.code, caught.value.category


# -- view admission -------------------------------------------------------------------

def test_admit_view_files_allows_an_image_view_only_when_asked(tmp_path):
    view = _view(tmp_path / "v", view=ViewKind.IMAGE)
    assert admit_view_files(view, Path, address_space=False)[1].view is ViewKind.IMAGE
    assert _refusal_of(lambda: admit_view_files(view, Path))[0] == "image_view_no_address_space"


def test_admit_view_files_reports_a_missing_image_and_profile(tmp_path):
    gone = _view_without(tmp_path / "g", "img.lime")
    assert _refusal_of(lambda: admit_view_files(gone, Path)) == (
        "image_not_found", ErrorCategory.NOT_FOUND)
    no_isf = _view_without(tmp_path / "n", "vmlinux.isf.json")
    assert _refusal_of(lambda: admit_view_files(no_isf, Path))[0] == "isf_not_found"


def test_admission_refuses_before_it_checks_existence(tmp_path):
    view = _view_without(tmp_path / "v", "img.lime")

    def deny(path, what):
        raise path_denial(f"the view's {what} is outside")

    descriptor = V._read_view(view)
    code, _ = _refusal_of(lambda: admit_view_target(Path(view), descriptor[1], deny))
    assert code == "path.outside_sandbox"   # not image_not_found: a denied path is never probed


# -- symbol dir -----------------------------------------------------------------------

def test_isf_symbol_dir_for_lays_out_by_family(tmp_path):
    isf = tmp_path / "x.isf.json"
    isf.write_text("{}", encoding="utf-8")
    for family, folder in ((None, "linux"), ("linux", "linux"), ("mac", "mac")):
        root = isf_os.isf_symbol_dir_for(isf, tmp_path / f"w-{folder}", family)
        assert (root / folder).is_dir() and len(list((root / folder).iterdir())) == 1
    with pytest.raises(ValueError):
        isf_os.isf_symbol_dir_for(isf, tmp_path / "w-win", isf_os.OS_WINDOWS)


# -- pid flag -------------------------------------------------------------------------

@pytest.mark.parametrize("args,expected", [
    (["--pid", "4"], True), (["--pids=4,5"], True), (["--pidx"], False),
    (["--filter", "pid"], False), ([], False)])
def test_has_flag(args, expected):
    assert has_flag(args, ("--pid", "--pids")) is expected


# -- task runner error event ----------------------------------------------------------

def test_emit_capability_error_carries_code_and_category():
    events = []
    ctx = SimpleNamespace(emit=lambda kind, **kw: events.append((kind, kw)))
    exc = CapabilityError("nope", category=ErrorCategory.NOT_FOUND, code="image_not_found")
    raised = emit_capability_error(ctx, exc)
    assert isinstance(raised, ValueError) and str(raised) == "nope"
    assert events == [("error", {"error": "nope",
                                 "extra": {"code": "image_not_found", "category": "NOT_FOUND"}})]


# -- export pruning -------------------------------------------------------------------

def _run(root: Path, name: str, size: int, age_s: float) -> Path:
    directory = root / name
    directory.mkdir(parents=True)
    (directory / "f.bin").write_bytes(b"x" * size)
    stamp = time.time() - age_s
    os.utime(directory, (stamp, stamp))
    return directory


def test_new_run_prunes_runs_older_than_the_age_limit(tmp_path):
    root = vol3_exports.exports_root()
    old = _run(root, "a" * 32, 10, vol3_exports.EXPORT_MAX_AGE_S + 60)
    fresh = _run(root, "b" * 32, 10, 60)
    foreign = _run(root, "keep-me", 10, vol3_exports.EXPORT_MAX_AGE_S + 60)
    run_id, current = vol3_exports.new_export_run()
    assert not old.exists() and fresh.exists() and foreign.exists() and current.is_dir()
    assert run_id == current.name


def test_new_run_prunes_oldest_first_above_the_size_cap(tmp_path, monkeypatch):
    monkeypatch.setattr(vol3_exports, "EXPORT_MAX_TOTAL_BYTES", 150)
    root = vol3_exports.exports_root()
    oldest = _run(root, "1" * 32, 100, 30000)
    middle = _run(root, "2" * 32, 100, 20000)
    newest = _run(root, "3" * 32, 100, 10000)
    _, current = vol3_exports.new_export_run()
    assert not oldest.exists() and not middle.exists() and newest.exists() and current.is_dir()


def test_pruning_spares_an_active_run_and_a_young_run(tmp_path, monkeypatch):
    monkeypatch.setattr(vol3_exports, "EXPORT_MAX_TOTAL_BYTES", 10)
    root = vol3_exports.exports_root()
    active = _run(root, "4" * 32, 100, 30000)
    vol3_exports._active_marker(active).touch()
    young = _run(root, "5" * 32, 100, 60)
    done = _run(root, "6" * 32, 100, 30000)
    vol3_exports.new_export_run()
    assert active.exists() and young.exists() and not done.exists()
    vol3_exports.finish_export_run(active)
    vol3_exports.new_export_run()
    assert not active.exists() and young.exists()


def test_run_exports_tolerates_a_removed_directory(tmp_path):
    from memdiver.app import vol3_view_exec as V
    gone = tmp_path / ("7" * 32)
    assert V._run_exports("7" * 32, gone) == []


def test_pruning_never_follows_a_symlinked_run(tmp_path):
    root = vol3_exports.exports_root()
    root.mkdir(parents=True)
    target = tmp_path / "elsewhere"
    target.mkdir()
    (target / "f").write_text("x")
    link = root / ("c" * 32)
    link.symlink_to(target, target_is_directory=True)
    os.utime(link, (1, 1), follow_symlinks=False)
    vol3_exports.new_export_run()
    assert (target / "f").exists()


# -- stock catalogue memo -------------------------------------------------------------

def test_the_stock_catalogue_is_built_once_per_os_family(monkeypatch):
    from memdiver.app import tools_vol3
    from memdiver.engine import vol3_runner

    class Plugin:
        __module__ = "volatility3.plugins.linux.fake"
        __doc__ = "A fake plugin."

        @classmethod
        def get_requirements(cls):
            return []

    loads = []
    monkeypatch.setattr(vol3_runner, "_plugin_classes", lambda: loads.append(1) or [Plugin])
    vol3_runner._stock_catalogue.cache_clear()
    tools_vol3._stock_plugin_entries.cache_clear()
    try:
        first = tools_vol3.vol3_plugins_result("linux").payload
        first["plugins"][0]["name"] = "mutated"         # a caller's edit never reaches the memo
        again = tools_vol3.vol3_plugins_result("linux").payload
        assert again["plugins"][0]["name"] == "linux.fake.Plugin" and len(loads) == 1
        assert vol3_runner.resolve_plugin("linux.fake").name == "linux.fake.Plugin"
        assert len(loads) == 1
    finally:
        vol3_runner._stock_catalogue.cache_clear()
        tools_vol3._stock_plugin_entries.cache_clear()


def test_the_exec_view_job_emits_the_refusal_code_and_category(tmp_path):
    from memdiver.app.pipeline.vol3_exec_view_task_runner import run_exec_view_job

    events = []
    ctx = SimpleNamespace(task_id="job1", emit=lambda kind, **kw: events.append((kind, kw)))
    missing = str(tmp_path / "nope.mdview")
    with pytest.raises(ValueError):
        run_exec_view_job({"kwargs": {"plugin": "linux.dmcrypt", "view_path": missing}}, ctx)
    kind, fields = events[-1]
    assert kind == "error" and fields["extra"] == {"code": "view_not_found", "category": "NOT_FOUND"}

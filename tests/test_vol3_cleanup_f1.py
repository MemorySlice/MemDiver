"""F1 cleanup: one ISF symbol-dir helper, one VolSpec build, bounded parallel referee, safe default."""

from __future__ import annotations

import errno
import json
import os
import threading
import time
from pathlib import Path

import pytest

from memdiver.core.service_errors import CapabilityError
from memdiver.engine import vol3_referee as ref
from memdiver.engine import vol3_subproc as sub
from memdiver.engine.vol3_subproc import VolRun


# -- 1. isf_symbol_dir ------------------------------------------------------------------

def test_equal_file_names_in_different_dirs_do_not_collide(tmp_path):
    a, b = tmp_path / "a" / "k.isf.json", tmp_path / "b" / "k.isf.json"
    for path, text in ((a, "A"), (b, "B")):
        path.parent.mkdir()
        path.write_text(text)
    root = sub.isf_symbol_dir(a, tmp_path / "sym")
    assert sub.isf_symbol_dir(b, tmp_path / "sym") == root
    entries = sorted((root / "linux").iterdir())
    assert len(entries) == 2
    assert sorted(e.read_text() for e in entries) == ["A", "B"]


def test_copy_fallback_when_symlinks_fail(tmp_path, monkeypatch):
    isf = tmp_path / "x.isf.json"
    isf.write_text("{}")

    def refuse(self, *a, **k):  # the errno a filesystem without symlinks gives
        raise OSError(errno.EPERM, "no symlinks here")

    monkeypatch.setattr(Path, "symlink_to", refuse)
    root = sub.isf_symbol_dir(isf, tmp_path / "sym")
    [entry] = (root / "linux").iterdir()
    assert not entry.is_symlink() and entry.read_text() == "{}"


def test_symlink_failure_via_os_symlink_also_copies(tmp_path, monkeypatch):
    isf = tmp_path / "x.json"
    isf.write_text("{}")
    monkeypatch.setattr(os, "symlink", lambda *a, **k: (_ for _ in ()).throw(OSError(errno.ENOTSUP, "no")))
    [entry] = (sub.isf_symbol_dir(isf, tmp_path / "s") / "linux").iterdir()
    assert not entry.is_symlink()


def test_isf_symbol_dir_is_idempotent_and_names_a_suffix(tmp_path):
    isf = tmp_path / "plain"
    isf.write_text("{}")
    first = sub.isf_symbol_dir(isf, tmp_path / "sym")
    second = sub.isf_symbol_dir(isf, tmp_path / "sym")
    assert first == second == tmp_path / "sym"
    [entry] = (first / "linux").iterdir()
    assert entry.name.endswith(".json") and entry.is_symlink()


def test_synth_wrapper_delegates(tmp_path):
    from memdiver.app.vol3_synth import _synth_isf_symbol_dir
    isf = tmp_path / "i.isf.json"
    isf.write_text("{}")
    root = _synth_isf_symbol_dir(isf.resolve(), tmp_path / "r")
    assert [e.name for e in (root / "linux").iterdir()] == [sub.isf_link_name(isf.resolve())]


# -- 2. one VolSpec build -----------------------------------------------------------------

def _capture(tmp_path, stem="cap1"):
    corpus = tmp_path / "corpus"
    corpus.mkdir(exist_ok=True)
    image, isf = corpus / f"{stem}.lime", corpus / f"{stem}.isf.json"
    image.write_bytes(b"\0")
    isf.write_text("{}")
    return ref.Capture(stem, image.resolve(), corpus / f"{stem}.secrets.json", isf.resolve())


def test_referee_argv_matches_the_hand_built_spec(tmp_path):
    import hashlib
    work = (tmp_path / "work").resolve()
    work.mkdir()
    cap = _capture(tmp_path)
    plug = (tmp_path / "plug").resolve()
    plug.mkdir()
    target, tree = ref.PluginTarget("fake.Plugin", (plug,)), ref.Tree("stock", "L1")
    got = ref._vol_spec(target, cap, tree, work, ["--pid", "5"])

    digest = hashlib.sha256(cap.stem.encode()).hexdigest()[:12]
    link = work / f"sym-{digest}" / "linux" / sub.isf_link_name(cap.isf)
    assert link.is_symlink()
    old = sub.VolSpec(plugin="fake.Plugin", image=str(cap.image.resolve()), plugin_dirs=[str(plug)],
                      symbol_dirs=[str(work / f"sym-{digest}")], plugin_args=("--pid", "5"),
                      output_dir=str(work / f"out-stock-{digest}"),
                      cache_path=str(work / f"cache-stock-{digest}"))
    assert got._options(with_cache=True) == old._options(with_cache=True)
    assert got.display_command() == old.display_command()


# -- 3. bounded parallelism --------------------------------------------------------------

def _corpus(tmp_path, n):
    root = tmp_path / "corpus"
    root.mkdir()
    for i in range(n):
        (root / f"c{i}.lime").write_bytes(b"\0")
        (root / f"c{i}.isf.json").write_text("{}")
        (root / f"c{i}.secrets.json").write_text(json.dumps(
            {"schema": "memdiver-secrets-gt/1", "dmcrypt": [{"name": "a", "volume_key_hex": "11" * 32}]}))
    return root


class _Tracker:
    def __init__(self, delay=0.03):
        self.lock, self.active, self.peak, self.caches, self.delay = threading.Lock(), 0, 0, [], delay

    def __call__(self, launcher, spec, *, timeout):
        with self.lock:
            self.active += 1
            self.peak = max(self.peak, self.active)
            self.caches.append(spec.cache_path)
        time.sleep(self.delay)
        with self.lock:
            self.active -= 1
        return VolRun(argv=("vol",), returncode=0, rows=[], stderr_tail="", framework=None)


def _run(tmp_path, n, workers):
    spec = ref.parse_spec(dict(ref.BUILTIN_SPECS["linux.dmcrypt"]))
    runner = _Tracker()
    trees = [ref.Tree("stock", "L1"), ref.Tree("alt", "L2")]
    payload = ref.referee_corpus(ref.PluginTarget("p.P", ()), spec, _corpus(tmp_path, n), trees,
                                 tmp_path / "work", runner=runner, workers=workers)
    return payload, runner


def test_parallel_referee_keeps_order_and_all_results(tmp_path):
    payload, runner = _run(tmp_path, 4, workers=3)
    order = [(r["capture"], r["tree"]) for r in payload["captures"]]
    assert order == [(f"c{i}", t) for i in range(4) for t in ("stock", "alt")]
    assert len(set(runner.caches)) == 8  # every (capture x tree) run has its own vol cache dir


def test_parallel_referee_concurrency_is_bounded(tmp_path):
    _payload, runner = _run(tmp_path, 4, workers=2)
    assert 1 <= runner.peak <= 2
    (tmp_path / "s").mkdir()
    _payload, serial = _run(tmp_path / "s", 3, workers=1)
    assert serial.peak == 1


def test_default_workers_is_min_two_cpus(monkeypatch):
    monkeypatch.setattr(os, "cpu_count", lambda: 1)
    assert ref.default_workers() == 1
    monkeypatch.setattr(os, "cpu_count", lambda: 16)
    assert ref.default_workers() == 2


def test_matrix_workers_flag_is_honoured(monkeypatch):
    import importlib.util
    import sys
    spec = importlib.util.spec_from_file_location(
        "vol3_matrix_f1", Path(__file__).resolve().parents[1] / "scripts" / "vol3_matrix.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["vol3_matrix_f1"] = mod
    spec.loader.exec_module(mod)
    seen = []
    real = mod.ThreadPoolExecutor
    monkeypatch.setattr(mod, "ThreadPoolExecutor", lambda max_workers: seen.append(max_workers) or real(max_workers))
    mod.run_matrix([], [], [], None, None, workers=5)
    assert seen == [5]


# -- 4. safe referee default -----------------------------------------------------------

def test_a_surface_that_forgets_the_flag_cannot_use_plugin_files(tmp_path):
    from memdiver.app.tools_vol3_referee import referee_result
    plugin = tmp_path / "evil.py"
    plugin.write_text("class P(object):\n    pass\n")
    with pytest.raises(CapabilityError) as exc:
        referee_result(str(plugin), str(tmp_path), {"secret_path": "a", "row_key_column": "K"})
    assert exc.value.code == "vol3.referee.plugin_file"


def test_cli_passes_allow_plugin_files_explicitly(monkeypatch):
    seen = {}

    def fake(*a, **k):
        from memdiver.core.service_result import ServiceResult
        seen.update(k)
        return ServiceResult.ok({"table": "t", "ok": True})

    monkeypatch.setattr("memdiver.app.tools_vol3_referee.referee_result", fake)
    import argparse
    from memdiver.cli import vol3 as cli_vol3
    args = argparse.Namespace(plugin="p", corpus="c", spec=None, vol_bin=None, pid_filter=[], timeout=1.0,
                              capture_filter=[], plugin_dirs=[], alt_vol=None, vol_python=None,
                              workers=None, output=None, format="json")
    try:
        cli_vol3._cmd_vol3_referee(args)
    except Exception:
        pass
    assert seen.get("allow_plugin_files") is True


class _WinSymlinkDenied(OSError):
    """An OSError as Windows raises it without the symlink privilege (no usable errno)."""

    def __init__(self):
        super().__init__(0, "A required privilege is not held by the client")
        self.winerror = 1314


@pytest.mark.parametrize("error", [_WinSymlinkDenied(), OSError(errno.EACCES, "denied"),
                                   OSError(errno.EINVAL, "invalid")])
def test_isf_symbol_dir_copies_when_symlinks_are_unavailable(tmp_path, monkeypatch, error):
    isf = tmp_path / "x.isf.json"
    isf.write_text("{}")

    def refuse(self, *_a, **_k):
        raise error

    monkeypatch.setattr(Path, "symlink_to", refuse)
    work = sub.isf_symbol_dir(isf, tmp_path / "work")
    copied = list((work / "linux").iterdir())
    assert len(copied) == 1 and not copied[0].is_symlink() and copied[0].read_text() == "{}"

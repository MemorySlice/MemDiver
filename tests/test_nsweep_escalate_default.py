"""The standalone n-sweep escalates by default on every surface, and can be turned off.

* Engine ``run_nsweep``, library ``n_sweep``, MCP ``n_sweep`` and the CLI
  ``n-sweep --escalate`` all default to ``DEFAULT_ESCALATE`` (on).
* Every surface keeps an explicit off switch (``escalate=False`` /
  ``--no-escalate``) and forwards it unchanged.
* The pipeline's own ``nsweep`` stage never escalates: the run's ``escalate``
  stage owns the floor-free fall-through.
"""

from __future__ import annotations

import argparse
import inspect
from typing import Any, Dict

import pytest

from memdiver.app.vocabulary import DEFAULT_ESCALATE
from tests.test_pipeline_runner import _FakeCtx


def _default(fn, name: str) -> Any:
    return inspect.signature(fn).parameters[name].default


def _mcp_n_sweep():
    pytest.importorskip("mcp")
    from memdiver.mcp_server.server import create_server

    return {t.name: t.fn for t in create_server()._tool_manager.list_tools()}["n_sweep"]


def _cli_args(*extra: str) -> argparse.Namespace:
    from memdiver.cli import _build_parser

    return _build_parser().parse_args(
        ["n-sweep", "--runs-dir", "r", "--oracle", "o.py", "--output-dir", "o", *extra])


def test_every_n_sweep_surface_defaults_to_the_shared_escalate():
    from memdiver.app import tools_n_sweep
    from memdiver.engine.nsweep import run_nsweep

    defaults = {
        "engine": _default(run_nsweep, "escalate"),
        "library": _default(tools_n_sweep.n_sweep, "escalate"),
        "mcp": _default(_mcp_n_sweep(), "escalate"),
        "cli": _cli_args().escalate,
    }
    assert DEFAULT_ESCALATE is True
    assert set(defaults.values()) == {DEFAULT_ESCALATE}, defaults


def test_cli_accepts_escalate_and_no_escalate():
    assert _cli_args("--escalate").escalate is True
    assert _cli_args("--no-escalate").escalate is False


def _run_cli(monkeypatch, tmp_path, *extra: str) -> Dict[str, Any]:
    from memdiver.app import tools_pipeline
    from memdiver.cli.pipeline import _cmd_n_sweep

    (tmp_path / "run_1").mkdir(exist_ok=True)
    (tmp_path / "run_1" / "d.msl").write_bytes(b"x")
    captured: Dict[str, Any] = {}

    def _fake(**kwargs):
        captured.update(kwargs)
        return {"headline": "h", "report_json": "j", "report_md": "m",
                "report_html": "h", "first_hit_n": None}

    monkeypatch.setattr(tools_pipeline, "n_sweep", _fake)
    from memdiver.cli import _build_parser

    args = _build_parser().parse_args(
        ["n-sweep", "--runs-dir", str(tmp_path), "--oracle", "o.py",
         "--output-dir", str(tmp_path / "out"), *extra])
    _cmd_n_sweep(args)
    return captured


def test_cli_forwards_the_default_and_the_off_switch(monkeypatch, tmp_path):
    assert _run_cli(monkeypatch, tmp_path)["escalate"] is True
    assert _run_cli(monkeypatch, tmp_path, "--no-escalate")["escalate"] is False


def test_mcp_forwards_escalate_off(monkeypatch):
    from memdiver.app import tools_pipeline

    captured: Dict[str, Any] = {}
    monkeypatch.setattr(tools_pipeline, "n_sweep", lambda **kw: captured.update(kw) or {})
    fn = _mcp_n_sweep()
    fn(source_paths=["a", "b"], output_dir="o", n_values=[2], oracle_path="x.py")
    assert captured["escalate"] is True
    fn(source_paths=["a", "b"], output_dir="o", n_values=[2], oracle_path="x.py",
       escalate=False)
    assert captured["escalate"] is False


def test_library_forwards_escalate_to_the_engine(monkeypatch, tmp_path):
    """The library hands its ``escalate`` to ``run_nsweep`` unchanged (default and off)."""
    from memdiver.app import tools_n_sweep
    from memdiver.engine import nsweep as nsweep_mod
    from tests.test_nsweep import _diluted_dumps

    seen = []
    real = nsweep_mod.run_nsweep

    def _spy(*args, **kwargs):
        seen.append(kwargs["escalate"])
        return real(*args, **kwargs)

    monkeypatch.setattr(nsweep_mod, "run_nsweep", _spy)
    sources = _diluted_dumps()
    paths = []
    for index, src in enumerate(sources):
        path = tmp_path / f"d{index}.bin"
        path.write_bytes(src.read_all())
        paths.append(str(path))
    oracle = tmp_path / "oracle.py"
    oracle.write_text(f"T = bytes.fromhex({sources[0].read_all()[256:288].hex()!r})\n"
                      "def verify(c):\n    return c == T\n")
    oracle.chmod(0o600)
    common = dict(source_paths=paths, n_values=[3, 4], oracle_path=str(oracle),
                  reduce_kwargs={"min_variance": 3000.0, "alignment": 8,
                                 "entropy_threshold": 4.0, "min_region": 16},
                  stride=8, region_filter="all")
    on = tools_n_sweep.n_sweep(output_dir=str(tmp_path / "on"), **common)
    off = tools_n_sweep.n_sweep(output_dir=str(tmp_path / "off"), escalate=False, **common)
    assert seen == [True, False]
    assert on["escalation"]["verdict"] == "FLOOR_WAS_TOO_HIGH"
    assert "escalation" not in off


def test_the_pipeline_nsweep_stage_never_escalates(tmp_path):
    from unittest.mock import patch

    from memdiver.app.pipeline import pipeline_runner

    captured: Dict[str, Any] = {}

    def _fake_run_producer(_producer, **kwargs):
        captured.update(kwargs)
        return {}

    with patch.object(pipeline_runner, "_run_producer", _fake_run_producer), \
            patch.object(pipeline_runner, "register_artifact"), \
            patch.object(pipeline_runner, "_producer_sink", return_value=None):
        try:
            pipeline_runner._run_nsweep(
                [], tmp_path / "oracle.py", {"n_values": [2, 3]},
                ctx=_FakeCtx(),
                artifact_dir=tmp_path, artifacts=[],
            )
        except (FileNotFoundError, OSError, ValueError):
            pass  # report.json read-back; the producer call already happened
    assert captured["escalate"] is False

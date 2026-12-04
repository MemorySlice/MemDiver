"""The Android Scudo chunk method as a first-class ``pipeline run`` method.

The twin of ``tests/test_pipeline_go_heap_surfaces.py`` for the
``pipeline.search_reduce_android`` capability, which the REST pipeline already
reached through its ``scudo`` params:

* the vocabulary (``scudo`` is a pipeline method, appended last) and the
  registry (MCP is now a surface, the parity gap is closed);
* the library ``pipeline_run(method="scudo")`` and ``method="auto"`` on an
  Android Scudo cohort, with the shared ``scudo.*`` option refusals;
* the CLI ``pipeline run --method scudo``;
* the MCP ``search_reduce_scudo`` tool.

The dumps are the synthetic Android ``.msl`` runs of
``tests/fixtures/generate_scudo_msl_fixtures.py`` (real allocator detection,
no monkeypatch).
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Dict, List

import pytest

from memdiver.app import tools_pipeline_android as android
from memdiver.core.service_errors import CapabilityError
from tests.fixtures.generate_scudo_msl_fixtures import (
    android_secret,
    android_secret_user_va,
    write_android_scudo_runs,
)

N_RUNS = 3


@pytest.fixture(scope="module")
def scudo_runs(tmp_path_factory) -> List[str]:
    return [str(p) for p in write_android_scudo_runs(tmp_path_factory.mktemp("scudo"), N_RUNS)]


@pytest.fixture
def oracle(tmp_path) -> str:
    path = tmp_path / "oracle.py"
    path.write_text(
        f"KEY = bytes.fromhex({android_secret(0).hex()!r})\n"
        "def verify(candidate):\n"
        "    return candidate[:len(KEY)] == KEY\n"
    )
    os.chmod(path, 0o600)
    return str(path)


def _mcp_tool(name):
    pytest.importorskip("mcp")
    from memdiver.mcp_server.server import create_server

    return {t.name: t for t in create_server()._tool_manager.list_tools()}[name]


def _secret_regions(candidates: Dict[str, Any]) -> List[Dict[str, Any]]:
    secret_va = android_secret_user_va(0)
    return [
        r
        for r in candidates["regions"]
        if int(r["va"], 16) <= secret_va < int(r["va"], 16) + r["length"]
    ]


# ---------------------------------------------------------------------------
# vocabulary / registry
# ---------------------------------------------------------------------------


def test_scudo_is_the_last_pipeline_method():
    from memdiver.app.tools_pipeline_run import PIPELINE_METHODS
    from memdiver.app.vocabulary import PIPELINE_METHOD_CHOICES, SCUDO_ALLOCATOR_CHOICES

    assert PIPELINE_METHOD_CHOICES == ("auto", "positional", "windows_heap", "go_heap", "scudo")
    assert PIPELINE_METHODS == PIPELINE_METHOD_CHOICES
    assert SCUDO_ALLOCATOR_CHOICES == ("auto", "scudo")


def test_rest_reuses_the_shared_method_literal():
    import typing

    from memdiver.api.routers.pipeline import PipelineRunMethod
    from memdiver.app.vocabulary import PIPELINE_METHOD_CHOICES

    assert typing.get_args(PipelineRunMethod) == PIPELINE_METHOD_CHOICES


def test_the_capability_is_on_every_surface_like_its_twins():
    from memdiver.app.capabilities import CAPABILITIES, KNOWN_PARITY_GAPS

    caps = {c.name: c for c in CAPABILITIES}
    scudo = caps["pipeline.search_reduce_android"]
    assert scudo.surfaces == caps["pipeline.search_reduce_go_heap"].surfaces
    assert "mcp" in scudo.surfaces
    assert not {gap for gap in KNOWN_PARITY_GAPS if gap[0] == scudo.name}


def test_validate_scudo_dumps_is_the_public_name():
    assert android.validate_scudo_dumps is android._validate_scudo_dumps
    assert "validate_scudo_dumps" in android.__all__


# ---------------------------------------------------------------------------
# library pipeline_run
# ---------------------------------------------------------------------------


def _run(scudo_runs, oracle, out: Path, **kw) -> Dict[str, Any]:
    from memdiver.app.tools_pipeline_run import pipeline_run

    return pipeline_run(dump_paths=scudo_runs, output_dir=str(out), oracle_path=oracle, **kw)


@pytest.mark.parametrize(
    "method, source", [("scudo", "explicit"), (None, "auto"), ("auto", "auto")]
)
def test_library_runs_the_scudo_method(scudo_runs, oracle, tmp_path, method, source):
    result = _run(scudo_runs, oracle, tmp_path / "out", method=method)
    assert result["method_effective"] == "scudo"
    assert result["method_source"] == source
    assert result["verified_count"] >= 1
    assert result["plugin_path"] is None
    assert result["heap_policy_effective"] is None


def test_library_scudo_declining_the_plugin_is_neutral(scudo_runs, oracle, tmp_path):
    result = _run(scudo_runs, oracle, tmp_path / "out", emit=False, escalate=False)
    assert (result["method_effective"], result["method_source"]) == ("scudo", "auto")


@pytest.mark.parametrize(
    "kw, code",
    [
        ({"nsweep_n_values": [2]}, android.UNSUPPORTED_OPTION_CODE),
        ({"escalate": True}, android.UNSUPPORTED_OPTION_CODE),
        ({"region_filter": "heap"}, android.UNSUPPORTED_OPTION_CODE),
        ({"reduce_kwargs": {"order": "offset"}}, android.UNSUPPORTED_OPTION_CODE),
        ({"emit": True, "emit_template": "anchor"}, android.PLUGIN_UNSUPPORTED_CODE),
        ({"emit_template": "proven"}, android.PLUGIN_UNSUPPORTED_CODE),
    ],
)
def test_library_explicit_scudo_refuses_positional_options(scudo_runs, oracle, tmp_path, kw, code):
    with pytest.raises(CapabilityError) as exc_info:
        _run(scudo_runs, oracle, tmp_path / "out", method="scudo", **kw)
    assert exc_info.value.code == code
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize("method, kw", [("scudo", {"emit": True}),
                                        (None, {"plugin_name": "scudo_fixture"})])
def test_library_scudo_emits_its_block_plugin(scudo_runs, oracle, tmp_path, method, kw):
    """A plugin request on a Scudo cohort emits the ``scudo_block`` plugin and tests it.

    Under ``auto`` a plugin request alone keeps the detected Scudo method. The
    fixture key has no derived state, so the plugin cannot prove it from memory,
    and the fixture oracle knows the reference key only: both are reported."""
    pytest.importorskip("volatility3")
    result = _run(scudo_runs, oracle, tmp_path / "out", method=method, **kw)
    assert result["method_effective"] == "scudo"
    emit = result["emit"]
    assert emit["template"] == "scudo_block"
    assert [s["signature"] for s in emit["sites"]] == ["scudo:c3:o0:s40"]
    assert emit["test"]["dumps"] == N_RUNS and emit["test"]["tested"] == N_RUNS
    assert emit["test"]["pcap_only"] >= 1 and emit["test"]["memory_only"] == 0
    codes = {w["code"] for w in emit["warnings"]}
    assert {"scudo.plugin.no_memory_proof", "scudo.plugin.peer_missed"} <= codes
    plugin = Path(result["plugin_path"])
    assert plugin.is_file() and plugin.parent.name == "emit_plugin"
    names = {a["name"] for a in result["artifacts"]}
    assert {"vol3_plugin", "vol3_plugin_recipe", "vol3_plugin_test"} <= names
    test_doc = json.loads(plugin.with_name(f"{plugin.stem}_test.json").read_text())
    assert [d["role"] for d in test_doc["dumps"]] == ["reference"] + ["held_out"] * (N_RUNS - 1)
    assert android_secret(0).hex() not in plugin.read_text()
    assert android_secret(0).hex() not in json.dumps(result["emit"])


def test_library_positional_options_pin_auto_to_positional(scudo_runs):
    from memdiver.app.pipeline_method import resolve_pipeline_method

    record = resolve_pipeline_method(None, scudo_runs, positional_options=["nsweep"])
    assert record["method_effective"] == "positional"


def test_library_refuses_a_bad_scudo_dump_set_before_the_oracle(scudo_runs, tmp_path):
    with pytest.raises(CapabilityError) as exc_info:
        _run(
            [scudo_runs[0], scudo_runs[0]],
            str(tmp_path / "never_read.py"),
            tmp_path / "out",
            method="scudo",
        )
    assert exc_info.value.code == android.DUPLICATE_DUMPS_CODE


def test_library_heap_allocator_stays_windows_only(scudo_runs, oracle, tmp_path):
    with pytest.raises(CapabilityError, match="heap_allocator only applies"):
        _run(scudo_runs, oracle, tmp_path / "out", method="scudo", heap_allocator="nt_heap")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def test_cli_pipeline_run_accepts_method_scudo():
    from memdiver.cli.main import _build_parser

    args = _build_parser().parse_args(
        [
            "pipeline",
            "run",
            "a.msl",
            "b.msl",
            "--output-dir",
            "out",
            "--oracle",
            "o.py",
            "--method",
            "scudo",
        ]
    )
    assert args.method == "scudo"


def test_cli_pipeline_run_scudo_end_to_end(scudo_runs, oracle, tmp_path, monkeypatch, capsys):
    import logging
    import sys

    from memdiver.cli import main

    out = tmp_path / "payload.json"
    monkeypatch.setattr(logging.getLogger("memdiver"), "handlers", [])
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "memdiver",
            "pipeline",
            "run",
            *scudo_runs,
            "--oracle",
            oracle,
            "--method",
            "scudo",
            "--output-dir",
            str(tmp_path / "run"),
            "-o",
            str(out),
        ],
    )
    with pytest.raises(SystemExit) as exc_info:
        main()
    assert exc_info.value.code == 0, capsys.readouterr().err
    payload = json.loads(out.read_text())
    assert (payload["method_effective"], payload["method_source"]) == ("scudo", "explicit")
    assert payload["verified_count"] >= 1


# ---------------------------------------------------------------------------
# MCP
# ---------------------------------------------------------------------------


def test_mcp_search_reduce_scudo_equals_the_producer(scudo_runs, tmp_path):
    tool = _mcp_tool("search_reduce_scudo")
    mcp = json.loads(
        tool.fn(
            dump_paths=scudo_runs, reference_path=scudo_runs[0], output_dir=str(tmp_path / "mcp")
        )
    )
    lib = android.search_reduce_android(
        dump_paths=scudo_runs, reference_path=scudo_runs[0], output_dir=str(tmp_path / "lib")
    )
    strip = {"candidates_path"}
    assert {k: v for k, v in mcp.items() if k not in strip} == {
        k: v for k, v in lib.items() if k not in strip
    }
    candidates = json.loads(Path(mcp["candidates_path"]).read_text())
    assert len(_secret_regions(candidates)) == 1


def test_mcp_search_reduce_scudo_publishes_its_allocators():
    from memdiver.app.vocabulary import SCUDO_ALLOCATOR_CHOICES

    tool = _mcp_tool("search_reduce_scudo")
    assert tool.parameters["properties"]["allocator"]["enum"] == list(SCUDO_ALLOCATOR_CHOICES)


def test_mcp_search_reduce_scudo_refuses_with_the_producer_code(scudo_runs, tmp_path):
    tool = _mcp_tool("search_reduce_scudo")
    payload = json.loads(
        tool.fn(
            dump_paths=scudo_runs[:1],
            reference_path=scudo_runs[0],
            output_dir=str(tmp_path / "out"),
        )
    )
    assert payload["code"] == android.TOO_FEW_DUMPS_CODE
    assert payload["category"] == "INVALID_INPUT"
    assert not (tmp_path / "out").exists()


def test_mcp_pipeline_run_publishes_scudo_in_its_method_enum():
    from memdiver.app.vocabulary import PIPELINE_METHOD_CHOICES

    tool = _mcp_tool("pipeline_run")
    assert tool.parameters["properties"]["method"]["enum"] == list(PIPELINE_METHOD_CHOICES)

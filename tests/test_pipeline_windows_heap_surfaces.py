"""The Windows heap-block method on the CLI / MCP / library surfaces.

* the CLI collect session (``consensus-begin --allocator windows_heap`` ->
  ``consensus-add`` -> ``consensus-finalize`` / ``search-reduce``), the twin of
  the Scudo session in ``tests/test_search_reduce_scudo.py``;
* ``pipeline run --method windows_heap`` / ``pipeline_run(method=...)`` refusals;
* the method suggestion (``pipeline suggest-method``, MCP
  ``suggest_pipeline_method``) and the MCP ``search_reduce_windows_heap`` tool.

The dumps are the synthetic segment-heap captures of
``tests/fixtures/generate_winheap_msl_fixtures.py`` (no real dump bytes).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from memdiver.app import tools_pipeline_windows as tpw
from memdiver.app.tools_pipeline_run import pipeline_run
from memdiver.core.service_errors import CapabilityError, ErrorCategory
from tests.fixtures.generate_winheap_msl_fixtures import (
    SECRET_SIZE,
    secret_user_va,
    write_winheap_msl_runs,
)

N_RUNS = 3


@pytest.fixture(scope="module")
def winheap_runs(tmp_path_factory):
    root = tmp_path_factory.mktemp("winheap")
    return [str(p) for p in write_winheap_msl_runs(root, N_RUNS)]


def _parse(argv):
    from memdiver.cli.main import _build_parser

    return _build_parser().parse_args(argv)


def _run_cli(monkeypatch, argv):
    """Through ``main()``: the dispatch table AND the CapabilityError backstop."""
    import logging

    from memdiver.cli import main

    monkeypatch.setattr(logging.getLogger("memdiver"), "handlers", [])
    monkeypatch.setattr(sys, "argv", ["memdiver", *argv])
    with pytest.raises(SystemExit) as exc_info:
        main()
    return exc_info.value.code


def _collect(monkeypatch, tmp_path, paths, name="s.json"):
    state = tmp_path / name
    assert _run_cli(monkeypatch, ["consensus-begin", "--state", str(state),
                                  "--allocator", "windows_heap"]) == 0
    for path in paths:
        assert _run_cli(monkeypatch, ["consensus-add", "--state", str(state), path]) == 0
    return state


def _secret_region(candidates, run=1):
    va = secret_user_va(run)
    return [r for r in candidates["regions"]
            if int(r["va"], 16) <= va and va + SECRET_SIZE <= int(r["va"], 16) + r["length"]]


# ---------------------------------------------------------------------------
# vocabulary
# ---------------------------------------------------------------------------


def test_surface_vocabulary_matches_the_producer():
    from memdiver.app.tools_pipeline_run import PIPELINE_METHODS
    from memdiver.app.vocabulary import (
        CONSENSUS_BEGIN_ALLOCATOR_CHOICES,
        PIPELINE_METHOD_CHOICES,
        WINHEAP_ALLOCATOR_CHOICES,
    )

    from memdiver.app.goheap_reduce import GO_HEAP_METHOD
    from memdiver.app.pipeline_method import METHOD_AUTO, METHOD_SCUDO

    assert PIPELINE_METHOD_CHOICES == (METHOD_AUTO, tpw.POSITIONAL_METHOD,
                                       tpw.WINDOWS_HEAP_METHOD, GO_HEAP_METHOD,
                                       METHOD_SCUDO)
    assert PIPELINE_METHODS == PIPELINE_METHOD_CHOICES
    assert WINHEAP_ALLOCATOR_CHOICES == tpw.WINHEAP_ALLOCATORS
    assert tpw.WINDOWS_HEAP_METHOD in CONSENSUS_BEGIN_ALLOCATOR_CHOICES


def test_services_export_both_capabilities():
    from memdiver import services

    assert services.search_reduce_windows_heap is tpw.search_reduce_windows_heap
    assert services.suggest_pipeline_method is tpw.suggest_pipeline_method


# ---------------------------------------------------------------------------
# CLI collect session
# ---------------------------------------------------------------------------


def test_consensus_begin_records_a_windows_heap_collect_session(tmp_path, capsys):
    from memdiver.cli.consensus import (
        STATE_MODE_WINHEAP,
        _cmd_consensus_begin,
        _load_consensus_state,
    )

    state = tmp_path / "s.json"
    assert _cmd_consensus_begin(_parse(["consensus-begin", "--state", str(state),
                                        "--allocator", "windows_heap"])) == 0
    mode, payload = _load_consensus_state(state)
    assert mode == STATE_MODE_WINHEAP
    assert payload == {"allocator": "windows_heap", "num_dumps": 0, "dump_paths": []}
    assert "Begun Windows heap consensus session" in capsys.readouterr().out


def test_size_and_windows_heap_are_mutually_exclusive(tmp_path):
    from memdiver.cli.consensus import _cmd_consensus_begin

    state = tmp_path / "s.json"
    with pytest.raises(CapabilityError) as exc_info:
        _cmd_consensus_begin(_parse(["consensus-begin", "--state", str(state),
                                     "--size", "16", "--allocator", "windows_heap"]))
    assert exc_info.value.code == "consensus.size_allocator_xor"
    assert not state.exists()


def test_finalize_reports_the_collected_session(winheap_runs, tmp_path, monkeypatch):
    state = _collect(monkeypatch, tmp_path, winheap_runs)
    out = tmp_path / "final.json"
    assert _run_cli(monkeypatch, ["consensus-finalize", "--state", str(state),
                                  "-o", str(out)]) == 0
    report = json.loads(out.read_text())
    assert report == {"mode": "windows_heap", "allocator": "windows_heap",
                      "num_dumps": N_RUNS,
                      "dump_paths": [str(Path(p).absolute()) for p in winheap_runs]}


def test_search_reduce_on_the_session_equals_the_library_and_prints_the_funnel(
    winheap_runs, tmp_path, monkeypatch, capsys,
):
    state = _collect(monkeypatch, tmp_path, winheap_runs)
    capsys.readouterr()
    out = tmp_path / "candidates.json"
    assert _run_cli(monkeypatch, ["search-reduce", "--state", str(state),
                                  "--reference-dump", winheap_runs[0], "-o", str(out)]) == 0
    err = capsys.readouterr().err
    cli_candidates = json.loads(out.read_text())

    lib = tpw.search_reduce_windows_heap(
        dump_paths=[str(Path(p).absolute()) for p in winheap_runs],
        reference_path=winheap_runs[0], output_dir=str(tmp_path / "lib"))
    lib_candidates = json.loads(Path(lib["candidates_path"]).read_text())
    assert cli_candidates["regions"] == lib_candidates["regions"]
    assert cli_candidates["funnel"] == lib_candidates["funnel"]
    assert cli_candidates["source"] == tpw.WINHEAP_SOURCE
    assert len(_secret_region(cli_candidates)) == 1

    assert f"search-reduce[winheap] {lib['version']} over {N_RUNS} dump(s)" in err
    assert "winheap_run_1.msl [segment_heap: segment_heap" in err
    assert "kept" in err and "block(s)" in err and "chunk(s)" not in err
    assert f"-> {lib['totals']['regions']} region(s)" in err
    assert "ignored for this" not in err  # no ignored-flag warning


def test_positional_flags_on_the_session_are_reported(
    winheap_runs, tmp_path, monkeypatch, capsys,
):
    state = _collect(monkeypatch, tmp_path, winheap_runs)
    capsys.readouterr()
    assert _run_cli(monkeypatch, [
        "search-reduce", "--state", str(state), "--reference-dump", winheap_runs[0],
        "-o", str(tmp_path / "c.json"), "--min-variance", "5"]) == 0
    err = capsys.readouterr().err
    assert ("--min-variance only apply to the generic (Welford) pipeline and are "
            "ignored for this Windows heap session") in err


def test_a_reference_outside_the_session_is_refused_without_a_traceback(
    winheap_runs, tmp_path, monkeypatch, capsys,
):
    state = _collect(monkeypatch, tmp_path, winheap_runs[:2])
    capsys.readouterr()
    code = _run_cli(monkeypatch, ["search-reduce", "--state", str(state),
                                  "--reference-dump", winheap_runs[2],
                                  "-o", str(tmp_path / "c.json")])
    err = capsys.readouterr().err
    assert code != 0 and "Traceback" not in err
    assert "winheap.reference_not_in_dumps" in err or "reference" in err
    assert not (tmp_path / "c.json").exists()


def test_brute_force_refuses_the_session_as_its_state(winheap_runs, tmp_path, monkeypatch):
    from memdiver.cli.pipeline import _refuse_scudo_session_as_state

    state = _collect(monkeypatch, tmp_path, winheap_runs)
    with pytest.raises(CapabilityError) as exc_info:
        _refuse_scudo_session_as_state(str(state))
    assert exc_info.value.code == tpw.PLUGIN_UNSUPPORTED_CODE
    assert tpw.PLUGIN_UNSUPPORTED_MESSAGE in str(exc_info.value)


# ---------------------------------------------------------------------------
# pipeline_run(method=...) refusals
# ---------------------------------------------------------------------------


def _refused_run(winheap_runs, tmp_path, **kwargs):
    with pytest.raises(CapabilityError) as exc_info:
        pipeline_run(dump_paths=winheap_runs, output_dir=str(tmp_path / "out"),
                     oracle_path=str(tmp_path / "never_read.py"), **kwargs)
    assert not (tmp_path / "out").exists()
    return exc_info.value


@pytest.mark.parametrize("kwargs, options", [
    ({"nsweep_n_values": [2, 3]}, ["nsweep"]),
    ({"region_filter": "heap"}, ["region_filter"]),
    ({"reduce_kwargs": {"min_variance": 10.0}}, ["reduce"]),
    ({"nsweep_n_values": [2], "region_filter": "heap"}, ["nsweep", "region_filter"]),
])
def test_positional_options_are_refused(winheap_runs, tmp_path, kwargs, options):
    err = _refused_run(winheap_runs, tmp_path, method="windows_heap", **kwargs)
    assert err.code == tpw.UNSUPPORTED_OPTION_CODE
    assert err.category is ErrorCategory.INVALID_INPUT
    assert err.details == {"options": options}


@pytest.mark.parametrize("kwargs", [
    {"emit_template": "proven"}, {"plugin_name": "mine"}, {"hit_index": 1},
    {"variance_threshold": 100.0},
])
def test_explicit_plugin_options_are_refused(winheap_runs, tmp_path, kwargs):
    err = _refused_run(winheap_runs, tmp_path, method="windows_heap", **kwargs)
    assert err.code == tpw.PLUGIN_UNSUPPORTED_CODE


def test_the_dump_checks_run_before_the_oracle(winheap_runs, tmp_path):
    err = _refused_run(winheap_runs[:1] * 2, tmp_path, method="windows_heap")
    assert err.code == "winheap.duplicate_dumps"


@pytest.mark.parametrize("kwargs, code", [
    ({"method": "glibc_heap"}, None),
    ({"heap_allocator": "nt_heap"}, None),
    ({"method": "windows_heap", "heap_allocator": "ptmalloc2"}, tpw.WRONG_ALLOCATOR_CODE),
])
def test_bad_method_arguments_are_invalid_input(winheap_runs, tmp_path, kwargs, code):
    err = _refused_run(winheap_runs, tmp_path, **kwargs)
    assert err.category is ErrorCategory.INVALID_INPUT
    assert err.code == code


def test_cli_pipeline_run_parses_the_method_flags():
    from memdiver.cli.pipeline_run import pipeline_run_kwargs

    base = ["pipeline", "run", "a", "b", "--output-dir", "o", "--oracle", "x.py"]
    default = pipeline_run_kwargs(_parse(base), ["a", "b"])
    assert (default["method"], default["heap_allocator"]) == (None, "auto")
    chosen = pipeline_run_kwargs(_parse(base + ["--method", "windows_heap",
                                                "--heap-allocator", "nt_heap"]), ["a", "b"])
    assert (chosen["method"], chosen["heap_allocator"]) == ("windows_heap", "nt_heap")


def test_cli_pipeline_run_refusal_exits_without_a_traceback(
    winheap_runs, tmp_path, monkeypatch, capsys,
):
    code = _run_cli(monkeypatch, ["pipeline", "run", *winheap_runs, "--output-dir",
                                  str(tmp_path / "out"), "--oracle", "x.py",
                                  "--method", "windows_heap", "--n-values", "2"])
    err = capsys.readouterr().err
    assert code != 0 and "Traceback" not in err
    assert "nsweep" in err


# ---------------------------------------------------------------------------
# suggest_method
# ---------------------------------------------------------------------------


def test_cli_suggest_method_for_windows_dumps(winheap_runs, tmp_path, monkeypatch, capsys):
    out = tmp_path / "suggest.json"
    assert _run_cli(monkeypatch, ["pipeline", "suggest-method", *winheap_runs,
                                  "-o", str(out)]) == 0
    payload = json.loads(out.read_text())
    assert payload == tpw.suggest_pipeline_method(winheap_runs)
    assert payload["method"] == tpw.WINDOWS_HEAP_METHOD
    assert "suggested" not in payload
    assert f"suggest-method: {tpw.WINDOWS_HEAP_METHOD}" in capsys.readouterr().err


def test_cli_suggest_method_for_one_dump_is_positional(
    winheap_runs, tmp_path, monkeypatch, capsys,
):
    out = tmp_path / "suggest.json"
    assert _run_cli(monkeypatch, ["pipeline", "suggest-method", winheap_runs[0],
                                  "-o", str(out)]) == 0
    payload = json.loads(out.read_text())
    assert payload["method"] == tpw.POSITIONAL_METHOD
    assert "at least two dumps" in payload["reason"]


# ---------------------------------------------------------------------------
# MCP
# ---------------------------------------------------------------------------


def _mcp_tool(name):
    pytest.importorskip("mcp")
    from memdiver.mcp_server.server import create_server

    return {t.name: t for t in create_server()._tool_manager.list_tools()}[name]


def test_mcp_suggest_tool_equals_the_producer(winheap_runs):
    payload = json.loads(_mcp_tool("suggest_pipeline_method").fn(dump_paths=winheap_runs))
    assert payload == tpw.suggest_pipeline_method(winheap_runs)
    assert payload["method"] == tpw.WINDOWS_HEAP_METHOD


def test_mcp_search_reduce_tool_equals_the_producer(winheap_runs, tmp_path):
    tool = _mcp_tool("search_reduce_windows_heap")
    mcp = json.loads(tool.fn(dump_paths=winheap_runs, reference_path=winheap_runs[1],
                             output_dir=str(tmp_path / "mcp")))
    lib = tpw.search_reduce_windows_heap(dump_paths=winheap_runs,
                                         reference_path=winheap_runs[1],
                                         output_dir=str(tmp_path / "lib"))
    strip = {"candidates_path"}
    assert {k: v for k, v in mcp.items() if k not in strip} == \
        {k: v for k, v in lib.items() if k not in strip}
    candidates = json.loads(Path(mcp["candidates_path"]).read_text())
    assert len(_secret_region(candidates, run=2)) == 1


def test_mcp_search_reduce_tool_refuses_a_bad_allocator_in_its_schema():
    tool = _mcp_tool("search_reduce_windows_heap")
    assert tool.parameters["properties"]["allocator"]["enum"] == list(tpw.WINHEAP_ALLOCATORS)
    run = _mcp_tool("pipeline_run").parameters["properties"]
    assert run["method"]["enum"] == ["auto", "positional", "windows_heap", "go_heap",
                                     "scudo"]
    assert run["heap_allocator"]["enum"] == list(tpw.WINHEAP_ALLOCATORS)

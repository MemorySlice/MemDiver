"""The Go heap-slot method standalone on the CLI / MCP / library surfaces.

The twin of ``tests/test_pipeline_windows_heap_surfaces.py``: the
``pipeline.search_reduce_go_heap`` capability is reachable exactly like the
Windows heap method --

* the library (``services.search_reduce_go_heap``);
* the CLI collect session (``consensus-begin --allocator go_heap`` ->
  ``consensus-add`` -> ``consensus-finalize`` / ``search-reduce``);
* the MCP ``search_reduce_go_heap`` tool;

with the same ``goheap.*`` refusals on every one. The dumps are the synthetic
Go ``.msl`` runs of ``tests/test_goheap_reduce.py`` (no real dump bytes).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from memdiver.app import goheap_reduce as gr
from memdiver.core.service_errors import CapabilityError
from tests import test_heap_golang_metadata as gometa
from tests.test_goheap_reduce import KEY_SIZE, write_go_runs

N_RUNS = 3


@pytest.fixture(scope="module")
def go_runs(tmp_path_factory):
    return write_go_runs(tmp_path_factory.mktemp("gosurf"), N_RUNS)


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
                                  "--allocator", "go_heap"]) == 0
    for path in paths:
        assert _run_cli(monkeypatch, ["consensus-add", "--state", str(state), path]) == 0
    return state


def _key_regions(candidates):
    key_va = gometa.KEY_SLOT
    return [r for r in candidates["regions"]
            if int(r["va"], 16) <= key_va
            and key_va + KEY_SIZE <= int(r["va"], 16) + r["length"]]


def _mcp_tool(name):
    pytest.importorskip("mcp")
    from memdiver.mcp_server.server import create_server

    return {t.name: t for t in create_server()._tool_manager.list_tools()}[name]


# ---------------------------------------------------------------------------
# vocabulary / registry / library
# ---------------------------------------------------------------------------


def test_surface_vocabulary_matches_the_producer():
    from memdiver.app.vocabulary import (
        CONSENSUS_BEGIN_ALLOCATOR_CHOICES,
        GOHEAP_ALLOCATOR_CHOICES,
    )

    assert GOHEAP_ALLOCATOR_CHOICES == gr.GOHEAP_ALLOCATORS
    assert gr.GO_HEAP_METHOD in CONSENSUS_BEGIN_ALLOCATOR_CHOICES


def test_the_capability_is_registered_on_every_surface_like_windows():
    from memdiver.app.capabilities import CAPABILITIES

    caps = {c.name: c for c in CAPABILITIES}
    go = caps["pipeline.search_reduce_go_heap"]
    assert go.producer == "memdiver.app.goheap_reduce.search_reduce_go_heap"
    assert go.surfaces == caps["pipeline.search_reduce_windows_heap"].surfaces


def test_services_export_the_producer():
    from memdiver import services

    assert services.search_reduce_go_heap is gr.search_reduce_go_heap
    assert "search_reduce_go_heap" in services.__all__


# ---------------------------------------------------------------------------
# CLI collect session
# ---------------------------------------------------------------------------


def test_consensus_begin_records_a_go_heap_collect_session(tmp_path, capsys):
    from memdiver.cli.consensus import (
        STATE_MODE_GOHEAP,
        _cmd_consensus_begin,
        _load_consensus_state,
    )

    state = tmp_path / "s.json"
    assert _cmd_consensus_begin(_parse(["consensus-begin", "--state", str(state),
                                        "--allocator", "go_heap"])) == 0
    mode, payload = _load_consensus_state(state)
    assert mode == STATE_MODE_GOHEAP == gr.GO_HEAP_METHOD
    assert payload == {"allocator": "go_heap", "num_dumps": 0, "dump_paths": []}
    assert "Begun Go heap consensus session" in capsys.readouterr().out


def test_size_and_go_heap_are_mutually_exclusive(tmp_path):
    from memdiver.cli.consensus import _cmd_consensus_begin

    state = tmp_path / "s.json"
    with pytest.raises(CapabilityError) as exc_info:
        _cmd_consensus_begin(_parse(["consensus-begin", "--state", str(state),
                                     "--size", "16", "--allocator", "go_heap"]))
    assert exc_info.value.code == "consensus.size_allocator_xor"
    assert "go_heap" in exc_info.value.message
    assert not state.exists()


def test_finalize_reports_the_collected_session(go_runs, tmp_path, monkeypatch):
    state = _collect(monkeypatch, tmp_path, go_runs)
    out = tmp_path / "final.json"
    assert _run_cli(monkeypatch, ["consensus-finalize", "--state", str(state),
                                  "-o", str(out)]) == 0
    report = json.loads(out.read_text())
    assert report == {"mode": "go_heap", "allocator": "go_heap", "num_dumps": N_RUNS,
                      "dump_paths": [str(Path(p).absolute()) for p in go_runs]}


def test_search_reduce_on_the_session_equals_the_library_and_prints_the_funnel(
    go_runs, tmp_path, monkeypatch, capsys,
):
    state = _collect(monkeypatch, tmp_path, go_runs)
    capsys.readouterr()
    out = tmp_path / "candidates.json"
    assert _run_cli(monkeypatch, ["search-reduce", "--state", str(state),
                                  "--reference-dump", go_runs[0], "-o", str(out)]) == 0
    err = capsys.readouterr().err
    cli_candidates = json.loads(out.read_text())

    lib = gr.search_reduce_go_heap(
        dump_paths=[str(Path(p).absolute()) for p in go_runs],
        reference_path=go_runs[0], output_dir=str(tmp_path / "lib"))
    lib_candidates = json.loads(Path(lib["candidates_path"]).read_text())
    assert cli_candidates["regions"] == lib_candidates["regions"]
    assert cli_candidates["funnel"] == lib_candidates["funnel"]
    assert cli_candidates["source"] == gr.GOHEAP_SOURCE
    assert len(_key_regions(cli_candidates)) == 1

    assert f"search-reduce[goheap] {lib['version']} over {N_RUNS} dump(s)" in err
    assert "span(s)" in err and "slot(s)" in err and "block(s)" not in err
    assert f"-> {lib['totals']['regions']} region(s)" in err
    assert "ignored for this" not in err


def test_positional_flags_on_the_session_are_reported(
    go_runs, tmp_path, monkeypatch, capsys,
):
    state = _collect(monkeypatch, tmp_path, go_runs)
    capsys.readouterr()
    assert _run_cli(monkeypatch, [
        "search-reduce", "--state", str(state), "--reference-dump", go_runs[0],
        "-o", str(tmp_path / "c.json"), "--min-variance", "5"]) == 0
    assert "ignored for this Go heap session" in capsys.readouterr().err


def test_a_reference_outside_the_session_is_refused_without_a_traceback(
    go_runs, tmp_path, monkeypatch, capsys,
):
    state = _collect(monkeypatch, tmp_path, go_runs[:2])
    capsys.readouterr()
    code = _run_cli(monkeypatch, ["search-reduce", "--state", str(state),
                                  "--reference-dump", go_runs[2],
                                  "-o", str(tmp_path / "c.json")])
    err = capsys.readouterr().err
    assert code != 0 and "Traceback" not in err
    assert "reference dump is not one of the named dumps" in err
    assert not (tmp_path / "c.json").exists()


def test_a_session_of_one_dump_is_refused_with_the_producer_code(
    go_runs, tmp_path, monkeypatch, capsys,
):
    state = _collect(monkeypatch, tmp_path, go_runs[:1])
    capsys.readouterr()
    code = _run_cli(monkeypatch, ["search-reduce", "--state", str(state),
                                  "--reference-dump", go_runs[0],
                                  "-o", str(tmp_path / "c.json")])
    err = capsys.readouterr().err
    assert code != 0 and "Traceback" not in err
    assert "Need at least 2 dumps" in err


def test_brute_force_refuses_the_session_as_its_state(go_runs, tmp_path, monkeypatch):
    from memdiver.cli.pipeline import _refuse_scudo_session_as_state

    state = _collect(monkeypatch, tmp_path, go_runs)
    with pytest.raises(CapabilityError) as exc_info:
        _refuse_scudo_session_as_state(str(state))
    assert exc_info.value.code == gr.PLUGIN_UNSUPPORTED_CODE
    assert gr.PLUGIN_UNSUPPORTED_MESSAGE in str(exc_info.value)


# ---------------------------------------------------------------------------
# MCP
# ---------------------------------------------------------------------------


def test_mcp_search_reduce_tool_equals_the_producer(go_runs, tmp_path):
    tool = _mcp_tool("search_reduce_go_heap")
    mcp = json.loads(tool.fn(dump_paths=go_runs, reference_path=go_runs[1],
                             output_dir=str(tmp_path / "mcp")))
    lib = gr.search_reduce_go_heap(dump_paths=go_runs, reference_path=go_runs[1],
                                   output_dir=str(tmp_path / "lib"))
    strip = {"candidates_path"}
    assert {k: v for k, v in mcp.items() if k not in strip} == \
        {k: v for k, v in lib.items() if k not in strip}
    candidates = json.loads(Path(mcp["candidates_path"]).read_text())
    assert len(_key_regions(candidates)) == 1


def test_mcp_search_reduce_tool_publishes_the_go_allocators_in_its_schema():
    tool = _mcp_tool("search_reduce_go_heap")
    assert tool.parameters["properties"]["allocator"]["enum"] == list(gr.GOHEAP_ALLOCATORS)


def test_mcp_search_reduce_tool_refuses_with_the_producer_code(go_runs, tmp_path):
    """The same ``goheap.*`` code the library raises, in the MCP error envelope."""
    tool = _mcp_tool("search_reduce_go_heap")
    payload = json.loads(tool.fn(dump_paths=go_runs[:1], reference_path=go_runs[0],
                                 output_dir=str(tmp_path / "out")))
    with pytest.raises(CapabilityError) as exc_info:
        gr.search_reduce_go_heap(dump_paths=go_runs[:1], reference_path=go_runs[0],
                                 output_dir=str(tmp_path / "lib"))
    assert payload["code"] == exc_info.value.code == "goheap.too_few_dumps"
    assert payload["category"] == "INVALID_INPUT"
    assert not (tmp_path / "out").exists()

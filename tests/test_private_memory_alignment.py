"""``alignment.private_memory_not_comparable``: a VA-keyed alignment that drops
private memory which does not co-locate across separate processes says so.

Synthetic minidump-imported ``.msl`` sets (module images at one shared base,
private regions per process) and synthetic Linux-style process views (heap
keyed by ``heap:+offset``) pin when the WARNING fires, when it stays silent,
and that it reaches the library report, REST, the MCP tools and the CLI.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from memdiver.core.private_memory_alignment import (
    PRIVATE_DROP_WARN_FRACTION,
    PRIVATE_MEMORY_NOT_COMPARABLE,
    private_memory_diagnostic,
)
from memdiver.core.region_align import (
    ALIGNMENT_MODULE_RELATIVE,
    ALIGNMENT_VIRTUAL_ADDRESS,
    DumpRegionMap,
    NormalizedRegion,
)
from memdiver.engine.consensus_service import build_consensus

from tests.test_consensus_module_relative import BASE_A, BASE_B, _build, _view
from tests.test_minidump_alignment_windows import (
    EXE, IMAGE_SIZE, NTDLL, PAGE, _image_regions, _private, _write_msl)

EXE_BASE, NTDLL_BASE = 0x7FF6_0000_0000, 0x7FFB_1000_0000
SHARED_PRIVATE_VA = 0x1000_0000


def _codes(diagnostics) -> list:
    return [d["code"] if isinstance(d, dict) else d.code for d in diagnostics]


def _note(diagnostics):
    return next((d for d in diagnostics
                 if (d["code"] if isinstance(d, dict) else d.code)
                 == PRIVATE_MEMORY_NOT_COMPARABLE), None)


def _process_msl(tmp_path: Path, name: str, private_va: int, *,
                 private_pages: int = 4, shared_pages: int = 0) -> Path:
    """ssh.exe + ntdll.dll at fixed bases, one private region at *private_va*.

    *shared_pages* adds a private region at the same VA in every process
    (comparable), so the dropped share can be pushed under the threshold.
    """
    d1, i1 = _image_regions(EXE_BASE)
    d2, i2 = _image_regions(NTDLL_BASE)
    d3, i3 = _private(private_va, bytes(range(256)) * (private_pages * PAGE // 256))
    descriptors, infos = d1 + d2 + d3, i1 + i2 + i3
    if shared_pages:
        d4, i4 = _private(SHARED_PRIVATE_VA, bytes(shared_pages * PAGE))
        descriptors, infos = descriptors + d4, infos + i4
    modules = [(EXE_BASE, IMAGE_SIZE, EXE), (NTDLL_BASE, IMAGE_SIZE, NTDLL)]
    return _write_msl(tmp_path, name, descriptors, infos, modules)


@pytest.fixture
def separate_processes(tmp_path) -> list:
    """Three processes of one boot: shared module bases, heaps at distinct VAs."""
    return [str(_process_msl(tmp_path, f"p{i}", 0x2000_0000 + i * 0x100_0000))
            for i in range(3)]


@pytest.fixture
def colocated_processes(tmp_path) -> list:
    """The same three processes with the private region at one VA in each."""
    return [str(_process_msl(tmp_path, f"c{i}", 0x2000_0000)) for i in range(3)]


# -- library ---------------------------------------------------------------------


def test_fires_for_private_regions_that_do_not_colocate(separate_processes):
    report = build_consensus(separate_processes).alignment_report
    assert report.method == ALIGNMENT_VIRTUAL_ADDRESS
    note = _note(report.diagnostics)
    assert note is not None
    assert note.severity.value == "warning"
    dropped = 3 * 4 * PAGE
    captured = 3 * (2 * IMAGE_SIZE + 4 * PAGE)
    assert note.details["dropped_bytes"] == dropped
    assert note.details["captured_bytes"] == captured
    assert note.details["dropped_fraction"] == round(dropped / captured, 4)
    assert note.details["n_dumps"] == 3
    assert note.details["alignment"] == ALIGNMENT_VIRTUAL_ADDRESS
    assert note.details["dropped_bytes_per_dump"] == [4 * PAGE] * 3
    assert note.details["heap_fully_dropped_dumps"] == []
    assert f"{dropped / captured:.1%} of captured bytes were dropped" in note.message
    assert note.message.endswith(note.details["remedy"])
    assert "known-key route (anchor or keylog)" in note.message
    assert "anchor or keylog" in note.details["remedy"]


def test_fires_under_explicit_module_relative_too(separate_processes):
    report = build_consensus(separate_processes,
                             alignment=ALIGNMENT_MODULE_RELATIVE).alignment_report
    assert report.method == ALIGNMENT_MODULE_RELATIVE
    assert _note(report.diagnostics).details["alignment"] == ALIGNMENT_MODULE_RELATIVE


def test_silent_when_private_memory_colocates(colocated_processes):
    report = build_consensus(colocated_processes).alignment_report
    assert report.method == ALIGNMENT_VIRTUAL_ADDRESS
    assert report.bytes_discarded == 0
    assert _note(report.diagnostics) is None


def test_silent_for_a_drop_under_the_threshold(tmp_path):
    paths = [str(_process_msl(tmp_path, f"s{i}", 0x2000_0000 + i * 0x100_0000,
                              private_pages=1, shared_pages=40))
             for i in range(3)]
    report = build_consensus(paths).alignment_report
    assert 0 < report.bytes_discarded / (3 * report.bytes_compared
                                         + report.bytes_discarded) \
        < PRIVATE_DROP_WARN_FRACTION
    assert _note(report.diagnostics) is None


def test_silent_for_linux_views_whose_heap_colocates(tmp_path):
    """module_relative keys ``[heap]`` by offset: the heap is compared, so the
    unkeyed anonymous mmap (1 of 9 pages, over the threshold) stays INFO-only."""
    cm = _build([_view(tmp_path, "a", BASE_A, 0),
                 _view(tmp_path, "b", BASE_B, 1)])
    report = cm.alignment_report
    assert report.method == ALIGNMENT_MODULE_RELATIVE
    assert report.bytes_discarded / (2 * report.bytes_compared
                                     + report.bytes_discarded) \
        >= PRIVATE_DROP_WARN_FRACTION
    assert _codes(report.diagnostics) == ["module_relative_unkeyed"]


def test_fires_when_a_heap_is_dropped_entirely(tmp_path):
    """Forcing absolute VA on independently launched views loses every heap."""
    cm = _build([_view(tmp_path, "a", BASE_A, 0),
                 _view(tmp_path, "b", BASE_B, 1)],
                alignment=ALIGNMENT_VIRTUAL_ADDRESS)
    note = _note(cm.alignment_report.diagnostics)
    assert note is not None
    assert note.details["heap_fully_dropped_dumps"] == [0, 1]


def test_silent_without_a_mapping_listing():
    index = SimpleNamespace(region_map=DumpRegionMap(0, {}), unkeyed_runs=((0, PAGE),))
    source = SimpleNamespace(format_name="raw")
    assert private_memory_diagnostic([source, source], [index, index], [], [PAGE, PAGE],
                                     alignment=ALIGNMENT_VIRTUAL_ADDRESS) is None


def _heap_only_case(heap_keys: bool):
    """Two dumps whose only private mapping is an unkeyed, dropped heap page."""
    from memdiver.core.module_relative import AlignmentVma

    vma = AlignmentVma(0x5000, 0x6000, "[heap]", False, True)
    source = SimpleNamespace(format_name="view", supports_va_alignment=True,
                             vmas=lambda: [vma])
    region = NormalizedRegion(key="mod:/x:0", captured_pages={0: b""},
                              page_size=PAGE, source_base_addr=0x1000, region_type=0)
    index = SimpleNamespace(region_map=DumpRegionMap(0, {"mod:/x:0": region}),
                            unkeyed_runs=((0x5000, 0x6000),))
    kept = [SimpleNamespace(key="mod:/x:0")]
    return private_memory_diagnostic([source, source], [index, index], kept,
                                     [2 * PAGE, 2 * PAGE],
                                     alignment=ALIGNMENT_MODULE_RELATIVE,
                                     heap_keys=heap_keys)


def test_heap_left_to_object_pairing_is_not_counted_as_dropped():
    assert _heap_only_case(heap_keys=True) is not None
    assert _heap_only_case(heap_keys=False) is None


# -- REST --------------------------------------------------------------------------


@pytest.fixture
def client():
    from memdiver.api.main import create_app
    return TestClient(create_app())


def test_rest_consensus_carries_the_warning(client, separate_processes):
    resp = client.post("/api/analysis/consensus",
                       json={"dump_paths": separate_processes})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    note = _note(body["diagnostics"])
    assert note is not None and note["severity"] == "warning"
    assert _note(body["alignment"]["diagnostics"]) == note
    assert set(note["details"]) >= {"dropped_bytes", "captured_bytes",
                                    "dropped_fraction", "n_dumps", "alignment"}


def test_rest_consensus_silent_when_colocated(client, colocated_processes):
    resp = client.post("/api/analysis/consensus",
                       json={"dump_paths": colocated_processes})
    assert resp.status_code == 200, resp.text
    assert _note(resp.json()["diagnostics"]) is None


def test_rest_aligned_window_carries_the_warning(client, separate_processes):
    resp = client.post("/api/analysis/consensus/aligned-window", json={
        "dump_paths": separate_processes, "anchor": "slab",
        "slab_offset": 0, "length": 16})
    assert resp.status_code == 200, resp.text
    assert _note(resp.json()["alignment"]["diagnostics"]) is not None


# -- MCP -----------------------------------------------------------------------------


@pytest.fixture
def mcp_tools():
    pytest.importorskip("mcp")
    from memdiver.mcp_server.server import create_server
    try:
        server = create_server()
    except ImportError as exc:  # mcp 2.x SDK layout missing in this env
        pytest.skip(f"mcp server unavailable: {exc}")
    return {t.name: t.fn for t in server._tool_manager.list_tools()}


def test_mcp_consensus_and_window_tools(mcp_tools, tmp_path, separate_processes):
    meta = json.loads(mcp_tools["consensus"](
        dump_paths=separate_processes, output_dir=str(tmp_path / "m")))
    assert _note(meta["diagnostics"]) is not None
    window = json.loads(mcp_tools["aligned_window"](
        dump_paths=separate_processes, slab_offset=0, length=16))
    assert _note(window["alignment"]["diagnostics"]) is not None


# -- CLI -------------------------------------------------------------------------------


def _run_cli(monkeypatch, argv):
    from memdiver.cli.main import main

    monkeypatch.setattr(sys, "argv", ["memdiver", *argv])
    with pytest.raises(SystemExit) as exc_info:
        main()
    return exc_info.value.code


def test_cli_consensus_json_and_stderr(monkeypatch, capsys, tmp_path,
                                       separate_processes):
    out = tmp_path / "out.json"
    assert _run_cli(monkeypatch, ["consensus", *separate_processes,
                                  "-o", str(out)]) == 0
    assert _note(json.loads(out.read_text())["diagnostics"]) is not None
    err = capsys.readouterr().err
    assert f"warning [{PRIVATE_MEMORY_NOT_COMPARABLE}]" in err
    # The remedy ends the message, so it is not repeated; the CLI adds only the
    # collect-session route (flag syntax stays out of core/).
    assert err.count("method windows_heap") == 1
    assert err.count("hint: ") == 1
    assert "hint: on the CLI also: consensus-begin --allocator windows_heap" in err


def test_cli_consensus_quiet_when_colocated(monkeypatch, capsys, tmp_path,
                                            colocated_processes):
    out = tmp_path / "out.json"
    assert _run_cli(monkeypatch, ["consensus", *colocated_processes,
                                  "-o", str(out)]) == 0
    assert _note(json.loads(out.read_text())["diagnostics"]) is None
    assert PRIVATE_MEMORY_NOT_COMPARABLE not in capsys.readouterr().err


def test_page_index_records_coalesced_unkeyed_runs(tmp_path):
    """The anonymous mmap (no module-relative key) is one run, not per page."""
    from memdiver.core.region_align import build_va_page_index

    src = _view(tmp_path, "a", BASE_A, 0)
    try:
        index = build_va_page_index(0, src, keying=ALIGNMENT_MODULE_RELATIVE)
    finally:
        src.close()
    mmap = BASE_A + 0x20000000
    assert index.unkeyed_runs == ((mmap, mmap + PAGE),)
    assert sum(end - start for start, end in index.unkeyed_runs) == index.unkeyed_bytes


def test_extend_runs_merges_only_abutting_pieces():
    from memdiver.core.region_align import _extend_runs

    runs: list = []
    for start, end in ((0, 10), (10, 20), (30, 40)):
        _extend_runs(runs, start, end)
    assert runs == [(0, 20), (30, 40)]

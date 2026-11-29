"""Tests for heap/allocators/cpython.py: the auto-detected ``cpython`` allocator.

The synthetic process (``tests/fixtures/synth_pymalloc.py`` + a glibc ``[heap]`` from
``synth_heap``) maps ``/usr/bin/python3.12`` and ``libc.so.6``; its pymalloc arena holds
pool A (80-byte blocks: live and freed ``bytes``/``int``, a free list 3 -> 1 -> 4) and
pool B (64-byte blocks: a GC tuple and a managed-dict instance).
"""

from __future__ import annotations

import json

import pytest

from memdiver.app._pipeline_heap import require_user_data_allocator
from memdiver.core.service_errors import CapabilityError
from memdiver.engine.pointer_alignment import (CPythonHeapObjects, HeapLayoutObjects,
                                               ObjectExtent, _objects_of,
                                               member_from_source)
from memdiver.heap import analyze_heap, clear_heap_cache, detect_allocator
from memdiver.heap import registry
from memdiver.heap.allocators import cpython as cp
from memdiver.heap.model import AllocatorKind, ChunkState, HeapRole
from memdiver.heap.registry import (DetectContext, get_allocator, reduce_ready_kinds,
                                    register_allocator)
from memdiver.vol3plugins.linux.secrets import cpython_heap as ch
from tests.fixtures import synth_heap as sh
from tests.fixtures import synth_pymalloc as sp

LIBC_MODULE = (0x7F00_1000_0000, 0x2000, "/usr/lib/x86_64-linux-gnu/libc.so.6")
POOL_A, POOL_B = sp.pool_vas(sp.ARENA16, 16384)


def _block(pool: int, size: int, index: int) -> int:
    return pool + 48 + index * size


@pytest.fixture(autouse=True)
def _fresh_cache():
    clear_heap_cache()
    yield
    clear_heap_cache()


@pytest.fixture
def restore_registry():
    saved = dict(registry._ALLOCATOR_REGISTRY)  # noqa: SLF001
    yield
    registry._ALLOCATOR_REGISTRY.clear()  # noqa: SLF001
    registry._ALLOCATOR_REGISTRY.update(saved)  # noqa: SLF001


def _dump(tmp_path, heaps, modules, stem="py"):
    return str(sh.as_regioned_raw(tmp_path / stem, heaps, modules=modules))


@pytest.fixture
def python_dump(tmp_path) -> str:
    return _dump(tmp_path, [sh.glibc_heap(), *sp.python_process()],
                 [LIBC_MODULE, sp.PYTHON_MODULE])


@pytest.fixture
def layout(python_dump):
    return analyze_heap(python_dump, "cpython")


def _detect(path):
    from memdiver.core.dump_source import open_dump

    with open_dump(path) as source:
        return detect_allocator(source)


def _chunks_by_va(layout):
    return {chunk.va: chunk for chunk in layout.chunks}


# -- registration: auto-detected (opt-in until 2026-11-20) ---------------------------


def test_registered_as_an_auto_detected_reduce_ready_allocator():
    # Was: opt_in=True and not reduce-ready (never ranked under "auto").
    desc = get_allocator("cpython")
    assert desc.kind is AllocatorKind.CPYTHON and not desc.opt_in
    assert desc.parse is cp.parse_cpython
    assert desc.levels == frozenset({"L0", "L1", "L2", "L3"})
    assert AllocatorKind.CPYTHON in reduce_ready_kinds()
    assert desc.priority > get_allocator("ptmalloc2").priority
    assert not any(d.opt_in for d in registry.registered_allocators())


def test_auto_detection_picks_cpython_on_a_python_heap(python_dump):
    # Was: best == ptmalloc2 and cpython absent from the candidates.
    detection = _detect(python_dump)
    assert detection.best is AllocatorKind.CPYTHON
    scores = {c["kind"]: c["score"] for c in detection.to_dict()["candidates"]}
    assert scores["cpython"] == scores["ptmalloc2"] == 1.0  # tie: priority decides


def test_auto_analysis_of_a_python_heap_is_the_cpython_layout(tmp_path, python_dump):
    # Was: auto returned the plain ptmalloc2 layout of the Python process.
    auto, hinted = analyze_heap(python_dump), analyze_heap(python_dump, "cpython")
    assert auto.allocator is AllocatorKind.CPYTHON
    assert [(c.va, c.size, c.state) for c in auto.chunks] == \
        [(c.va, c.size, c.state) for c in hinted.chunks]
    assert auto.coverage["analysis"]["requested"] == "auto"


def test_auto_analysis_of_a_non_python_heap_is_unchanged(tmp_path):
    plain = _dump(tmp_path, [sh.glibc_heap()], [LIBC_MODULE], stem="plain")
    auto, forced = analyze_heap(plain), analyze_heap(plain, "ptmalloc2")
    assert auto.allocator is AllocatorKind.PTMALLOC2
    assert [(c.va, c.size, c.state) for c in auto.chunks] == \
        [(c.va, c.size, c.state) for c in forced.chunks]
    assert all("allocator" not in c.extra for c in auto.chunks)
    detection = _detect(plain)
    scores = {c["kind"]: c["score"] for c in detection.to_dict()["candidates"]}
    assert detection.best is AllocatorKind.PTMALLOC2 and scores["cpython"] == 0.0


def test_python_process_without_pools_falls_back_to_ptmalloc2(tmp_path):
    from memdiver.core.dump_source import open_dump

    dump = _dump(tmp_path, [sh.glibc_heap()], [LIBC_MODULE, sp.PYTHON_MODULE], stem="nopools")
    with open_dump(dump) as source:
        probed = cp.probe_cpython(DetectContext(source))
    assert probed.score == 0.0
    assert any(cp.NO_POOLS_DIAGNOSTIC in e.detail for e in probed.evidence)
    assert any("CPython interpreter mapped" in e.detail for e in probed.evidence)
    assert _detect(dump).best is AllocatorKind.PTMALLOC2
    assert analyze_heap(dump).allocator is AllocatorKind.PTMALLOC2


def test_hint_returns_the_cpython_layout(layout):
    assert layout.allocator is AllocatorKind.CPYTHON
    assert layout.version_hint == "CPython 3.12"
    assert layout.confidence == 0.95
    assert layout.coverage["analysis"]["requested"] == "cpython"
    assert layout.coverage["cpython"]["version_source"] == "module name"


def test_probe_scores_pools_and_needs_an_interpreter(python_dump, tmp_path):
    from memdiver.core.dump_source import open_dump

    with open_dump(python_dump) as source:
        probed = cp.probe_cpython(DetectContext(source))
    assert probed.score > 0.95
    assert any("2 validated pymalloc pools in 1 arenas" in e.detail for e in probed.evidence)
    plain = _dump(tmp_path, [sh.glibc_heap()], [LIBC_MODULE], stem="plain")
    with open_dump(plain) as source:
        assert cp.probe_cpython(DetectContext(source)).score == 0.0


def test_re_registering_with_opt_in_restores_the_ptmalloc2_verdict(python_dump,
                                                                   restore_registry):
    # Was: re-registering WITHOUT opt_in enabled auto-detection (now the default).
    desc = get_allocator("cpython")
    from dataclasses import replace

    register_allocator(replace(desc, opt_in=True))
    detection = _detect(python_dump)
    assert detection.best is AllocatorKind.PTMALLOC2
    assert "cpython" not in [c["kind"] for c in detection.to_dict()["candidates"]]


# -- the composite layout -----------------------------------------------------------


def test_composite_holds_pymalloc_blocks_and_glibc_chunks(layout, python_dump):
    allocators = {c.extra.get("allocator") for c in layout.chunks}
    assert allocators == {"pymalloc", "ptmalloc2"}
    glibc = [c for c in layout.chunks if c.extra["allocator"] == "ptmalloc2"]
    assert [c.va for c in glibc] == [c.va for c in analyze_heap(python_dump, "ptmalloc2").chunks]


def test_pool_header_is_allocator_metadata(layout):
    header = _chunks_by_va(layout)[POOL_A]
    assert header.bin == cp.POOL_HEADER_BIN and header.size == 48
    assert header.extra["meta"] and header.extra["consistent"]
    assert list(layout.role_runs(POOL_A, POOL_A + 48)) == [(POOL_A, 48, HeapRole.ALLOCATOR_META)]


def test_live_and_freed_bytes_objects(layout):
    chunks = _chunks_by_va(layout)
    live, freed = chunks[_block(POOL_A, 80, 0)], chunks[_block(POOL_A, 80, 1)]
    assert (live.state, live.extra["type"], live.extra["bytes_len"]) == (ChunkState.IN_USE, "bytes", 32)
    assert live.extra["object_size"] == 65 and live.extra["refcnt"] == 1
    assert "residue" not in live.extra
    assert (freed.state, freed.extra["type"], freed.extra["bytes_len"]) == (ChunkState.FREE, "bytes", 33)
    assert freed.extra["residue"] and "refcnt" not in freed.extra
    assert list(layout.role_runs(freed.va, freed.end)) == [
        (freed.va, 8, HeapRole.FREE_LINK), (freed.va + 8, 72, HeapRole.FREE_DATA)]


def test_ints_untyped_blocks_and_gc_objects(layout):
    chunks = _chunks_by_va(layout)
    live_int, freed_int = chunks[_block(POOL_A, 80, 2)], chunks[_block(POOL_A, 80, 3)]
    assert (live_int.extra["type"], live_int.extra["object_size"]) == ("int", 24 + 4 * 9)
    assert (freed_int.state, freed_int.extra["type"]) == (ChunkState.FREE, "int")
    assert "type" not in chunks[_block(POOL_A, 80, 4)].extra
    untyped_live = chunks[_block(POOL_A, 80, 5)]
    assert untyped_live.state is ChunkState.IN_USE and "type" not in untyped_live.extra
    gc_tuple, managed = chunks[_block(POOL_B, 64, 0)], chunks[_block(POOL_B, 64, 1)]
    assert (gc_tuple.extra["type"], gc_tuple.extra["object_offset"]) == ("tuple", 16)
    assert (managed.extra["type"], managed.extra["object_offset"]) == ("Transport", 32)


def test_virgin_tail(layout):
    start = _block(POOL_A, 80, sp.POOL_A_CARVED)
    virgin = _chunks_by_va(layout)[start]
    assert (virgin.bin, virgin.state, virgin.end) == (cp.VIRGIN_BIN, ChunkState.FREE, POOL_A + 16384)
    assert virgin.extra["virgin_blocks"] == (16384 - 48) // 80 - sp.POOL_A_CARVED


def test_regions_arenas_and_free_lists(layout):
    (region,) = [r for r in layout.regions if r.kind == cp.ARENA_KIND]
    assert (region.va, region.size) == (POOL_A, 2 * 16384)
    (arena,) = [a for a in layout.arenas if a.kind == cp.ARENA_KIND]
    assert arena.extra["arenaindex"] == 7 and arena.extra["confirmed"]
    assert region.arena_id == arena.arena_id
    assert arena.arena_id not in {a.arena_id for a in layout.arenas if a.kind != cp.ARENA_KIND}
    (pool_list,) = [f for f in layout.free_lists if f.kind == cp.FREE_LIST_KIND]
    assert (pool_list.index, pool_list.head_va) == (4, POOL_A + 8)
    assert pool_list.chunk_vas == tuple(_block(POOL_A, 80, i) for i in sp.POOL_A_FREE)


def test_coverage_census(layout):
    census = layout.coverage["cpython"]
    assert (census["arenas"], census["pools"], census["unconfirmed_arenas"]) == (1, 2, 0)
    assert census["blocks"]["live"] == 5 and census["blocks"]["free"] == 3
    assert {r["type"] for r in census["top_types"]["free"]} == {"bytes", "int"}
    assert census["pool_bytes"] == 2 * 16384
    assert census["malloc_chunk_bytes"] > 0
    assert 0 < census["explained_fraction"] <= 1
    assert layout.coverage["malloc"]["allocator"] == "ptmalloc2"


def test_4k_pools_and_pre_312_ints(tmp_path):
    module = (0x40_0000, 0x2000, "/usr/bin/python3.9")
    dump = _dump(tmp_path, [sh.glibc_heap(), *sp.python_process(4096, sp.L39)],
                 [LIBC_MODULE, module])
    layout = analyze_heap(dump, "cpython")
    pool_a, _ = sp.pool_vas(sp.ARENA4, 4096)
    freed_int = _chunks_by_va(layout)[_block(pool_a, 80, 3)]
    assert layout.version_hint == "CPython 3.9"
    assert layout.coverage["cpython"]["pool_sizes"] == {4096: 2}
    assert (freed_int.extra["type"], freed_int.extra["object_size"]) == ("int", 60)


# -- degraded inputs ----------------------------------------------------------------


def test_no_pools_keeps_the_malloc_chunks_and_says_why(tmp_path):
    dump = _dump(tmp_path, [sh.glibc_heap()], [LIBC_MODULE, sp.PYTHON_MODULE])
    layout = analyze_heap(dump, "cpython")
    assert layout.allocator is AllocatorKind.CPYTHON and layout.confidence == 0.0
    assert cp.NO_POOLS_DIAGNOSTIC in layout.diagnostics
    assert {c.extra["allocator"] for c in layout.chunks} == {"ptmalloc2"}


def test_without_a_malloc_heap_only_pymalloc_remains(tmp_path):
    dump = _dump(tmp_path, sp.python_process(), [sp.PYTHON_MODULE])
    layout = analyze_heap(dump, "cpython")
    assert {c.extra["allocator"] for c in layout.chunks} == {"pymalloc"}
    assert "malloc" not in layout.coverage


def test_max_chunks_truncates_with_a_diagnostic(python_dump):
    layout = analyze_heap(python_dump, "cpython", max_chunks=5)
    assert len(layout.chunks) == 5
    assert "stopped after 5 chunks" in layout.diagnostics


def test_region_filter_applies_to_the_pool_scan(python_dump):
    layout = analyze_heap(python_dump, "cpython", regions=["[heap]"])
    assert cp.NO_POOLS_DIAGNOSTIC in layout.diagnostics
    assert {c.extra["allocator"] for c in layout.chunks} == {"ptmalloc2"}


def test_flat_dump_scans_the_whole_capture(tmp_path):
    path = tmp_path / "arena.raw"
    path.write_bytes(sp.arena(sp.ARENA16, 16384, sp.L312))
    layout = analyze_heap(path, "cpython", base_va=sp.ARENA16)
    assert layout.coverage["cpython"]["pools"] == 2
    assert "CPython version unknown" in " ".join(layout.diagnostics)


def test_unsupported_platform_is_a_diagnostic():
    from memdiver.heap.memory import VaMemory
    from memdiver.heap.platform import TargetPlatform

    class _Flat:
        size = 0

    platform = TargetPlatform("linux", "x86", 4, "little", "test")
    heap = cp.parse_cpython_heap(VaMemory(_Flat(), platform, base_va=0), [])
    assert heap.diagnostics == (cp.UNSUPPORTED_DIAGNOSTIC,)


def test_object_at_types_a_block(python_dump):
    from memdiver.core.dump_source import open_dump

    with open_dump(python_dump) as source:
        heap = cp.cpython_heap_in_context(DetectContext(source))
        typed = heap.object_at(_block(POOL_B, 64, 1) + 40)
        assert (typed.obj.type.name, typed.obj.va) == ("Transport", _block(POOL_B, 64, 1) + 32)
        assert heap.object_at(POOL_A + 4) is None


# -- pointer alignment ------------------------------------------------------------------


def test_cpython_object_provider(layout):
    provider = _objects_of(None, layout)
    assert isinstance(provider, CPythonHeapObjects) and provider.size_slack == 16
    tuple_block = _block(POOL_B, 64, 0)
    assert provider.object_at(tuple_block + 16 + 8) == ObjectExtent(tuple_block + 16, 32, "in_use")
    assert provider.object_at(tuple_block + 4) == ObjectExtent(tuple_block, 16, "header")
    untyped = _block(POOL_A, 80, 5)
    assert provider.object_at(untyped + 10) == ObjectExtent(untyped, 80, "in_use")
    freed = _block(POOL_A, 80, 1)
    assert provider.object_at(freed + 40) == ObjectExtent(freed, 66, "free")
    glibc = next(c for c in layout.chunks if c.extra["allocator"] == "ptmalloc2"
                 and c.user_len and "type" not in c.extra)
    assert provider.object_at(glibc.user_va) == HeapLayoutObjects(layout).object_at(glibc.user_va)


def test_member_from_source_auto_pairs_python_objects(python_dump):
    # Was: only allocator="cpython" gave CPythonHeapObjects; auto gave ptmalloc2 chunks.
    from memdiver.core.dump_source import open_dump

    with open_dump(python_dump) as source:
        assert isinstance(member_from_source(source, "cpython").objects, CPythonHeapObjects)
        assert isinstance(member_from_source(source).objects, CPythonHeapObjects)
        assert not isinstance(member_from_source(source, "ptmalloc2").objects,
                              CPythonHeapObjects)


def test_user_data_policy_is_open_to_cpython():
    # Was: CapabilityError (user_data enabled for ptmalloc2 only).
    require_user_data_allocator([{"allocator": "cpython"}], "user_data")
    require_user_data_allocator([{"allocator": "cpython"}, {"allocator": "ptmalloc2"}],
                                "user_data")
    with pytest.raises(CapabilityError, match="jemalloc"):
        require_user_data_allocator([{"allocator": "jemalloc"}], "user_data")


def test_user_data_mask_keeps_live_and_residue_payload_drops_pool_metadata(layout):
    from memdiver.engine.candidate_heap import USER_DATA_ROLES

    def roles(chunk):
        return {role for _lo, _hi, role in chunk.role_segments()}

    by_va = _chunks_by_va(layout)
    live, freed = by_va[_block(POOL_A, 80, 0)], by_va[_block(POOL_A, 80, 1)]
    header = next(c for c in layout.chunks if c.bin == cp.POOL_HEADER_BIN)
    assert roles(live) <= USER_DATA_ROLES
    assert freed.extra["residue"]
    # A freed block loses only its first word (the pool free-list link), like a
    # ptmalloc2 free chunk's fd: the stale payload stays, flagged FREE_DATA.
    assert [(lo - freed.va, hi - freed.va, role) for lo, hi, role in freed.role_segments()] == \
        [(0, 8, HeapRole.FREE_LINK), (8, freed.size, HeapRole.FREE_DATA)]
    assert not roles(header) & USER_DATA_ROLES
    glibc = [c for c in layout.chunks if c.extra["allocator"] == "ptmalloc2" and c.user_len]
    assert any(roles(c) & USER_DATA_ROLES for c in glibc)


def test_analyze_candidates_runs_user_data_on_an_auto_detected_python_heap(tmp_path,
                                                                           python_dump):
    from memdiver.app.tools_pipeline import analyze_candidates

    twin = _dump(tmp_path, [sh.glibc_heap(), *sp.python_process()],
                 [LIBC_MODULE, sp.PYTHON_MODULE], stem="twin")
    result = analyze_candidates(dump_paths=[python_dump, twin], heap_policy="user_data",
                                allocator="auto", align_by="file_offset")
    assert result["thresholds"]["heap_policy"] == "user_data"
    assert "heap_outside_user_data" in result["stages"]


def test_session_auto_allocator_resolves_to_cpython(python_dump, tmp_path):
    from memdiver.app.welford_heap import resolve_allocator
    from memdiver.core.dump_source import open_dump

    with open_dump(python_dump) as source:
        allocator, info = resolve_allocator(source, "auto")
    assert allocator == "cpython" and info["detected"]["best"] == "cpython"
    plain = _dump(tmp_path, [sh.glibc_heap()], [LIBC_MODULE], stem="plain")
    with open_dump(plain) as source:
        assert resolve_allocator(source, "auto")[0] == "ptmalloc2"


def test_consensus_projection_accepts_cpython(python_dump):
    from memdiver.core.dump_source import open_dump
    from memdiver.engine.consensus_heap import project_dump_heap

    with open_dump(python_dump) as source:
        _projection, record = project_dump_heap(source, 1 << 20, "cpython")
    assert record["allocator"] == "cpython"


# -- four surfaces ----------------------------------------------------------------------


def _surface_cases():
    from memdiver.app import tools_heap
    from tests.test_heap_surfaces import SurfaceCase

    chunk_va = _block(POOL_A, 80, 1) + 40
    return [
        SurfaceCase("heap.summary", tools_heap.heap_summary_result, "summary", "summary",
                    "heap_summary", {"allocator": "cpython"}, ["--allocator", "cpython"]),
        SurfaceCase("heap.chunks", tools_heap.heap_chunks_result, "chunks", "chunks",
                    "heap_chunks", {"allocator": "cpython", "state": "free", "page_size": 4},
                    ["--allocator", "cpython", "--state", "free", "--page-size", "4"]),
        SurfaceCase("heap.chunk_at", tools_heap.heap_chunk_at_result, "at", "chunk-at",
                    "heap_chunk_at", {"allocator": "cpython", "va": chunk_va},
                    ["--allocator", "cpython", "--va", hex(chunk_va)]),
        SurfaceCase("heap.free_lists", tools_heap.heap_free_lists_result, "free-lists",
                    "free-lists", "heap_free_lists",
                    {"allocator": "cpython", "kind": cp.FREE_LIST_KIND},
                    ["--allocator", "cpython", "--kind", cp.FREE_LIST_KIND]),
    ]


@pytest.fixture
def client(monkeypatch):
    from fastapi.testclient import TestClient

    from memdiver.api.config import get_settings
    from memdiver.api.main import create_app

    monkeypatch.delenv("MEMDIVER_ALLOWED_ROOTS", raising=False)
    get_settings.cache_clear()
    yield TestClient(create_app())
    get_settings.cache_clear()


@pytest.fixture(scope="module")
def mcp_tools():
    pytest.importorskip("mcp")
    from memdiver.mcp_server.server import create_server

    return {t.name: t for t in create_server()._tool_manager.list_tools()}


@pytest.mark.parametrize("index", range(4), ids=["summary", "chunks", "chunk_at", "free_lists"])
def test_four_surfaces_agree_on_the_cpython_layout(index, python_dump, client, mcp_tools,
                                                   capsys):
    from tests.test_heap_surfaces import _cli, _library, _mcp, _web

    case = _surface_cases()[index]
    library = _library(case, python_dump)
    assert library.get("allocator") == "cpython", library
    assert _cli(case, python_dump, capsys) == library
    assert _web(case, python_dump, client) == library
    assert _mcp(case, python_dump, mcp_tools) == library
    assert json.dumps(library)  # JSON-safe end to end


def test_summary_carries_the_census(python_dump):
    from memdiver.app import tools_heap
    from memdiver.app.session import ToolSession

    payload = tools_heap.heap_summary_result(ToolSession(), python_dump, "cpython").payload
    assert payload["coverage"]["cpython"]["pools"] == 2
    assert payload["levels"] == ["L0", "L1", "L2", "L3"]


def test_layout_core_is_the_shared_module():
    assert cp.core is ch


@pytest.mark.parametrize("runs, spans, expected", [
    ([(0, 100)], [(10, 20), (15, 30), (90, 200)], 30),
    ([(0, 10), (50, 10)], [(5, 55)], 10),
    ([(0, 10)], [], 0),
    ([(100, 10)], [(0, 50)], 0),
])
def test_covered_bytes_counts_captured_bytes_once(runs, spans, expected):
    assert cp.covered_bytes(runs, spans) == expected


def test_cli_text_summary_shows_the_census(python_dump, capsys):
    from memdiver.cli import _build_parser, _cmd_heap

    args = _build_parser().parse_args(["heap", "summary", python_dump, "--allocator", "cpython"])
    assert _cmd_heap(args) == 0
    out = capsys.readouterr().out
    assert "CPython (pymalloc):" in out and "Version:  3.12 (module name)" in out
    assert "live 5  freed 3" in out and "Top freed types (residue):" in out


def test_cli_text_summary_without_cpython_is_unchanged():
    from memdiver.cli.heap import _census_lines
    from memdiver.heap.allocators.cpython import census_block

    assert census_block({"analysis": {}}) is None and census_block({}) is None
    assert _census_lines({"coverage": {"analysis": {}}}) == []
    assert _census_lines({}) == []

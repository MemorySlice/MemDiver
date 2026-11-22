"""The allocator descriptor's ``object_provider`` and ``census_blocks`` hooks.

H3: pointer alignment asks the registry for an allocator's object view
(``engine.pointer_alignment._objects_of``) instead of naming golang / cpython.
H14: ``memdiver heap summary`` prints every allocator census through ONE generic
renderer (``cli.heap.render_census_block``) over the blocks each allocator builds
from its ``coverage`` entry. The expected text below was printed by the
hand-written per-allocator printers this replaced, so the report is unchanged.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from memdiver.cli.heap import _census_lines, render_census_block, render_summary
from memdiver.engine import pointer_alignment as PA
from memdiver.engine.pointer_alignment import (CPythonHeapObjects, GoHeapObjects,
                                               HeapLayoutObjects, ObjectExtent)
from memdiver.heap import registry
from memdiver.heap.allocators import (cpython, golang, ntheap, segheap, segheap_census,
                                      winheap_composite)
from memdiver.heap.model import (AllocatorKind, CensusBlock, CensusTable, ChunkState,
                                 HeapChunk, HeapLayout)
from memdiver.heap.registry import (AllocatorDescriptor, DetectContext, DetectScore,
                                    census_builders, get_allocator, object_provider_hook,
                                    register_allocator, registered_allocators)


@pytest.fixture
def restore_registry():
    """Snapshot the registry and put it back after the test."""
    registered_allocators()
    saved = dict(registry._ALLOCATOR_REGISTRY)  # noqa: SLF001
    yield
    registry._ALLOCATOR_REGISTRY.clear()  # noqa: SLF001
    registry._ALLOCATOR_REGISTRY.update(saved)  # noqa: SLF001


def _chunk(user_va: int = 0x1010, user_len: int = 0x30) -> HeapChunk:
    return HeapChunk(va=user_va - 0x10, size=user_len + 0x10, state=ChunkState.IN_USE,
                     header_len=0x10, user_va=user_va, user_len=user_len)


def _with_hook(kind: AllocatorKind, **hooks) -> None:
    """Re-register *kind*'s built-in descriptor with *hooks* replaced."""
    desc = get_allocator(kind)
    register_allocator(AllocatorDescriptor(**{**desc.__dict__, **hooks}))


# -------------------------------------------------------------------- object_provider (H3)


def test_builtin_object_provider_hooks():
    assert get_allocator(AllocatorKind.GOLANG).object_provider is golang.go_object_provider
    assert get_allocator(AllocatorKind.CPYTHON).object_provider is cpython.cpython_object_provider
    for kind in (AllocatorKind.PTMALLOC2, AllocatorKind.SEGMENT_HEAP, AllocatorKind.NTHEAP,
                 AllocatorKind.GENERIC, AllocatorKind.SCUDO):
        assert get_allocator(kind).object_provider is None, kind


@pytest.mark.parametrize("kind", [AllocatorKind.UNKNOWN, "unknown", "not-an-allocator"])
def test_unregistered_kind_has_no_hook(kind):
    assert object_provider_hook(kind) is None


def test_no_hook_gives_the_chunk_view_or_nothing():
    layout = HeapLayout(allocator=AllocatorKind.PTMALLOC2, chunks=(_chunk(),))
    assert type(PA._objects_of(None, layout)) is HeapLayoutObjects
    empty = PA._objects_of(None, HeapLayout(allocator=AllocatorKind.PTMALLOC2))
    assert empty.object_at(0x1010) is None and not isinstance(empty, HeapLayoutObjects)


def test_cpython_hook_needs_chunks():
    layout = HeapLayout(allocator=AllocatorKind.CPYTHON, chunks=(_chunk(),))
    assert type(PA._objects_of(None, layout)) is CPythonHeapObjects
    bare = PA._objects_of(None, HeapLayout(allocator=AllocatorKind.CPYTHON))
    assert not isinstance(bare, HeapLayoutObjects)


@pytest.mark.parametrize("spans, chunks, expected", [
    ([object()], (), GoHeapObjects),
    ([], (_chunk(),), HeapLayoutObjects),   # no validated spans: the chunks, as before
    ([], (), None),
])
def test_golang_hook_uses_the_context_heap(monkeypatch, spans, chunks, expected):
    seen = []
    heap = SimpleNamespace(spans=spans)
    monkeypatch.setattr(golang, "go_heap_in_context", lambda ctx: seen.append(ctx) or heap)
    ctx = DetectContext("source")
    provider = PA._objects_of("source", HeapLayout(allocator=AllocatorKind.GOLANG,
                                                   chunks=chunks), ctx)
    assert seen == [ctx]
    if expected is None:
        assert provider.object_at(0x1010) is None
    else:
        assert type(provider) is expected
    if expected is GoHeapObjects:
        assert provider.heap is heap


def test_golang_hook_opens_a_context_when_none_is_given(monkeypatch):
    seen = []
    monkeypatch.setattr(golang, "go_heap_in_context",
                        lambda ctx: seen.append(ctx) or SimpleNamespace(spans=[1]))
    PA._objects_of("src", HeapLayout(allocator=AllocatorKind.GOLANG))
    assert isinstance(seen[0], DetectContext) and seen[0].source == "src"


def test_plugin_hook_replaces_the_default(restore_registry):
    marker = ObjectExtent(1, 2, "in_use")

    class Plugin:
        def object_at(self, va):
            return marker

    calls = []
    _with_hook(AllocatorKind.PTMALLOC2,
               object_provider=lambda layout, ctx: calls.append((layout, ctx)) or Plugin())
    layout = HeapLayout(allocator=AllocatorKind.PTMALLOC2, chunks=(_chunk(),))
    provider = PA._objects_of("src", layout, "ctx")
    assert provider.object_at(0) is marker and calls == [(layout, "ctx")]


def test_plugin_hook_returning_none_keeps_the_default(restore_registry):
    _with_hook(AllocatorKind.SEGMENT_HEAP, object_provider=lambda layout, ctx: None)
    layout = HeapLayout(allocator=AllocatorKind.SEGMENT_HEAP, chunks=(_chunk(),))
    assert type(PA._objects_of(None, layout, None)) is HeapLayoutObjects


def test_windows_bounded_member_goes_through_the_registry(monkeypatch, restore_registry):
    """A windows-family hook is honoured by ``windows_heap_bounded_member`` too."""
    sentinel = object()
    _with_hook(AllocatorKind.NTHEAP, object_provider=lambda layout, ctx: sentinel)
    layout = HeapLayout(allocator=AllocatorKind.NTHEAP, chunks=(_chunk(),))
    monkeypatch.setattr("memdiver.core.module_relative.is_minidump_module_msl", lambda s: True)
    monkeypatch.setattr("memdiver.heap.analyze.analyze_heap_in_context",
                        lambda s, a="auto": (layout, "ctx"))
    built = []
    monkeypatch.setattr(PA, "_minidump_member", lambda s, objects: built.append(objects) or "M")
    assert PA.windows_heap_bounded_member("src") == "M" and built == [sentinel]


def test_windows_heap_layout_asks_the_registry_on_each_call(monkeypatch, restore_registry):
    layout = HeapLayout(allocator=AllocatorKind.GENERIC, chunks=(_chunk(),))
    monkeypatch.setattr("memdiver.heap.analyze.analyze_heap_in_context",
                        lambda s, a="auto": (layout, "ctx"))
    assert PA._windows_heap_layout("src") is None
    _with_hook(AllocatorKind.GENERIC, os_family=registry.OS_WINDOWS)
    assert PA._windows_heap_layout("src") == (layout, "ctx")


# ---------------------------------------------------------------------- census_blocks (H14)


EXPLAINED = {"explained_fraction": 0.678, "private_captured_bytes": 1531904}
SEGMENT_HEAP = {"heap_count": 2, "refused_candidates": [1],
                "heap_key": {"derived": True, "variant": "v2", "page_segments": 4},
                "lfh_key": {"derived": True, "subsegments": 9}, "explained": EXPLAINED,
                "heaps": [{"va": 0x1f0000, "role": "process", "profile": "seg_26100plus",
                           "page_segments": 3, "vs": {"chunks": 40, "busy": 30},
                           "lfh": {"decoded": 5, "subsegments": 6, "blocks": 99, "busy": 50},
                           "backend_blocks": 7, "large_allocations": 1},
                          {"va": None, "role": "private"}]}
NT_HEAP = {"heaps_valid": 2, "heaps_refused": 1, "explained_bytes": 5000,
           "owned_committed_bytes": 9000,
           "heaps": [{"heap_va": 0x2a0000, "process_heap": True, "frontend_type": "lfh",
                      "segments": 1, "entries": 30, "busy": 20, "lfh": {"blocks": 12},
                      "large_blocks": 0, "committed_bytes": 65536},
                     {"heap_va": 0x3b0000, "frontend_type": None, "segments": 2}]}
CPYTHON = {"version": [3, 11, 4], "version_source": "Py_Version", "explained_fraction": 0.4321,
           "arenas": 3, "pools": 70, "pool_bytes": 286720, "anonymous_bytes": 9000000,
           "blocks": {"live": 10, "free": 4, "virgin": 2},
           "top_types": {"live": [{"type": f"t{i}", "count": 100 - i, "bytes": 1000 * i}
                                  for i in range(10)],
                         "free": [{"type": "bytes", "count": 2, "bytes": 64}]}}
COMPOSED = {"primary": "segment_heap", "secondary": "nt_heap", "secondary_chunks": 3,
            "overlaps_dropped": 0, "explained": EXPLAINED}

#: Printed by the replaced ``_cpython_census_lines`` / ``_segment_heap_census_lines`` /
#: ``_nt_heap_census_lines`` / ``_windows_heaps_lines`` for the coverage below.
ALL_EXPECTED = [
    "", "CPython (pymalloc):",
    "  Version:  3.11.4 (Py_Version)",
    "  Arenas:   3  pools: 70 (286720 bytes)",
    "  Blocks:   live 10  freed 4  virgin 2  unknown 0",
    "  Explained: 43.2% of 9000000 captured anonymous bytes",
    "", "Top live types:",
    "TYPE  COUNT  BYTES",
    "t0    100    0", "t1    99     1000", "t2    98     2000", "t3    97     3000",
    "t4    96     4000", "t5    95     5000", "t6    94     6000", "t7    93     7000",
    "", "Top freed types (residue):",
    "TYPE   COUNT  BYTES",
    "bytes  2      64",
    "", "Windows segment heap:",
    "  Heaps:    2 (refused candidates: 1)",
    "  HeapKey:  derived (v2, 4 page segments)",
    "  LfhKey:   derived (9 subsegments agree)",
    "  Explained: 67.8% of 1531904 captured private bytes",
    "",
    "HEAP      ROLE     PROFILE        SEGMENTS  VS CHUNKS         LFH SUBSEGS  "
    "LFH BLOCKS        BACKEND  LARGE",
    "0x1f0000  process  seg_26100plus  3         40 (30 busy)      5/6          "
    "99 (50 busy)      7        1",
    "-         private  None           None      None (None busy)  None/None    "
    "None (None busy)  None     None",
    "", "Windows NT heap:",
    "  Heaps:    2 valid (refused candidates: 1)",
    "  Explained: 5000 of 9000 committed heap bytes",
    "",
    "HEAP      ROLE     FRONTEND  SEGMENTS  ENTRIES  BUSY  LFH BLOCKS  LARGE  COMMITTED",
    "0x2a0000  process  lfh       1         30       20    12          0      65536",
    "0x3b0000  private  None      2         None     None  -           None   None",
    "", "Windows heaps (composed):",
    "  segment_heap + 3 nt_heap chunks (overlaps dropped: 0)",
    "  Explained: 67.8% of 1531904 captured private bytes",
]


def test_every_census_prints_as_before():
    coverage = {"cpython": CPYTHON, "segment_heap": SEGMENT_HEAP, "ntheap": NT_HEAP,
                "windows_heaps": COMPOSED}
    assert _census_lines({"coverage": coverage}) == ALL_EXPECTED
    summary = render_summary({"coverage": coverage})
    start = summary.index("CPython (pymalloc):") - 1
    assert summary[start:start + len(ALL_EXPECTED)] == ALL_EXPECTED
    assert summary[start + len(ALL_EXPECTED):][:2] == ["", "Evidence:"]


@pytest.mark.parametrize("coverage, expected", [
    ({"cpython": {"blocks": {}}}, [
        "", "CPython (pymalloc):", "  Version:  unknown (not found)",
        "  Arenas:   None  pools: None (None bytes)",
        "  Blocks:   live 0  freed 0  virgin 0  unknown 0",
        "  Explained: - of None captured anonymous bytes"]),
    ({"segment_heap": {"heap_count": 0, "heap_key": {"refusal": "no seg"},
                       "lfh_key": {"survivors": 3}, "heaps": []}}, [
        "", "Windows segment heap:", "  Heaps:    0 (refused candidates: 0)",
        "  HeapKey:  refused (no seg)", "  LfhKey:   refused (3 candidates)",
        "  Explained: - of None captured private bytes"]),
    ({"ntheap": {}}, [
        "", "Windows NT heap:", "  Heaps:    None valid (refused candidates: None)",
        "  Explained: None of None committed heap bytes"]),
    ({"windows_heaps": {"primary": "nt_heap", "secondary": "segment_heap"}}, [
        "", "Windows heaps (composed):",
        "  nt_heap + None segment_heap chunks (overlaps dropped: None)",
        "  Explained: - of None captured private bytes"]),
    ({"cpython": [1, 2], "analysis": {}}, []),
    ({}, []),
    (None, []),
], ids=["cpython-bare", "segment-refused", "nt-empty", "composed-bare", "non-dict", "empty",
        "null"])
def test_census_edge_cases_print_as_before(coverage, expected):
    assert _census_lines({"coverage": coverage}) == expected


def test_no_coverage_key_prints_nothing():
    assert _census_lines({}) == []


def test_builtin_census_hooks_in_print_order():
    assert census_builders() == (cpython.census_block, segheap_census.census_block,
                                 ntheap.census_block, winheap_composite.census_block)
    assert segheap.CENSUS_BLOCKS == {AllocatorKind.SEGMENT_HEAP: (segheap_census.census_block,)}


def test_plugin_census_block_is_printed_by_the_generic_renderer(restore_registry):
    def build(coverage):
        if "foo" not in coverage:
            return None
        return CensusBlock("Foo heap", (("Pools", str(coverage["foo"])),),
                           (CensusTable(("A", "B"), ((1, 2),)),))

    _with_hook(AllocatorKind.GENERIC, census_blocks=(build,))
    assert _census_lines({"coverage": {"foo": 7}}) == [
        "", "Foo heap:", "  Pools:    7", "", "A  B", "1  2"]
    assert _census_lines({"coverage": {}}) == []


def test_render_census_block_layout():
    block = CensusBlock("T", (("Explained", "x"), ("", "bare"), ("Ab", "y")), (
        CensusTable(("C",), ()), CensusTable(("C",), ((1,),), title="Named"),
        CensusTable(("C", "D"), (("a", None),))))
    assert render_census_block(block) == [
        "", "T:", "  Explained: x", "  bare", "  Ab:       y",
        "", "Named:", "C", "1", "", "C  D", "a  None"]


def test_descriptor_hook_defaults():
    desc = AllocatorDescriptor(kind=AllocatorKind.GENERIC,
                               detect=lambda ctx: DetectScore(0.0))
    assert desc.object_provider is None and desc.census_blocks == ()

"""Segment heap gating, registration and Linux/Android regression.

The segment heap must score 0 -- without reading memory -- on every non-Windows
dump, and registering it must not change any existing allocator's score.
"""
from __future__ import annotations

import pytest

from memdiver.cli._shared import ALLOCATOR_CHOICES
from memdiver.core.dump_source import open_dump
from memdiver.heap import registry
from memdiver.heap.allocators import segheap, winheap_common as W
from memdiver.heap.analyze import analyze_heap, parse_allocator_hint
from memdiver.heap.detect import rank_candidates
from memdiver.heap.model import AllocatorKind
from memdiver.heap.platform import TargetPlatform
from memdiver.heap.registry import DetectContext, get_allocator, registered_allocators
from memdiver.msl.enums import ArchType, OSType
from memdiver.msl.types import MslVasEntry
from memdiver.msl.writer import ModuleEntrySpec, MslWriter
from tests import _heap_segheap_fixtures as F
from tests.fixtures import synth_heap as sh

LINUX = TargetPlatform("linux", "x86_64", 8, "little", "test")
_RW, _RX = 0x03, 0x05


class _NoReads(F.SparseMemory):
    def read(self, va, n):
        raise AssertionError("the gate must not read memory")

    def view_window_segments(self, offset, length, view="vas"):
        raise AssertionError("the gate must not scan memory")


@pytest.fixture
def restore_registry():
    registered_allocators()
    saved = dict(registry._ALLOCATOR_REGISTRY)  # noqa: SLF001
    yield
    registry._ALLOCATOR_REGISTRY.clear()  # noqa: SLF001
    registry._ALLOCATOR_REGISTRY.update(saved)  # noqa: SLF001


# -- gate ------------------------------------------------------------------------------


def test_no_ntdll_and_not_windows_scores_zero_without_reading():
    mem = _NoReads(LINUX)
    ctx = F.context(F.SparseMemory(LINUX), modules=["/usr/lib/libc.so.6"])
    ctx.__dict__["memory"] = mem
    score = segheap.probe_segment_heap(ctx)
    assert score.score == 0.0
    assert score.evidence[0].detail == W.NO_NTDLL_REASON


def test_windows_module_path_is_matched_on_a_posix_host():
    mem = F.SparseMemory(TargetPlatform("unknown", "x86_64", 8, "little", "assumed"))
    F.standard_heap(mem)
    ctx = F.context(mem, modules=["C:\\WINDOWS\\SYSTEM32\\NTDLL.DLL"])
    assert W.ntdll_present(ctx)
    assert segheap.probe_segment_heap(ctx).score == 1.0


def test_windows_platform_alone_passes_the_gate():
    mem = F.SparseMemory()
    F.standard_heap(mem)
    assert segheap.probe_segment_heap(F.context(mem, modules=[])).score == 1.0


def test_scan_signature_is_page_granular():
    mem = F.SparseMemory()
    mem.put(0x5000 + 0x10, "<I", 0xDDEEDDEE)
    mem.put(0x6000 + 0x18, "<I", 0xDDEEDDEE)      # not at +0x10 of a page
    hits = W.scan_signature(mem, offset=0x10, signature=0xDDEEDDEE, granularity=F.PAGE)
    assert hits == [0x5000]


def test_list_walk_reports_a_cycle_as_incomplete():
    mem = F.SparseMemory()
    mem.put(0x1000, "<Q", 0x2000)
    mem.put(0x2000, "<Q", 0x3000)
    mem.put(0x3000, "<Q", 0x2000)
    entries, complete = W.list_walk(W.WinReader(mem), 0x1000)
    assert entries == [0x2000, 0x3000] and complete is False


# -- registration ----------------------------------------------------------------------


def test_segment_heap_is_registered_and_selectable():
    desc = get_allocator(AllocatorKind.SEGMENT_HEAP)
    assert desc is not None and desc.parse is segheap.parse_segment_heap
    # Was: not desc.reduce_ready (reduce-ready since 2026-11-21).
    assert not desc.opt_in and desc.reduce_ready and desc.priority == 50
    assert "segment_heap" in ALLOCATOR_CHOICES
    assert parse_allocator_hint("segment_heap") is AllocatorKind.SEGMENT_HEAP


# -- Linux / Android regression -----------------------------------------------------------


LINUX_FIXTURES = {
    "glibc": (lambda: sh.glibc_heap(), OSType.LINUX, "/usr/lib/x86_64-linux-gnu/libc.so.6"),
    "scudo": (lambda: sh.scudo_primary(), OSType.ANDROID,
              "/apex/com.android.runtime/lib64/bionic/libc.so"),
    "mallocng": (lambda: sh.mallocng_group(), OSType.LINUX, "/lib/ld-musl-x86_64.so.1"),
    "jemalloc": (lambda: sh.jemalloc_slab(), OSType.LINUX, "/usr/lib/libjemalloc.so.2"),
}


def _write_linux_msl(path, heap, os_type, module_path):
    writer = MslWriter(path, os_type=os_type, arch_type=ArchType.X86_64)
    vas = []
    for idx, (va, size, name) in enumerate(heap.regions):
        writer.add_memory_region(va, heap.region_bytes(idx), protection=_RW)
        vas.append(MslVasEntry(va, size, _RW, 0, name))
    writer.add_module_list_index([ModuleEntrySpec(0x7F00_0000_0000, 0x1000, module_path)])
    vas.append(MslVasEntry(0x7F00_0000_0000, 0x1000, _RX, 0, module_path))
    writer.add_vas_map(vas)
    writer.write()
    return path


def _scores(src):
    return {c.kind: c.score for c in rank_candidates(DetectContext(src))}


@pytest.mark.parametrize("name", sorted(LINUX_FIXTURES))
def test_linux_fixtures_score_zero_and_other_scores_are_unchanged(
        tmp_path, name, restore_registry):
    build, os_type, module = LINUX_FIXTURES[name]
    path = _write_linux_msl(tmp_path / f"{name}.msl", build(), os_type, module)
    with open_dump(path) as src:
        with_segheap = _scores(src)
    registry.unregister_allocator(AllocatorKind.SEGMENT_HEAP)
    with open_dump(path) as src:
        without = _scores(src)
    assert with_segheap.pop(AllocatorKind.SEGMENT_HEAP) == 0.0
    assert with_segheap == without


# -- end to end through an .msl --------------------------------------------------------------


def _write_windows_msl(path, mem):
    writer = MslWriter(path, os_type=OSType.WINDOWS, arch_type=ArchType.ARM64)
    vas = []
    for va, n in mem.runs():
        writer.add_memory_region(va, mem.read(va, n), protection=_RW)
        vas.append(MslVasEntry(va, n, _RW, 0, ""))
    writer.add_module_list_index([ModuleEntrySpec(0x7FF8_0000_0000, 0x1000, F.NTDLL)])
    vas.append(MslVasEntry(0x7FF8_0000_0000, 0x1000, _RX, 0, F.NTDLL))
    writer.add_vas_map(vas)
    writer.write()
    return path


def test_auto_detects_segment_heap_in_a_windows_msl(tmp_path):
    mem = F.SparseMemory()
    heap = F.standard_heap(mem)
    path = _write_windows_msl(tmp_path / "win.msl", mem)
    with open_dump(path) as src:
        layout = analyze_heap(src)
    assert layout.allocator is AllocatorKind.SEGMENT_HEAP
    census = layout.coverage["segment_heap"]
    assert census["heap_key"]["derived"] and census["lfh_key"]["derived"]
    sub, size, count, fbo = heap.placed.lfh[0]
    block = layout.chunk_at(sub + fbo)
    assert block.extra["component"] == "lfh" and block.size == size

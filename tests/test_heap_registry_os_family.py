"""The allocator descriptor's ``os_family`` / ``user_data_ready`` flags.

H1: one OS gate in :func:`memdiver.heap.registry.run_detector` -- a detector
whose ``os_family`` does not match the source scores 0 and is never called.
H2: the hand-written allocator lists (``USER_DATA_ALLOCATORS``,
``WINDOWS_HEAP_KINDS``, CLI choices, MCP / API prose) derive from the flags.
"""

from __future__ import annotations

from typing import List, Sequence

import pytest

from memdiver.heap import registry
from memdiver.heap.allocators import winheap_common as W
from memdiver.heap.detect import rank_candidates
from memdiver.heap.model import AllocatorKind, Evidence
from memdiver.heap.platform import MappedRegion, TargetPlatform
from memdiver.heap.registry import (OS_ANY, OS_LINUX, OS_MACOS, OS_WINDOWS,
                                    AllocatorDescriptor, DetectContext,
                                    DetectScore, describe_allocators,
                                    get_allocator, registered_kinds, run_detector,
                                    user_data_kinds, windows_heap_kinds)

X64_LINUX = TargetPlatform("linux", "x86_64", 8, "little", "test")
X64_WINDOWS = TargetPlatform("windows", "x86_64", 8, "little", "test")
X64_UNKNOWN = TargetPlatform("unknown", "x86_64", 8, "little", "test")
NTDLL_PATH = "C:\\Windows\\System32\\ntdll.dll"

#: The decision per built-in kind (Go and CPython run on Windows too).
EXPECTED_OS_FAMILY = {
    "ptmalloc2": OS_LINUX, "dlmalloc": OS_LINUX, "scudo": OS_LINUX,
    "mallocng": OS_LINUX, "jemalloc": OS_LINUX, "golang": OS_ANY,
    "generic": OS_ANY, "cpython": OS_ANY, "segment_heap": OS_WINDOWS,
    "nt_heap": OS_WINDOWS, "libmalloc": OS_MACOS,
}


class _Recorder:
    """A detect function that records whether it was called."""

    def __init__(self) -> None:
        self.calls = 0

    def __call__(self, ctx: DetectContext) -> DetectScore:
        self.calls += 1
        return DetectScore(0.7, [Evidence("plugin", "called", 0.7)])


def _regions(*, ntdll: bool) -> List[MappedRegion]:
    regions = [MappedRegion(0x1000, 0x1000, "rw-p", "[heap]", None, True)]
    if ntdll:
        regions.append(MappedRegion(0x7FFA_0000_0000, 0x1000, "r-xp", NTDLL_PATH,
                                    NTDLL_PATH, True))
    return regions


def _ctx(platform: TargetPlatform, *, ntdll: bool = False,
         modules: Sequence[str] = ()) -> DetectContext:
    return DetectContext(None, platform=platform, regions=_regions(ntdll=ntdll),
                         modules=list(modules))


def _desc(family: str, recorder: _Recorder) -> AllocatorDescriptor:
    return AllocatorDescriptor(AllocatorKind.JEMALLOC, recorder, os_family=family)


# -- the source's OS -------------------------------------------------------------------


@pytest.mark.parametrize("platform, ntdll, modules, family", [
    (X64_WINDOWS, False, [], OS_WINDOWS),
    (X64_UNKNOWN, True, [], OS_WINDOWS),
    (X64_UNKNOWN, False, ["C:\\WINDOWS\\SYSTEM32\\NTDLL.DLL"], OS_WINDOWS),
    (X64_LINUX, False, ["/usr/lib/libc.so.6"], OS_LINUX),
    (X64_UNKNOWN, False, [], OS_LINUX),
])
def test_source_os_family(platform, ntdll, modules, family):
    ctx = _ctx(platform, ntdll=ntdll, modules=modules)
    assert ctx.os_family == family
    assert W.is_windows_target(ctx) is (family == OS_WINDOWS)


# -- H1: the one OS gate ----------------------------------------------------------------


def test_linux_detector_on_windows_scores_zero_without_being_called():
    recorder = _Recorder()
    result = run_detector(_desc(OS_LINUX, recorder), _ctx(X64_WINDOWS))
    assert recorder.calls == 0
    assert result.score == 0.0
    assert [(e.source, e.weight) for e in result.evidence] == [("os", 0.0)]
    assert result.evidence[0].detail == (
        "Windows process (ntdll.dll mapped or platform windows): "
        "jemalloc is not a Windows allocator")


def test_windows_detector_off_windows_keeps_the_winheap_refusal_text():
    recorder = _Recorder()
    ctx = _ctx(X64_LINUX)
    result = run_detector(_desc(OS_WINDOWS, recorder), ctx)
    assert recorder.calls == 0
    assert result == W.gate_refusal(ctx)  # byte-identical Linux output


@pytest.mark.parametrize("family, platform", [
    (OS_ANY, X64_WINDOWS), (OS_ANY, X64_LINUX),
    (OS_LINUX, X64_LINUX), (OS_LINUX, X64_UNKNOWN), (OS_WINDOWS, X64_WINDOWS),
])
def test_matching_or_any_family_runs_the_detector(family, platform):
    recorder = _Recorder()
    result = run_detector(_desc(family, recorder), _ctx(platform))
    assert recorder.calls == 1
    assert result.score == 0.7


def test_unknown_os_family_is_rejected():
    with pytest.raises(ValueError, match="os_family"):
        AllocatorDescriptor(AllocatorKind.JEMALLOC, _Recorder(), os_family="invalid")


def test_plugin_default_family_is_any():
    assert AllocatorDescriptor(AllocatorKind.JEMALLOC, _Recorder()).os_family == OS_ANY


def test_builtin_os_families():
    assert {k.value: get_allocator(k).os_family
            for k in registered_kinds()} == EXPECTED_OS_FAMILY


def test_ranked_linux_allocators_score_zero_on_windows_even_with_their_names():
    """Give Linux allocators score zero for a Windows capture with Linux map names."""
    ctx = _ctx(X64_WINDOWS, ntdll=True, modules=["/usr/lib/libc.so.6"])
    by_kind = {c.kind.value: c for c in rank_candidates(ctx)}
    for kind, family in EXPECTED_OS_FAMILY.items():
        if family == OS_LINUX:
            assert by_kind[kind].score == 0.0, kind
            assert [e.source for e in by_kind[kind].evidence] == ["os"], kind


# -- H2: derived lists ----------------------------------------------------------------


def test_user_data_kinds_in_declaration_order():
    assert user_data_kinds() == ("ptmalloc2", "golang", "cpython", "segment_heap", "nt_heap")
    from memdiver.app._pipeline_heap import USER_DATA_ALLOCATORS

    assert USER_DATA_ALLOCATORS == user_data_kinds()


def test_windows_heap_kinds_derived():
    from memdiver.engine.pointer_alignment import WINDOWS_HEAP_KINDS

    assert windows_heap_kinds() == {"segment_heap", "nt_heap"} == WINDOWS_HEAP_KINDS


def test_cli_choices_derived_and_order_unchanged():
    from memdiver.cli import _shared

    assert _shared.ALLOCATOR_CHOICES == (
        "auto", "ptmalloc2", "dlmalloc", "scudo", "mallocng", "jemalloc", "golang",
        "generic", "cpython", "segment_heap", "nt_heap", "libmalloc")
    assert _shared.SEARCH_REDUCE_ALLOCATOR_CHOICES == (
        "auto", "golang", "cpython", "ptmalloc2", "segment_heap", "nt_heap", "off")
    assert _shared.SEARCH_REDUCE_ALLOCATOR_CHOICES[1:-1] == tuple(
        k.value for k in registry.reduce_ready_kinds())


def test_describe_allocators_names_every_kind_with_its_flags():
    text = describe_allocators()
    for kind in registered_kinds():
        assert kind.value in text
    assert "generic (heuristic)" in text
    assert "nt_heap (Windows)" in text
    assert "segment_heap (Windows)" in text


def test_fill_allocator_prose_replaces_every_placeholder():
    from memdiver.mcp_server.server import fill_allocator_prose

    doc = "a @ALLOCATORS@ b (@ALLOCATOR_CHOICES@) c @USER_DATA_ALLOCATORS@ only"
    filled = fill_allocator_prose(doc)
    assert "@" not in filled
    assert '("auto", "ptmalloc2",' in filled and '"libmalloc" or "off")' in filled
    assert "ptmalloc2, golang, cpython, segment_heap, nt_heap only" in filled
    assert fill_allocator_prose(None) is None


def test_no_mcp_tool_description_keeps_a_placeholder():
    pytest.importorskip("mcp")
    from tests._drift_guard import mcp_tools

    left = [t.name for t in mcp_tools() if "@ALLOCATOR" in (t.description or "")
            or "@USER_DATA_ALLOCATORS@" in (t.description or "")]
    assert not left

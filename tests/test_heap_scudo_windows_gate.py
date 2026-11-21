"""The scudo content probe refuses a Windows process (ntdll.dll / platform windows).

A Windows private heap can carry 16-byte words that pass scudo's header
checks on a stride; without an OS gate the fallback scan over anonymous
writable regions scored 0.87 on a real Windows minidump. Linux / Android
probe scores must be unchanged.
"""
from __future__ import annotations

from typing import List, Optional

from memdiver.heap.allocators import scudo
from memdiver.heap.detect import rank_candidates
from memdiver.heap.model import AllocatorKind
from memdiver.heap.platform import MappedRegion, TargetPlatform
from memdiver.heap.registry import DetectContext
from tests.fixtures import synth_heap as sh

ARM64_ANDROID = TargetPlatform("android", "arm64", 8, "little", "test")
X64_WINDOWS = TargetPlatform("windows", "x86_64", 8, "little", "test")
X64_UNKNOWN = TargetPlatform("unknown", "x86_64", 8, "little", "test")
NTDLL_PATH = "C:\\Windows\\System32\\ntdll.dll"
NTDLL_VA = 0x7FFA_0000_0000


class HeapMemory:
    """Serves the synthetic heap's bytes; counts reads."""

    def __init__(self, heap: sh.SynthHeap, platform: TargetPlatform):
        self.heap = heap
        self.platform = platform
        self.reads = 0

    def read(self, va: int, n: int) -> Optional[bytes]:
        self.reads += 1
        try:
            return self.heap.read(va, n)
        except ValueError:
            return None


def _heap_regions(heap: sh.SynthHeap, name: str) -> List[MappedRegion]:
    return [MappedRegion(va, size, "rw-p", name, None, True)
            for va, size, _ in heap.regions]


def _ntdll_region() -> MappedRegion:
    return MappedRegion(NTDLL_VA, 0x1000, "r-xp", NTDLL_PATH, NTDLL_PATH, True)


def _ctx(platform: TargetPlatform, *, ntdll: bool, name: str = "",
         heap: Optional[sh.SynthHeap] = None) -> DetectContext:
    heap = heap or sh.scudo_primary()
    regions = _heap_regions(heap, name) + ([_ntdll_region()] if ntdll else [])
    modules = [NTDLL_PATH] if ntdll else []
    ctx = DetectContext(None, platform=platform, regions=regions, modules=modules)
    ctx.__dict__["memory"] = HeapMemory(heap, platform)
    return ctx


def _assert_refused(ctx: DetectContext) -> None:
    result = scudo.probe_scudo(ctx)
    assert result.score == 0.0
    assert [e.source for e in result.evidence] == ["os"]
    assert "Windows" in result.evidence[0].detail
    assert result.evidence[0].weight == 0.0
    assert ctx.memory.reads == 0


def test_baseline_unnamed_scudo_bytes_trigger_the_probe():
    """Without the gate these bytes score high: the refusals below are real."""
    assert scudo.probe_scudo(_ctx(X64_UNKNOWN, ntdll=False)).score >= 0.8


def test_ntdll_with_windows_path_refuses_before_reading_memory():
    _assert_refused(_ctx(X64_UNKNOWN, ntdll=True))


def test_windows_platform_without_ntdll_refuses():
    _assert_refused(_ctx(X64_WINDOWS, ntdll=False))


def test_windows_refusal_wins_over_scudo_region_names():
    _assert_refused(_ctx(X64_WINDOWS, ntdll=True, name="[anon:scudo:primary]"))


def test_ntdll_basename_matches_case_insensitively():
    ctx = _ctx(X64_UNKNOWN, ntdll=False)
    ctx.__dict__["modules"] = ["C:\\WINDOWS\\SYSTEM32\\NTDLL.DLL"]
    _assert_refused(ctx)


def test_android_probe_unchanged():
    ctx = _ctx(ARM64_ANDROID, ntdll=False, name="[anon:scudo:primary]")
    result = scudo.probe_scudo(ctx)
    assert result.score >= 0.8
    assert result.evidence[0].source == "content"


def test_android_random_region_still_low():
    ctx = _ctx(ARM64_ANDROID, ntdll=False, name="[anon:scudo:primary]",
               heap=sh.random_region())
    assert scudo.probe_scudo(ctx).score < 0.2


def test_ranked_scudo_candidate_is_zero_on_windows():
    candidates = rank_candidates(_ctx(X64_UNKNOWN, ntdll=True))
    scudo_score = next(c.score for c in candidates if c.kind is AllocatorKind.SCUDO)
    assert scudo_score == 0.0

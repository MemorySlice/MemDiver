"""NT heap gating: Linux / non-ntdll / 32-bit targets score 0 and parse to nothing."""

from __future__ import annotations

from memdiver.heap.allocators import ntheap
from memdiver.heap.allocators.winheap_common import NO_NTDLL_REASON, UNSUPPORTED_REASON
from memdiver.heap.model import AllocatorKind
from memdiver.heap.platform import TargetPlatform
from memdiver.heap.registry import ParseOptions
from tests.fixtures import synth_heap as sh
from tests.test_heap_ntheap_synth import WINDOWS, NtHeapImage, open_image

__all__ = ["open_image"]  # the fixture is used by name

LINUX = TargetPlatform("linux", "x86_64", 8, "little", "test")
LIBC = "/usr/lib/x86_64-linux-gnu/libc.so.6"


def _nt_heap() -> sh.SynthHeap:
    image = NtHeapImage()
    image.entry(0x40)
    return image.finish().synth()


def test_linux_glibc_fixture_scores_zero(open_image):
    ctx = open_image(sh.glibc_heap(), platform=LINUX, modules=[LIBC])
    probed = ntheap.probe_ntheap(ctx)
    assert probed.score == 0.0 and probed.evidence[0].detail == NO_NTDLL_REASON
    layout = ntheap.parse_ntheap(ctx.memory, ctx, ParseOptions())
    assert layout.chunks == () and NO_NTDLL_REASON in layout.diagnostics


def test_nt_heap_bytes_without_ntdll_still_score_zero(open_image):
    ctx = open_image(_nt_heap(), platform=LINUX, modules=[LIBC])
    assert ntheap.probe_ntheap(ctx).score == 0.0
    assert "_winheap_ntheap_scan" not in ctx.__dict__  # gated before any scan


def test_ntdll_with_a_windows_separator_opens_the_gate(open_image):
    ctx = open_image(_nt_heap(), platform=LINUX, modules=["C:\\WINDOWS\\SYSTEM32\\NTDLL.DLL"])
    assert ntheap.probe_ntheap(ctx).score > 0.0


def test_windows_without_any_nt_heap_scores_zero(open_image):
    ctx = open_image(sh.glibc_heap(), platform=WINDOWS)
    probed = ntheap.probe_ntheap(ctx)
    assert probed.score == 0.0
    assert any(e.detail == ntheap.NO_HEAP_DIAGNOSTIC for e in probed.evidence)


def test_32_bit_windows_is_refused(open_image):
    wow = TargetPlatform("windows", "x86", 4, "little", "test")
    ctx = open_image(_nt_heap(), platform=wow)
    probed = ntheap.probe_ntheap(ctx)
    assert probed.score == 0.0 and probed.evidence[0].detail == UNSUPPORTED_REASON


def test_descriptor_overrides_follow_the_allocator_kind():
    if hasattr(AllocatorKind, "NTHEAP"):
        assert ntheap.DESCRIPTOR_OVERRIDES == {
            AllocatorKind.NTHEAP: (ntheap.probe_ntheap, ntheap.parse_ntheap)}
    else:  # not registered yet: never claim another kind
        assert ntheap.DESCRIPTOR_OVERRIDES == {}
        assert ntheap.NTHEAP_ALLOCATOR_KIND is AllocatorKind.UNKNOWN

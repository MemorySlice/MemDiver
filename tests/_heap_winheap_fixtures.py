"""Build a synthetic Windows process with a segment heap and an NT heap.

The segment heap comes from :mod:`tests._heap_segheap_fixtures` (a sparse,
page-granular memory); the NT heap is a byte-exact
:class:`tests.test_heap_ntheap_synth.NtHeapImage` copied into the same memory,
so both parsers (and the real signature scans) run over one process. Every VA
and key is invented.
"""

from __future__ import annotations

from typing import Optional

from memdiver.heap.registry import DetectContext
from tests import _heap_segheap_fixtures as F
from tests.test_heap_ntheap_synth import NtHeapImage

#: The NT heap's base: 64 KiB aligned, far from the segment heap's VAs.
NT_HEAP_VA = 0x0000_0300_0000_0000
#: Committed size of a process-heap-like NT heap (>= ntheap.PROCESS_HEAP_BYTES).
BIG_NT_HEAP = 0x50000
SMALL_NT_HEAP = 0x10000


def nt_heap_image(size: int = SMALL_NT_HEAP) -> NtHeapImage:
    """A validated NT heap at :data:`NT_HEAP_VA`: two busy entries + a free filler."""
    image = NtHeapImage(va=NT_HEAP_VA, size=size)
    image.entry(0x40, unused=0x0C)
    image.entry(0x80, unused=0x10)
    return image.finish()


def copy_into(mem: F.SparseMemory, image: NtHeapImage) -> None:
    """Write every captured region of *image* into *mem* (UCRs stay unmapped)."""
    synth = image.synth()
    offset = 0
    for va, size, _name in synth.regions:
        _write_pages(mem, va, synth.data[offset:offset + size])
        offset += size


def _write_pages(mem: F.SparseMemory, va: int, data: bytes) -> None:
    mem.map(va, len(data))
    cursor = 0
    while cursor < len(data):
        page = (va + cursor) - (va + cursor) % F.PAGE
        start = va + cursor - page
        take = min(len(data) - cursor, F.PAGE - start)
        mem.pages[page][start:start + take] = data[cursor:cursor + take]
        cursor += take


def windows_process(*, nt_size: int = SMALL_NT_HEAP,
                    process_heap: Optional[str] = "segment") -> DetectContext:
    """A context over a standard segment heap plus one NT heap.

    *process_heap* is ``"segment"`` / ``"nt"`` (the heap ``PEB.ProcessHeap``
    names; both heaps are listed) or ``None`` (no TEB, PEB unreachable).
    """
    mem = F.SparseMemory()
    F.standard_heap(mem)
    copy_into(mem, nt_heap_image(nt_size))
    source = None
    if process_heap is not None:
        heaps = [F.HEAP_VA, NT_HEAP_VA]
        source = F.add_peb(mem, heaps if process_heap == "segment" else heaps[::-1])
    return F.context(mem, source=source)


__all__ = ["BIG_NT_HEAP", "NT_HEAP_VA", "SMALL_NT_HEAP", "copy_into", "nt_heap_image",
           "windows_process"]

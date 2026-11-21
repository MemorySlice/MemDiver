"""Byte-exact synthetic Windows segment heaps for tests/test_heap_segheap_*.py.

Builds ``_SEGMENT_HEAP`` headers, segment contexts, page segments with their
range descriptors, VS subsegments (encoded chunk headers), LFH subsegments
(encoded block offsets + bitmap) and large-allocation nodes into a sparse,
page-granular memory that stands in for :class:`~memdiver.heap.memory.VaMemory`.
Every key is a made-up test constant; no real dump bytes are involved.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from types import SimpleNamespace
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from memdiver.heap.allocators import segheap_layouts as L
from memdiver.heap.allocators.segheap_keys import LEGACY_PAGE_SEGMENT_CONSTANT
from memdiver.heap.platform import MappedRegion, TargetPlatform
from memdiver.heap.registry import DetectContext

PAGE = 0x1000
WIN_ARM64 = TargetPlatform("windows", "arm64", 8, "little", "test")
NTDLL = "C:\\Windows\\System32\\ntdll.dll"
#: Made-up test keys (never real key material).
HEAP_KEY = 0x1122_3344_5566_7788
LFH_KEY = 0x0BAD_F00D
HEAP_VA = 0x0000_0200_0000_0000
SEGMENT_VA = 0x0000_0200_0010_0000


class SparseMemory:
    """Page-granular captured memory: unmapped pages read as ``None``."""

    def __init__(self, platform: TargetPlatform = WIN_ARM64):
        self.platform = platform
        self.base_va = None
        self.source = None
        self.pages: Dict[int, bytearray] = {}

    def map(self, va: int, size: int) -> None:
        for page in range(va - va % PAGE, va + size, PAGE):
            self.pages.setdefault(page, bytearray(PAGE))

    def drop(self, va: int) -> None:
        self.pages.pop(va - va % PAGE, None)

    def write(self, va: int, data: bytes) -> None:
        self.map(va, len(data))
        for i, byte in enumerate(data):
            page = (va + i) - (va + i) % PAGE
            self.pages[page][(va + i) - page] = byte

    def put(self, va: int, fmt: str, value: int) -> None:
        self.write(va, struct.pack(fmt, value))

    def read(self, va: int, n: int) -> Optional[bytes]:
        out = bytearray()
        while n > 0:
            page = va - va % PAGE
            if page not in self.pages:
                return None
            take = min(n, page + PAGE - va)
            out += self.pages[page][va - page:va - page + take]
            va, n = va + take, n - take
        return bytes(out)

    def runs(self) -> List[Tuple[int, int]]:
        runs: List[List[int]] = []
        for page in sorted(self.pages):
            if runs and runs[-1][0] + runs[-1][1] == page:
                runs[-1][1] += PAGE
            else:
                runs.append([page, PAGE])
        return [(va, n) for va, n in runs]

    def view_window_segments(self, offset: int, length: int, view: str = "vas"):
        pieces, cursor = [], 0
        for va, n in self.runs():
            pieces.append((cursor, va, n))
            cursor += n
        return pieces


@dataclass
class Placed:
    """VAs of what a builder wrote (the test oracle)."""

    vs: List[int] = field(default_factory=list)
    vs_chunks: List[Tuple[int, int, bool, int]] = field(default_factory=list)
    lfh: List[Tuple[int, int, int, int]] = field(default_factory=list)
    backend: List[Tuple[int, int, int]] = field(default_factory=list)
    free: List[Tuple[int, int]] = field(default_factory=list)
    large: List[Tuple[int, int, int]] = field(default_factory=list)


def _first_block_offset(bitmap_offset: int, count: int) -> int:
    return -(-(bitmap_offset + 8 * -(-count // 32)) // 16) * 16


def tight_block_count(range_len: int, block_size: int, bitmap_offset: int) -> int:
    count = 1
    while _first_block_offset(bitmap_offset, count + 1) + (count + 1) * block_size <= range_len:
        count += 1
    return count


class SegmentBuilder:
    """One page segment of a :class:`SegHeapBuilder`."""

    def __init__(self, heap: "SegHeapBuilder", va: int, ctx_index: int):
        self.heap, self.va, self.ctx_index = heap, va, ctx_index
        self.unit = PAGE if ctx_index == 0 else 0x10000

    def _descriptors(self, index: int, units: int, flags: int, unused: int = 0) -> int:
        mem, base = self.heap.mem, self.va + index * L.DESCRIPTOR_SIZE
        mem.put(base, "<I", L.RANGE_TREE_SIGNATURE)
        mem.put(base + L.DESC_UNUSED_BYTES, "<I", unused)
        mem.put(base + L.DESC_RANGE_FLAGS, "<B", flags)
        mem.put(base + L.DESC_UNIT_SIZE, "<B", units)
        for extra in range(1, units):
            mem.put(base + extra * L.DESCRIPTOR_SIZE + L.DESC_RANGE_FLAGS, "<B", 0x01)
        return self.va + index * self.unit

    def vs(self, index: int, units: int,
           chunks: Sequence[Tuple[int, bool, int]] = ()) -> int:
        """VS subsegment; *chunks* = ``(size, busy, unused)``, a free chunk fills the rest."""
        mem, key = self.heap.mem, self.heap.heap_key
        sub = self._descriptors(index, units, 0x0F)
        size16 = (units * self.unit - L.VS_SUBSEGMENT_HEADER) // 16
        mem.map(sub, units * self.unit)
        mem.put(sub + L.VS_SUBSEGMENT_SIZE16, "<H", size16)
        mem.put(sub + L.VS_SUBSEGMENT_SIGNATURE, "<H", (L.VS_SUBSEGMENT_SIGNATURE_XOR ^ size16) & 0x7FFF)
        end = sub + L.VS_SUBSEGMENT_HEADER + size16 * 16
        chunk, prev = sub + L.VS_SUBSEGMENT_HEADER, 0
        for size, busy, unused in list(chunks) + [(None, False, 0)]:
            size = end - chunk if size is None else size
            self.heap.vs_chunk(sub, chunk, size, prev, busy, unused)
            self.heap.placed.vs_chunks.append((chunk, size, busy, unused))
            prev, chunk = size // 16, chunk + size
        self.heap.placed.vs.append(sub)
        return sub

    def lfh(self, index: int, block_size: int, *, units: int = 1, busy: Iterable[int] = (),
            unused: Optional[Dict[int, int]] = None, free_count: Optional[int] = None,
            block_count: Optional[int] = None, pairwise: Optional[bool] = None) -> int:
        mem, profile = self.heap.mem, self.heap.profile
        sub = self._descriptors(index, units, 0x0B)
        range_len = units * self.unit
        count = block_count or tight_block_count(range_len, block_size, profile.lfh_bitmap)
        fbo = _first_block_offset(profile.lfh_bitmap, count)
        mem.map(sub, range_len)
        encoded = (block_size | fbo << 16) ^ self.heap.lfh_key ^ ((sub >> 12) & 0xFFFFFFFF)
        busy, unused = set(busy), dict(unused or {})
        mem.put(sub + L.LFH_BLOCK_OFFSETS, "<I", encoded)
        mem.put(sub + L.LFH_BLOCK_COUNT, "<H", count)
        mem.put(sub + L.LFH_FREE_COUNT, "<H", count - len(busy) if free_count is None else free_count)
        pair = profile.bitmap_layout == L.BITMAP_PAIRWISE if pairwise is None else pairwise
        words = [0] * (-(-count // 32))
        for i in busy:
            words[i // 32] |= 1 << ((i % 32) * 2 if pair else i % 32)
        for i, n in unused.items():
            words[i // 32] |= 1 << ((i % 32) * 2 + 1 if pair else 32 + i % 32)
            mem.put(sub + fbo + (i + 1) * block_size - 2, "<H", n)
        for w, word in enumerate(words):
            mem.put(sub + profile.lfh_bitmap + 8 * w, "<Q", word)
        self.heap.placed.lfh.append((sub, block_size, count, fbo))
        return sub

    def backend(self, index: int, units: int, unused: int = 0) -> int:
        va = self._descriptors(index, units, 0x03, unused)
        self.heap.mem.map(va, units * self.unit)
        self.heap.placed.backend.append((va, units * self.unit, unused))
        return va

    def free(self, index: int, units: int) -> int:
        va = self._descriptors(index, units, 0x02)
        self.heap.placed.free.append((va, units * self.unit))
        return va


class SegHeapBuilder:
    """A ``_SEGMENT_HEAP`` header, its two segment contexts and LFH context."""

    def __init__(self, mem: SparseMemory, va: int = HEAP_VA, *,
                 profile: L.SegHeapProfile = L.SEG_26100PLUS, heap_key: int = HEAP_KEY,
                 lfh_key: int = LFH_KEY, legacy_constant: bool = False,
                 global_flags: int = 0):
        self.mem, self.va, self.profile = mem, va, profile
        self.heap_key, self.lfh_key, self.legacy = heap_key, lfh_key, legacy_constant
        self.placed = Placed()
        mem.map(va, profile.heap_size)
        mem.put(va + L.SIGNATURE_OFFSET, "<I", L.SEGMENT_HEAP_SIGNATURE)
        mem.put(va + L.GLOBAL_FLAGS_OFFSET, "<I", global_flags)
        for index, (shift, first, max_size) in enumerate(((12, 2, 0x7F000), (16, 1, 0x7F0000))):
            ctx = profile.seg_context(va, index)
            mem.put(ctx + L.CTX_SEGMENT_MASK, "<Q", ~((1 << (shift + 8)) - 1) & (2**64 - 1))
            mem.put(ctx + L.CTX_UNIT_SHIFT, "<B", shift)
            mem.put(ctx + L.CTX_FIRST_DESCRIPTOR_INDEX, "<B", first)
            mem.put(ctx + L.CTX_MAX_ALLOCATION_SIZE, "<Q", max_size)
            mem.put(ctx + L.CTX_HEAP, "<Q", va)
            mem.put(ctx + L.CTX_LFH_CONTEXT, "<Q", va + profile.lfh_context)
            mem.put(ctx + L.CTX_VS_CONTEXT, "<Q", va + profile.vs_context)
            head = ctx + L.CTX_SEGMENT_LIST_HEAD
            mem.put(head, "<Q", head)
            mem.put(head + 8, "<Q", head)
        mem.put(va + profile.lfh_context, "<Q", profile.seg_context(va, 0))

    def segment(self, va: int = SEGMENT_VA, ctx_index: int = 0, *,
                signature_xor: int = 0) -> SegmentBuilder:
        """Link a page segment into context *ctx_index* (signature encoded)."""
        mem, ctx = self.mem, self.profile.seg_context(self.va, ctx_index)
        head = ctx + L.CTX_SEGMENT_LIST_HEAD
        last = struct.unpack("<Q", mem.read(head + 8, 8))[0]
        mem.map(va, L.PAGE_SEGMENT_HEADER_SIZE)
        mem.put(va, "<Q", head)
        mem.put(va + 8, "<Q", last)
        mem.put(last, "<Q", va)
        mem.put(head + 8, "<Q", va)
        signature = va ^ ctx ^ self.heap_key ^ signature_xor
        if self.legacy:
            signature ^= LEGACY_PAGE_SEGMENT_CONSTANT
        mem.put(va + L.PAGE_SEGMENT_SIGNATURE, "<Q", signature)
        return SegmentBuilder(self, va, ctx_index)

    def vs_chunk(self, sub: int, chunk: int, size: int, prev16: int, busy: bool,
                 unused: int) -> None:
        plain = 0x10 | (size // 16) << 16 | prev16 << 32 | int(busy) << 48
        self.mem.put(chunk, "<Q", plain ^ chunk ^ self.heap_key)
        if busy:
            page = ((chunk - sub) >> 12) ^ ((chunk ^ self.heap_key) & 0xFF)
            self.mem.put(chunk + 8, "<I", (page & 0xFF) | (0x100 if unused else 0))
            if unused:
                self.mem.put(chunk + size - 2, "<H", unused)

    def large(self, node: int, va: int, pages: int, unused: int = 0, *,
              encoded: bool = False) -> None:
        """One large-allocation node as the tree root (children empty)."""
        tree = self.va + L.LARGE_ALLOC_METADATA_OFFSET
        self.mem.put(tree, "<Q", node ^ tree if encoded else node)
        self.mem.put(tree + 8, "<Q", 1 if encoded else 0)
        self.mem.write(node, bytes(0x28))
        self.mem.put(node + L.LARGE_VIRTUAL_ADDRESS, "<Q", va | unused)
        self.mem.put(node + L.LARGE_PAGES_WORD, "<Q", pages << 12)
        self.mem.map(va, PAGE)
        self.placed.large.append((va, pages, unused))


def standard_heap(mem: SparseMemory, **kw) -> SegHeapBuilder:
    """One heap, one 1 MiB segment: VS (4 chunks), 3 LFH, backend, free range.

    Three LFH subsegments with these sizes / tails are the smallest set whose
    tight-packing solve leaves a unique LfhKey (two leave two survivors).
    """
    heap = SegHeapBuilder(mem, **kw)
    seg = heap.segment()
    seg.vs(2, 2, [(0x40, True, 0), (0x100, False, 0), (0x80, True, 0x18)])
    seg.lfh(4, 0x40, busy=range(0, 40, 2), unused={0: 8})
    seg.lfh(5, 0x20, busy=range(0, 100))
    seg.lfh(6, 0x30, units=2, busy=(1, 2, 3))
    seg.backend(8, 2, unused=0x100)
    seg.free(10, 4)
    return heap


class FakeSource:
    """A source whose stored thread registers lead to a TEB (TLS role)."""

    def __init__(self, tebs: Sequence[int]):
        regs = [SimpleNamespace(registers=[SimpleNamespace(
            flags=0x10, value=teb.to_bytes(8, "little"))]) for teb in tebs]
        self._reader = SimpleNamespace(collect_thread_contexts=lambda: regs,
                                       collect_regions=lambda: [])

    def get_reader(self):
        return self._reader


def add_peb(mem: SparseMemory, heaps: Sequence[int], *, teb: int = 0x7FF0_0000_0000,
            peb: int = 0x7FF0_0001_0000, array: int = 0x7FF0_0002_0000) -> FakeSource:
    mem.put(teb + 0x60, "<Q", peb)
    mem.put(peb + 0x30, "<Q", heaps[0])
    mem.put(peb + 0xE8, "<I", len(heaps))
    mem.put(peb + 0xEC, "<I", 16)
    mem.put(peb + 0xF0, "<Q", array)
    for i, heap in enumerate(heaps):
        mem.put(array + 8 * i, "<Q", heap)
    return FakeSource([teb])


def context(mem: SparseMemory, *, source=None, modules: Sequence[str] = (NTDLL,),
            platform: Optional[TargetPlatform] = None,
            extra_regions: Sequence[Tuple[int, int]] = ()) -> DetectContext:
    regions = [MappedRegion(va, n, "rw-", "", None, True) for va, n in mem.runs()]
    regions += [MappedRegion(va, n, "rw-", "", None, True) for va, n in extra_regions]
    ctx = DetectContext(source, platform=platform or mem.platform, regions=regions,
                        modules=list(modules))
    ctx.__dict__["memory"] = mem
    return ctx

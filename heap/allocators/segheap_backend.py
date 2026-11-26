"""Segment heap backend: page segments, page-range descriptors, large allocations.

Each of the two ``_HEAP_SEG_CONTEXT`` of a segment heap chains its page
segments (``SegmentListHead``). A page segment is ``256`` units long (4 KiB
units in context 0, 64 KiB in context 1) and starts with an array of 256
``_HEAP_PAGE_RANGE_DESCRIPTOR``; walking it from ``FirstDescriptorIndex``
yields the segment's page ranges (:class:`PageRange`). ``RangeFlags`` of a
range head (verified on 26200 data):

* ``0x0f`` -- a VS subsegment, ``0x0b`` -- an LFH subsegment;
* ``0x03`` -- a backend block (user data at the range start, ``UnitSize`` units
  minus the descriptor's ``UnusedBytes``); ``0x02`` -- a free range.

Large allocations (above context 1's ``MaxAllocationSize``) hang off the
``LargeAllocMetadata`` red-black tree. No large allocation occurred in the
verified data: :func:`walk_large_allocations` follows the spec's reading
(node children XOR-encoded with the slot address when the tree's ``Encoded``
bit is set) and is **unverified**; it refuses the tree on a cycle, an
unreadable node or a VA that is not a mapping base.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Collection, List, Optional, Tuple

from memdiver.heap.allocators import segheap_layouts as L
from memdiver.heap.allocators.winheap_common import PAGE_SIZE, WinReader, list_walk

#: Range kinds (:attr:`PageRange.kind`).
RANGE_KIND_VS = "vs"
RANGE_KIND_LFH = "lfh"
RANGE_KIND_BACKEND = "backend"
RANGE_KIND_FREE = "free"
RANGE_KIND_OTHER = "other"
_RANGE_KINDS = {0x0F: RANGE_KIND_VS, 0x0B: RANGE_KIND_LFH, 0x03: RANGE_KIND_BACKEND,
                0x02: RANGE_KIND_FREE}

#: More page segments than this per context is a corrupt list.
MAX_SEGMENTS = 4096
#: Large-allocation tree node budget.
MAX_LARGE_NODES = 100_000


@dataclass(frozen=True)
class SegContext:
    """One ``_HEAP_SEG_CONTEXT`` of a heap."""

    index: int
    va: int
    unit_shift: int
    first_descriptor: int
    max_allocation_size: int

    @property
    def unit(self) -> int:
        return 1 << self.unit_shift


@dataclass(frozen=True)
class PageSegment:
    """One page segment and the context that owns it."""

    va: int
    context: SegContext
    signature: int

    @property
    def size(self) -> int:
        return L.DESCRIPTORS_PER_SEGMENT * self.context.unit

    @property
    def header_len(self) -> int:
        """Bytes of the descriptor header (whole leading units in 4 KiB contexts)."""
        unit = self.context.unit
        if unit == PAGE_SIZE:
            return self.context.first_descriptor * unit
        return L.PAGE_SEGMENT_HEADER_SIZE


@dataclass(frozen=True)
class PageRange:
    """One allocated or free range of a page segment (a descriptor walk head)."""

    kind: str
    va: int
    size: int
    unused_bytes: int
    range_flags: int
    segment: PageSegment

    @property
    def used_len(self) -> int:
        """Bytes in use: the range minus its descriptor's ``UnusedBytes``."""
        return max(self.size - self.unused_bytes, 0)


@dataclass(frozen=True)
class LargeAllocation:
    """One ``_HEAP_LARGE_ALLOC_DATA`` node (unverified on real data)."""

    node: int
    va: int
    pages: int
    unused_bytes: int

    @property
    def size(self) -> int:
        return self.pages * PAGE_SIZE


def read_seg_context(reader: WinReader, heap: int, profile: L.SegHeapProfile,
                     index: int) -> Optional[SegContext]:
    va = profile.seg_context(heap, index)
    shift = reader.u8(va + L.CTX_UNIT_SHIFT)
    first = reader.u8(va + L.CTX_FIRST_DESCRIPTOR_INDEX)
    max_size = reader.u64(va + L.CTX_MAX_ALLOCATION_SIZE)
    if shift is None or first is None or max_size is None or not 12 <= shift <= 24:
        return None
    return SegContext(index, va, shift, first, max_size)


def page_segments(reader: WinReader, heap: int, profile: L.SegHeapProfile
                  ) -> Tuple[List[PageSegment], List[str]]:
    """Return readable page segments and diagnostics from both contexts."""
    segments: List[PageSegment] = []
    notes: List[str] = []
    for index in range(L.SEG_CONTEXT_COUNT):
        context = read_seg_context(reader, heap, profile, index)
        if context is None:
            notes.append(f"SegContexts[{index}] unreadable")
            continue
        entries, complete = list_walk(reader, context.va + L.CTX_SEGMENT_LIST_HEAD,
                                      MAX_SEGMENTS)
        if not complete:
            notes.append(f"SegContexts[{index}] segment list not walked to its head")
        for va in entries:
            signature = reader.u64(va + L.PAGE_SEGMENT_SIGNATURE)
            if signature is None:
                notes.append("page segment header not captured")
                continue
            segments.append(PageSegment(va, context, signature))
    return segments, notes


def page_ranges(reader: WinReader, segment: PageSegment) -> Tuple[List[PageRange], int]:
    """Return decoded range heads and count unreadable descriptors encountered."""
    table = reader.read(segment.va, L.DESCRIPTORS_PER_SEGMENT * L.DESCRIPTOR_SIZE)
    ranges: List[PageRange] = []
    missing = 0
    index = segment.context.first_descriptor
    while index < L.DESCRIPTORS_PER_SEGMENT:
        desc = _descriptor(reader, table, segment.va, index)
        if desc is None:
            missing += 1
            index += 1
            continue
        flags, units, unused = desc
        if not flags & L.RANGE_HEAD:
            index += 1
            continue
        units = max(min(units, L.DESCRIPTORS_PER_SEGMENT - index), 1)
        kind = _RANGE_KINDS.get(flags & 0x0F, RANGE_KIND_OTHER)
        unit = segment.context.unit
        ranges.append(PageRange(kind, segment.va + index * unit, units * unit,
                                unused, flags, segment))
        index += units
    return ranges, missing


def _descriptor(reader: WinReader, table: Optional[bytes], segment: int,
                index: int) -> Optional[Tuple[int, int, int]]:
    offset = index * L.DESCRIPTOR_SIZE
    raw = (table[offset:offset + L.DESCRIPTOR_SIZE] if table is not None
           else reader.read(segment + offset, L.DESCRIPTOR_SIZE))
    if raw is None:
        return None
    unused = int.from_bytes(raw[L.DESC_UNUSED_BYTES:L.DESC_UNUSED_BYTES + 4], "little")
    return raw[L.DESC_RANGE_FLAGS], raw[L.DESC_UNIT_SIZE], unused


# -- large allocations (unverified) ------------------------------------------------------


def walk_large_allocations(reader: WinReader, heap: int,
                           region_bases: Optional[Collection[int]] = None
                           ) -> Tuple[List[LargeAllocation], Optional[str]]:
    """``(allocations, refusal)`` of the heap's ``LargeAllocMetadata`` tree.

    On a refusal the list is empty: a half-walked tree is never reported.
    """
    tree = heap + L.LARGE_ALLOC_METADATA_OFFSET
    root, flags = reader.u64(tree), reader.u64(tree + 8)
    if root is None or flags is None:
        return [], "large-allocation tree header not captured"
    encoded = bool(flags & 1)
    nodes, refusal = _rb_nodes(reader, tree, root, encoded)
    if refusal is not None:
        return [], refusal
    found: List[LargeAllocation] = []
    for node in nodes:
        alloc = _large_node(reader, node)
        if alloc is None:
            return [], "large-allocation node unreadable"
        if region_bases is not None and alloc.va not in region_bases:
            return [], "large allocation VA is not a mapping base"
        found.append(alloc)
    return found, None


def _decode_child(value: int, slot: int, encoded: bool) -> int:
    if not value:
        return 0
    return value ^ slot if encoded else value


def _rb_nodes(reader: WinReader, tree: int, root: int,
              encoded: bool) -> Tuple[List[int], Optional[str]]:
    first = _decode_child(root, tree, encoded)
    stack = [first] if first else []
    seen: List[int] = []
    visited = set()
    while stack:
        node = stack.pop()
        if node in visited:
            return [], "large-allocation tree has a cycle"
        if len(seen) >= MAX_LARGE_NODES:
            return [], "large-allocation tree exceeds the node budget"
        visited.add(node)
        seen.append(node)
        left, right = reader.u64(node), reader.u64(node + 8)
        if left is None or right is None:
            return [], "large-allocation tree node unreadable"
        for slot, value in ((node, left), (node + 8, right)):
            child = _decode_child(value, slot, encoded)
            if child:
                stack.append(child)
    return seen, None


def _large_node(reader: WinReader, node: int) -> Optional[LargeAllocation]:
    va_word = reader.u64(node + L.LARGE_VIRTUAL_ADDRESS)
    pages_word = reader.u64(node + L.LARGE_PAGES_WORD)
    if va_word is None or pages_word is None:
        return None
    va, pages = va_word & ~0xFFFF, pages_word >> 12
    if not va or not pages:
        return None
    return LargeAllocation(node, va, pages, va_word & 0xFFFF)


__all__ = [
    "LargeAllocation", "PageRange", "PageSegment", "RANGE_KIND_BACKEND",
    "RANGE_KIND_FREE", "RANGE_KIND_LFH", "RANGE_KIND_OTHER", "RANGE_KIND_VS",
    "SegContext", "page_ranges", "page_segments", "read_seg_context",
    "walk_large_allocations",
]

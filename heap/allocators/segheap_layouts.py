"""Windows segment heap (``_SEGMENT_HEAP``) structure offsets and layout profiles.

A profile is chosen by **self-pointer invariants**, never by a build number:

* ``SegContexts[0].Heap`` and ``SegContexts[1].Heap`` point back at the heap;
* ``SegContexts[0].LfhContext`` / ``.VsContext`` point at the heap's own
  ``LfhContext`` / ``VsContext`` members;
* ``LfhContext.BackendCtx`` points at ``SegContexts[0]``.

A header for which no profile (or more than one) holds every invariant is
refused as an unknown segment-heap build.

Sources (see ``docs/user_guide/heap.md``, "Windows segment heap"):

* ``seg_26100plus`` -- Win11 24H2 / 25H2 (``_SEGMENT_HEAP`` 0xa00). Verified on
  the ntdll.pdb of ARM64 build 26200 and on real 26200 minidumps (24 heaps);
* ``seg_19h1_22h2`` -- Win10 1903 .. 22H2 (0x800), from public x64 type
  listings only: **not verified on data**. Older builds whose offsets happen to
  match are accepted only through the same self-checks.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional, Tuple

from memdiver.heap.allocators.winheap_common import WinReader

#: ``_SEGMENT_HEAP.Signature`` (u32 at +0x10).
SEGMENT_HEAP_SIGNATURE = 0xDDEEDDEE
SIGNATURE_OFFSET = 0x10
GLOBAL_FLAGS_OFFSET = 0x14
USER_CONTEXT_OFFSET = 0x38
LARGE_ALLOC_METADATA_OFFSET = 0x48
LARGE_RESERVED_PAGES_OFFSET = 0x58
LARGE_COMMITTED_PAGES_OFFSET = 0x60
#: ``GlobalFlags`` of the segment heap that holds the heap manager's metadata.
METADATA_HEAP_GLOBAL_FLAGS = 0x2400000

#: ``_HEAP_SEG_CONTEXT`` (0xc0).
SEG_CONTEXT_SIZE = 0xC0
SEG_CONTEXT_COUNT = 2
CTX_SEGMENT_MASK = 0x00
CTX_UNIT_SHIFT = 0x08
CTX_FIRST_DESCRIPTOR_INDEX = 0x0A
CTX_MAX_ALLOCATION_SIZE = 0x10
CTX_LFH_CONTEXT = 0x18
CTX_VS_CONTEXT = 0x20
CTX_HEAP = 0x38
CTX_SEGMENT_LIST_HEAD = 0x48
CTX_SEGMENT_COUNT = 0x58

#: ``_HEAP_PAGE_SEGMENT``: list entry at +0, encoded signature (u64) at +0x10,
#: 256 page-range descriptors of 0x20 bytes overlaying the header.
PAGE_SEGMENT_SIGNATURE = 0x10
PAGE_SEGMENT_HEADER_SIZE = 0x2000
DESCRIPTORS_PER_SEGMENT = 256

#: ``_HEAP_PAGE_RANGE_DESCRIPTOR`` (0x20).
DESCRIPTOR_SIZE = 0x20
DESC_TREE_SIGNATURE = 0x00
DESC_UNUSED_BYTES = 0x04
DESC_RANGE_FLAGS = 0x18
DESC_UNIT_SIZE = 0x1F
RANGE_TREE_SIGNATURE = 0xCCDDCCDD
RANGE_ALLOCATED = 0x01
RANGE_HEAD = 0x02
RANGE_VS = 0x04
RANGE_FRONTEND = 0x08

#: ``_HEAP_VS_SUBSEGMENT`` (header 0x28, chunks from +0x30).
VS_SUBSEGMENT_SIZE16 = 0x20
VS_SUBSEGMENT_SIGNATURE = 0x24
VS_SUBSEGMENT_SIGNATURE_XOR = 0x2BED
VS_SUBSEGMENT_HEADER = 0x30
VS_CHUNK_HEADER = 0x10

#: ``_HEAP_LFH_SUBSEGMENT`` fields shared by every profile.
LFH_FREE_COUNT = 0x20
LFH_BLOCK_COUNT = 0x22
LFH_BLOCK_OFFSETS = 0x28

#: ``_HEAP_LARGE_ALLOC_DATA`` (0x28): balanced node, then VA and page word.
LARGE_VIRTUAL_ADDRESS = 0x18
LARGE_PAGES_WORD = 0x20

#: Block-bitmap layouts (``BlockBitmap`` of an LFH subsegment).
BITMAP_U64_PER_32 = "u64_per_32_blocks"
BITMAP_PAIRWISE = "pairwise_2bit"


@dataclass(frozen=True)
class SegHeapProfile:
    """Offsets of one family of ``_SEGMENT_HEAP`` builds."""

    name: str
    heap_size: int
    seg_contexts: int
    vs_context: int
    lfh_context: int
    lfh_buckets: int
    lfh_bitmap: int
    bitmap_layout: str
    verified: str

    def seg_context(self, heap: int, index: int) -> int:
        """VA of ``SegContexts[index]`` of the heap at *heap*."""
        return heap + self.seg_contexts + index * SEG_CONTEXT_SIZE


SEG_26100PLUS = SegHeapProfile(
    name="seg_26100plus", heap_size=0xA00, seg_contexts=0x140, vs_context=0x2C0,
    lfh_context=0x340, lfh_buckets=0x1C0, lfh_bitmap=0x40,
    bitmap_layout=BITMAP_U64_PER_32,
    verified="ntdll.pdb ARM64 26200 + real 26200 minidumps")
SEG_19H1_22H2 = SegHeapProfile(
    name="seg_19h1_22h2", heap_size=0x800, seg_contexts=0x100, vs_context=0x280,
    lfh_context=0x340, lfh_buckets=0x80, lfh_bitmap=0x30,
    bitmap_layout=BITMAP_PAIRWISE,
    verified="public x64 type listings only (no data)")

PROFILES: Tuple[SegHeapProfile, ...] = (SEG_26100PLUS, SEG_19H1_22H2)

UNKNOWN_PROFILE_REASON = ("unknown segment heap build: no layout profile's "
                          "self-pointers hold")
AMBIGUOUS_PROFILE_REASON = "ambiguous segment heap build: several profiles hold"


def profile_holds(reader: WinReader, heap: int, profile: SegHeapProfile) -> bool:
    """Check that the layout’s required pointers refer back to the expected fields."""
    ctx0, ctx1 = profile.seg_context(heap, 0), profile.seg_context(heap, 1)
    return (reader.u64(ctx0 + CTX_HEAP) == heap
            and reader.u64(ctx1 + CTX_HEAP) == heap
            and reader.u64(ctx0 + CTX_LFH_CONTEXT) == heap + profile.lfh_context
            and reader.u64(ctx0 + CTX_VS_CONTEXT) == heap + profile.vs_context
            and reader.u64(heap + profile.lfh_context) == ctx0)


def matching_profiles(reader: WinReader, heap: int,
                      profiles: Tuple[SegHeapProfile, ...] = PROFILES) -> List[SegHeapProfile]:
    """Return matching profiles after validating the heap signature."""
    if reader.u32(heap + SIGNATURE_OFFSET) != SEGMENT_HEAP_SIGNATURE:
        return []
    return [p for p in profiles if profile_holds(reader, heap, p)]


def identify_profile(reader: WinReader, heap: int) -> Tuple[Optional[SegHeapProfile], Optional[str]]:
    """``(profile, None)`` for a recognised header, else ``(None, reason)``."""
    if reader.u32(heap + SIGNATURE_OFFSET) != SEGMENT_HEAP_SIGNATURE:
        return None, "bad signature: no 0xDDEEDDEE at +0x10"
    found = matching_profiles(reader, heap)
    if not found:
        return None, UNKNOWN_PROFILE_REASON
    if len(found) > 1:
        return None, AMBIGUOUS_PROFILE_REASON
    return found[0], None


__all__ = [
    "AMBIGUOUS_PROFILE_REASON", "BITMAP_PAIRWISE", "BITMAP_U64_PER_32",
    "METADATA_HEAP_GLOBAL_FLAGS", "PROFILES", "SEGMENT_HEAP_SIGNATURE",
    "SEG_19H1_22H2", "SEG_26100PLUS", "SegHeapProfile", "UNKNOWN_PROFILE_REASON",
    "identify_profile", "matching_profiles", "profile_holds",
]

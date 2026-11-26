"""Segment heap LFH subsegments: encoded block offsets and the block bitmap.

An LFH subsegment (``0x0b`` page range) starts with ``_HEAP_LFH_SUBSEGMENT``:
``FreeCount`` u16 @+0x20, ``BlockCount`` u16 @+0x22, ``BlockOffsets`` u32 @+0x28
and the ``BlockBitmap`` at the profile's bitmap offset (+0x40 on 26100+, +0x30
before). Blocks are **headerless**: block ``i`` is
``sub + FirstBlockOffset + i * BlockSize`` and its user data starts at the block.

``BlockOffsets`` is encoded: ``plain = Encoded ^ LfhKey32 ^ (u32)(sub >> 12)``,
``BlockSize = plain & 0xffff`` (bytes), ``FirstBlockOffset = plain >> 16``. A
decoded subsegment must be *tightly packed* (verified 733/733 on 26200): FBO
16-aligned and past the bitmap, ``FBO + BlockCount * BlockSize <= R`` and the
tail ``R - (FBO + BlockCount * BlockSize) < BlockSize`` with ``R`` the range's
used bytes. :func:`solve_lfh_key` recovers the 32-bit key symbol-free from that
known plaintext over every subsegment of the process and accepts only a unique
survivor.

Bitmap layouts (:data:`~.segheap_layouts.BITMAP_U64_PER_32` on 26100+: one u64
per 32 blocks, bit ``i % 32`` busy, bit ``32 + i % 32`` unused-bytes present;
:data:`~.segheap_layouts.BITMAP_PAIRWISE` on older builds: 2 bits per block).
:func:`select_bitmap_layout` keeps the layout under which
``BlockCount - busy == FreeCount`` on every subsegment except active ones with
``FreeCount == 0`` (their owner holds the free blocks); none fits -> block
states are unknown.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

from memdiver.heap.allocators import segheap_layouts as L
from memdiver.heap.allocators.winheap_common import WinReader

#: Largest FirstBlockOffset tried by the key solver.
MAX_FIRST_BLOCK_OFFSET = 0x1000
_MIN_BITMAP_BYTES = 8


@dataclass(frozen=True)
class LfhSubsegment:
    """The plain-readable fields of one LFH subsegment."""

    va: int
    encoded_offsets: int
    block_count: int
    free_count: int
    range_len: int
    bitmap_offset: int

    def decode(self, key32: int) -> Tuple[int, int]:
        """``(BlockSize, FirstBlockOffset)`` under *key32*."""
        plain = self.encoded_offsets ^ key32 ^ ((self.va >> 12) & 0xFFFFFFFF)
        return plain & 0xFFFF, plain >> 16

    def tight(self, block_size: int, first_offset: int) -> bool:
        """Check that decoded blocks fit after the bitmap with less than one block of slack."""
        span = first_offset + self.block_count * block_size
        return (block_size > 0 and block_size % 16 == 0 and first_offset % 16 == 0
                and first_offset >= self.bitmap_offset + _MIN_BITMAP_BYTES
                and self.block_count > 0 and span <= self.range_len
                and self.range_len - span < block_size)

    def decodes_under(self, key32: int) -> bool:
        return self.tight(*self.decode(key32))


def read_lfh_subsegment(reader: WinReader, va: int, range_len: int,
                        bitmap_offset: int) -> Optional[LfhSubsegment]:
    encoded = reader.u32(va + L.LFH_BLOCK_OFFSETS)
    count = reader.u16(va + L.LFH_BLOCK_COUNT)
    free = reader.u16(va + L.LFH_FREE_COUNT)
    if encoded is None or count is None or free is None or not count:
        return None
    return LfhSubsegment(va, encoded, count, free, range_len, bitmap_offset)


# -- the symbol-free key ---------------------------------------------------------------


def _candidate_layouts(sub: LfhSubsegment) -> Iterable[Tuple[int, int]]:
    """Every tight ``(BlockSize, FBO)`` of *sub* (a few per FBO)."""
    start = -(-(sub.bitmap_offset + _MIN_BITMAP_BYTES) // 16) * 16
    count = sub.block_count
    for fbo in range(start, MAX_FIRST_BLOCK_OFFSET, 16):
        room = sub.range_len - fbo
        if room <= 0:
            break
        low = room // (count + 1) + 1
        for size in range(-(-low // 16) * 16, room // count + 1, 16):
            if sub.tight(size, fbo):
                yield size, fbo


def solve_lfh_key(subsegments: Sequence[LfhSubsegment]) -> Tuple[Optional[int], int]:
    """``(key32, candidates)``: the unique key decoding every subsegment tightly.

    ``key32`` is ``None`` when no candidate or more than one survives; the
    second value is the number of survivors (0, 1 or more).
    """
    if not subsegments:
        return None, 0
    pivot = max(subsegments, key=lambda s: (s.block_count, s.va))
    shift = (pivot.va >> 12) & 0xFFFFFFFF
    survivors: Set[int] = set()
    for size, fbo in _candidate_layouts(pivot):
        key = pivot.encoded_offsets ^ (size | (fbo << 16)) ^ shift
        if all(s.decodes_under(key) for s in subsegments):
            survivors.add(key)
    if len(survivors) == 1:
        return survivors.pop(), 1
    return None, len(survivors)


# -- block bitmap --------------------------------------------------------------------


def bitmap_bits(words: Sequence[int], index: int, layout: str) -> Tuple[bool, bool]:
    """``(busy, unused_bytes_present)`` of block *index*."""
    if layout == L.BITMAP_U64_PER_32:
        word = words[index // 32]
        return bool(word >> (index % 32) & 1), bool(word >> (32 + index % 32) & 1)
    word = words[index // 32]
    bit = (index % 32) * 2
    return bool(word >> bit & 1), bool(word >> (bit + 1) & 1)


def read_bitmap(reader: WinReader, sub: LfhSubsegment) -> Optional[List[int]]:
    words = (sub.block_count + 31) // 32
    raw = reader.read(sub.va + sub.bitmap_offset, words * 8)
    if raw is None:
        return None
    return list(struct.unpack(f"<{words}Q", raw))


#: Busy bits of a full 32-block word: the low half (u64-per-32) or every even bit
#: (pairwise).
_BUSY_MASKS = {L.BITMAP_U64_PER_32: 0xFFFF_FFFF, L.BITMAP_PAIRWISE: 0x5555_5555_5555_5555}


def _busy_mask(blocks: int, layout: str) -> int:
    """Busy bits of the first *blocks* (<= 32) blocks of one bitmap word."""
    width = blocks if layout == L.BITMAP_U64_PER_32 else 2 * blocks
    return _BUSY_MASKS[layout] & ((1 << width) - 1)


def busy_count(words: Sequence[int], block_count: int, layout: str) -> int:
    """Busy blocks among the first *block_count*: one popcount per bitmap word."""
    layout = layout if layout == L.BITMAP_U64_PER_32 else L.BITMAP_PAIRWISE
    return sum((words[i] & _busy_mask(min(32, block_count - i * 32), layout)).bit_count()
               for i in range(-(-block_count // 32)))


def freecount_consistent(sub: LfhSubsegment, words: Sequence[int], layout: str) -> bool:
    """``BlockCount - busy == FreeCount``, or an active subsegment (``FreeCount == 0``)."""
    if sub.free_count == 0:
        return True
    return sub.block_count - busy_count(words, sub.block_count, layout) == sub.free_count


def select_bitmap_layout(bitmaps: Dict[int, Tuple[LfhSubsegment, List[int]]],
                         preferred: str) -> Optional[str]:
    """Return the first layout that fits the supplied bitmaps, trying *preferred* first."""
    order = [preferred] + [x for x in (L.BITMAP_U64_PER_32, L.BITMAP_PAIRWISE)
                           if x != preferred]
    for layout in order:
        if all(freecount_consistent(sub, words, layout) for sub, words in bitmaps.values()):
            return layout
    return None


__all__ = [
    "LfhSubsegment", "bitmap_bits", "busy_count", "freecount_consistent",
    "read_bitmap", "read_lfh_subsegment", "select_bitmap_layout", "solve_lfh_key",
]

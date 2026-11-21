"""NT heap LFH front end (``FrontEndHeapType == 2``): subsegments and their blocks.

Walk: ``_LFH_HEAP.SubSegmentZones`` -> each ``_LFH_BLOCK_ZONE`` -> its
``NextIndex`` used ``_HEAP_SUBSEGMENT`` records -> ``UserBlocks``
(``_HEAP_USERDATA_HEADER``, signature ``0xF0E0D0C0``, back pointer to the
subsegment). Block *i* of a subsegment starts at
``UserBlocks + FirstAllocationOffset + i * BlockStride``; its state is bit *i*
of ``BusyBitmap`` (plain). No per-block header decode is needed.

``EncodedOffsets.StrideAndOffset`` is either plain (Windows 8 form) or
``plain ^ (u32)UserBlocks ^ (u32)_LFH_HEAP ^ (u32)RtlpLFHKey``. The key is
recovered symbol-free by known plaintext: ``BlockStride`` (high half) equals
``_HEAP_SUBSEGMENT.BlockSize * 16``, and ``FirstAllocationOffset`` (low half)
has few legal values (16-aligned, past the header and bitmap, and -- when the
UserBlocks' own backend entry decodes -- leaving a tail shorter than one
stride). The key must be the single candidate valid for EVERY subsegment;
otherwise a subsegment keeps its blocks only when its own offset is unique,
and is emitted opaque otherwise.

NOT verified on real data: none of the available NT heaps had an active LFH.
The structure offsets are the 26200 ntdll.pdb ones; the encoding operand set is
from public reverse engineering (see the WINHEAP spec A.2).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Set, Tuple

from memdiver.heap.allocators import ntheap_layouts as L
from memdiver.heap.allocators.ntheap_backend import HeapEntry, read_entry
from memdiver.heap.allocators.winheap_common import WinReader, list_walk

MAX_ZONES = 1 << 12
MAX_SUBSEGMENTS_PER_ZONE = 1 << 12
_PAGE = 0x1000


@dataclass
class LfhSubsegment:
    """One validated subsegment; ``first_offset is None`` = blocks not placed."""

    va: int
    user_blocks: int
    stride: int
    block_count: int
    encoded_offsets: int
    span: Optional[int] = None            # UserBlocks bytes (from its backend entry)
    host: Optional[HeapEntry] = None      # the backend entry holding UserBlocks
    guard_page: bool = False
    first_offset: Optional[int] = None
    busy: Optional[Tuple[bool, ...]] = None
    note: Optional[str] = None

    def block_vas(self) -> List[int]:
        if self.first_offset is None:
            return []
        start = self.user_blocks + self.first_offset
        return [start + i * self.stride for i in range(self.block_count)]


@dataclass
class LfhWalk:
    """The LFH of one heap: subsegments, key mode, and refusals by name."""

    lfh_va: int
    subsegments: List[LfhSubsegment] = field(default_factory=list)
    offsets_mode: str = "none"            # plain | key | per-subsegment | none
    notes: List[str] = field(default_factory=list)
    back_pointer_failures: int = 0


# -- zones and subsegments ------------------------------------------------------------


def _zone_subsegments(reader: WinReader, zone: int) -> Tuple[List[int], Optional[str]]:
    """Subsegment VAs of one zone, the array start chosen by back pointers."""
    used = reader.u32(zone + L.ZONE_NEXT_INDEX)
    if used is None or used > MAX_SUBSEGMENTS_PER_ZONE:
        return [], "zone NextIndex unreadable or out of range"
    best: List[int] = []
    for start in L.ZONE_ARRAY_STARTS:
        vas = [zone + start + i * L.SUBSEGMENT_SIZE for i in range(used)]
        linked = [va for va in vas if _points_back(reader, va)]
        if len(linked) > len(best):
            best = vas
    return best, None


def _points_back(reader: WinReader, sub: int) -> bool:
    user_blocks = reader.u64(sub + L.SUB_USER_BLOCKS)
    return bool(user_blocks) and reader.u64((user_blocks or 0) + L.UD_SUBSEGMENT) == sub


def _read_subsegment(reader: WinReader, sub: int,
                     mask: bytes) -> Tuple[Optional[LfhSubsegment], Optional[str]]:
    user_blocks = reader.u64(sub + L.SUB_USER_BLOCKS)
    if not user_blocks:
        return None, None  # an unused slot of the zone
    if reader.u64(user_blocks + L.UD_SUBSEGMENT) != sub:
        return None, "UserBlocks.SubSegment != subsegment"
    if reader.u32(user_blocks + L.UD_SIGNATURE) != L.USERDATA_SIGNATURE:
        return None, "_HEAP_USERDATA_HEADER.Signature != 0xF0E0D0C0"
    units = reader.u16(sub + L.SUB_BLOCK_SIZE)
    count = reader.u16(sub + L.SUB_BLOCK_COUNT)
    encoded = reader.u32(user_blocks + L.UD_ENCODED_OFFSETS)
    if not units or not count or encoded is None:
        return None, "BlockSize/BlockCount/EncodedOffsets unreadable or zero"
    host = read_entry(reader, user_blocks - L.ENTRY_SIZE, mask)
    usable = host is not None and host.checksum_ok and host.busy
    return LfhSubsegment(
        sub, user_blocks, units * L.GRANULARITY, count, encoded,
        span=(host.size - L.ENTRY_SIZE) if usable and host else None,
        host=host if usable else None,
        guard_page=bool(reader.u8(user_blocks + L.UD_GUARD_PAGE))), None


# -- FirstAllocationOffset and the key -------------------------------------------------


def offset_candidates(sub: LfhSubsegment) -> List[int]:
    """Legal ``FirstAllocationOffset`` values of *sub* (16-aligned, tight tail)."""
    bitmap = -(-sub.block_count // 64) * 8
    lowest = -(-(L.UD_BITMAP_DATA + bitmap) // L.GRANULARITY) * L.GRANULARITY
    blocks = sub.block_count * sub.stride
    if sub.span is None:
        return list(range(lowest, lowest + sub.stride, L.GRANULARITY))
    slack = sub.stride + (_PAGE if sub.guard_page else 0)
    return [fao for fao in range(lowest, sub.span - blocks + 1, L.GRANULARITY)
            if sub.span - (fao + blocks) < slack]


def _halves(value: int) -> Tuple[int, int]:
    return value & 0xFFFF, (value >> 16) & 0xFFFF


def _plain_offsets(subs: Sequence[LfhSubsegment],
                   candidates: Dict[int, List[int]]) -> bool:
    return all(_halves(s.encoded_offsets)[1] == s.stride
               and _halves(s.encoded_offsets)[0] in candidates[s.va] for s in subs)


def _key_lows(sub: LfhSubsegment, lfh: int, faos: Sequence[int]) -> Set[int]:
    base = (sub.encoded_offsets ^ sub.user_blocks ^ lfh) & 0xFFFF
    return {base ^ fao for fao in faos}


def solve_key(subs: Sequence[LfhSubsegment], lfh: int,
              candidates: Dict[int, List[int]]) -> Tuple[Optional[int], str]:
    """The unique 32-bit key consistent with every subsegment, else ``(None, why)``."""
    highs = {(_halves(s.encoded_offsets ^ s.user_blocks ^ lfh)[1]) ^ s.stride for s in subs}
    if len(highs) != 1:
        return None, "BlockStride known plaintext gives inconsistent key halves"
    lows: Optional[Set[int]] = None
    for sub in subs:
        found = _key_lows(sub, lfh, candidates[sub.va])
        lows = found if lows is None else lows & found
    if not lows or len(lows) != 1:
        return None, f"{len(lows or ())} key candidates survive (need exactly 1)"
    return (highs.pop() << 16) | lows.pop(), ""


def _place_blocks(walk: LfhWalk, lfh: int) -> None:
    subs = walk.subsegments
    candidates = {s.va: offset_candidates(s) for s in subs}
    if _plain_offsets(subs, candidates):
        walk.offsets_mode = "plain"
        for sub in subs:
            sub.first_offset = _halves(sub.encoded_offsets)[0]
        return
    key, why = solve_key(subs, lfh, candidates)
    if key is not None:
        walk.offsets_mode = "key"
        for sub in subs:
            sub.first_offset = (sub.encoded_offsets ^ sub.user_blocks ^ lfh ^ key) & 0xFFFF
        return
    walk.offsets_mode = "per-subsegment"
    walk.notes.append(f"RtlpLFHKey not derived: {why}")
    for sub in subs:
        unique = candidates[sub.va]
        if len(unique) == 1:
            sub.first_offset = unique[0]
        else:
            sub.note = f"{len(unique)} FirstAllocationOffset candidates; emitted opaque"


# -- states -------------------------------------------------------------------------------


def busy_bitmap(reader: WinReader, sub: LfhSubsegment) -> Tuple[Optional[Tuple[bool, ...]], str]:
    """Per-block busy bits from ``BusyBitmap`` (``None`` + reason when unusable)."""
    bits = reader.u64(sub.user_blocks + L.UD_BITMAP_SIZE)
    buffer = reader.u64(sub.user_blocks + L.UD_BITMAP_BUFFER)
    if bits != sub.block_count or not buffer:
        return None, "BusyBitmap.SizeOfBitMap != BlockCount"
    data = reader.read(buffer, -(-sub.block_count // 64) * 8)
    if data is None:
        return None, "BusyBitmap buffer not captured"
    return tuple(bool(data[i // 8] >> (i % 8) & 1) for i in range(sub.block_count)), ""


# -- whole front end ---------------------------------------------------------------------


def walk_lfh(reader: WinReader, lfh: int, mask: bytes) -> LfhWalk:
    """Every validated subsegment of the ``_LFH_HEAP`` at *lfh*, blocks placed."""
    walk = LfhWalk(lfh)
    zones, complete = list_walk(reader, lfh + L.LFH_SUBSEGMENT_ZONES, MAX_ZONES)
    if not complete:
        walk.notes.append("SubSegmentZones list unreadable or cyclic; walked the readable part")
    for zone in zones:
        _collect_zone(reader, walk, zone, mask)
    if walk.back_pointer_failures:
        walk.notes.append(f"{walk.back_pointer_failures} subsegments refused "
                          "(UserBlocks back pointer / signature)")
    if walk.subsegments:
        _place_blocks(walk, lfh)
    for sub in walk.subsegments:
        if sub.first_offset is not None:
            sub.busy, why = busy_bitmap(reader, sub)
            sub.note = sub.note or (why or None)
    return walk


def _collect_zone(reader: WinReader, walk: LfhWalk, zone: int, mask: bytes) -> None:
    vas, why = _zone_subsegments(reader, zone)
    if why:
        walk.notes.append(why)
    for va in vas:
        sub, reason = _read_subsegment(reader, va, mask)
        if sub is not None:
            walk.subsegments.append(sub)
        elif reason is not None:
            walk.back_pointer_failures += 1

"""NT heap LFH front end (``FrontEndHeapType == 2``): subsegments and their blocks.

Walk: ``_LFH_HEAP.SubSegmentZones`` -> each ``_LFH_BLOCK_ZONE`` -> its
``NextIndex`` used ``_HEAP_SUBSEGMENT`` records -> ``UserBlocks``
(``_HEAP_USERDATA_HEADER``, signature ``0xF0E0D0C0``, back pointer to the
subsegment). Block *i* of a subsegment is the ``_HEAP_ENTRY`` at
``UserBlocks + FirstAllocationOffset + i * BlockStride``; its state is bit *i*
of ``BusyBitmap`` (plain; the bits past ``BlockCount`` are not zero on 19045
and are ignored).

``EncodedOffsets.StrideAndOffset`` is either plain (Windows 8 form) or
``plain ^ (u32)UserBlocks ^ (u32)_LFH_HEAP ^ (u32)RtlpLFHKey``. The key is
recovered symbol-free by known plaintext: ``BlockStride`` (high half) equals
``_HEAP_SUBSEGMENT.BlockSize * 16``, and ``FirstAllocationOffset`` (low half)
has few legal values (16-aligned, past the header and bitmap, and -- when the
UserBlocks' own backend entry decodes -- leaving a tail shorter than two
strides). The key must be the single candidate valid for EVERY subsegment;
when several survive, the per-block headers break the tie.

Each block's header (``_HEAP_ENTRY`` bytes [8, 16)) carries an encoded
``SubSegmentCode`` (:func:`.ntheap_layouts.lfh_header_code`) and a plain
``UnusedBytes`` (``0x80`` free, ``0x80 | n`` busy). With the key, every header
is checked against its expected code; the ``UnusedBytes`` state is checked
against ``BusyBitmap`` (a conflict leaves that block's state unknown). Without
a key, a subsegment is still placed when exactly one legal
``FirstAllocationOffset`` makes every ``UnusedBytes`` agree with the bitmap
(key-free fallback); otherwise it is emitted opaque.

Verified on the Win10 22H2 (19045) x64 ssh.exe minidumps: 178 subsegments,
11,719 blocks, every header code and every bitmap/UnusedBytes pair agrees, and
the recovered key occurs exactly once in ntdll's writable data
(``key_in_ntdll``). Structure offsets are the 26200 ntdll.pdb ones; the
encoding operand set is from public reverse engineering (WINHEAP spec A.2).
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
#: Largest module data span searched for the recovered key (``key_in_ntdll``).
MAX_KEY_SEARCH_BYTES = 1 << 20
_Span = Tuple[int, int]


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
    #: Per block: ``UnusedBytes`` (``None`` = not captured) and header-code check
    #: (``None`` = no key to check against).
    unused: Optional[Tuple[Optional[int], ...]] = None
    header_ok: Optional[Tuple[Optional[bool], ...]] = None
    #: Blocks whose ``UnusedBytes`` state contradicts ``BusyBitmap``.
    state_conflicts: Tuple[int, ...] = ()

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
    heap_va: Optional[int] = None         # _LFH_HEAP.Heap
    key: Optional[int] = None             # recovered RtlpLFHKey (never reported)
    #: Aligned occurrences of the recovered key in ntdll's writable data
    #: (``None`` = not searched).
    key_in_ntdll: Optional[int] = None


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


def bitmap_bytes(block_count: int) -> int:
    """Bytes of ``BusyBitmap`` data for *block_count* blocks (whole u64 words)."""
    return -(-block_count // 64) * 8


def expected_first_offset(block_count: int) -> int:
    """The ``FirstAllocationOffset`` ntdll 19045 x64 uses for *block_count* blocks."""
    raw = L.UD_BITMAP_DATA + bitmap_bytes(block_count) + L.FAO_BITMAP_PAD
    return -(-raw // L.GRANULARITY) * L.GRANULARITY


def offset_candidates(sub: LfhSubsegment) -> List[int]:
    """Legal ``FirstAllocationOffset`` values of *sub* (16-aligned, tight tail).

    The tail after the last block is below two strides (19045 x64 leaves up to
    one whole spare stride), plus a guard page when ``GuardPagePresent``.
    """
    lowest = -(-(L.UD_BITMAP_DATA + bitmap_bytes(sub.block_count))
               // L.GRANULARITY) * L.GRANULARITY
    blocks = sub.block_count * sub.stride
    if sub.span is None:
        return list(range(lowest, lowest + sub.stride, L.GRANULARITY))
    slack = 2 * sub.stride + (_PAGE if sub.guard_page else 0)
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


def key_candidates(subs: Sequence[LfhSubsegment], lfh: int,
                   candidates: Dict[int, List[int]]) -> Tuple[List[int], str]:
    """Every 32-bit key consistent with all subsegments (sorted), else ``([], why)``."""
    highs = {(_halves(s.encoded_offsets ^ s.user_blocks ^ lfh)[1]) ^ s.stride for s in subs}
    if len(highs) != 1:
        return [], "BlockStride known plaintext gives inconsistent key halves"
    lows: Optional[Set[int]] = None
    for sub in subs:
        found = _key_lows(sub, lfh, candidates[sub.va])
        lows = found if lows is None else lows & found
    high = highs.pop()
    return sorted((high << 16) | low for low in (lows or ())), "0 key candidates survive"


def solve_key(subs: Sequence[LfhSubsegment], lfh: int,
              candidates: Dict[int, List[int]]) -> Tuple[Optional[int], str]:
    """The unique 32-bit key consistent with every subsegment, else ``(None, why)``."""
    keys, why = key_candidates(subs, lfh, candidates)
    if len(keys) != 1:
        return None, why if not keys else f"{len(keys)} key candidates survive (need exactly 1)"
    return keys[0], ""


def _first_offset(sub: LfhSubsegment, lfh: int, key: int) -> int:
    return (sub.encoded_offsets ^ sub.user_blocks ^ lfh ^ key) & 0xFFFF


# -- per-block headers ------------------------------------------------------------------


def _header_matches(reader: WinReader, entry: int, user_blocks: int, key: int,
                    heap: int) -> Optional[bool]:
    code = reader.u32(entry + L.LFH_HDR_CODE)
    if code is None:
        return None
    return code == L.lfh_header_code(key, heap, entry, user_blocks)


def _header_votes(reader: WinReader, subs: Sequence[LfhSubsegment], lfh: int,
                  key: int, heap: int) -> int:
    """Blocks whose header code matches when *key* places every subsegment."""
    votes = 0
    for sub in subs:
        start = sub.user_blocks + _first_offset(sub, lfh, key)
        votes += sum(1 for i in range(sub.block_count)
                     if _header_matches(reader, start + i * sub.stride,
                                        sub.user_blocks, key, heap))
    return votes


def _pick_key(reader: WinReader, walk: LfhWalk, keys: Sequence[int]) -> Optional[int]:
    """Break a tie between key candidates by the block headers (unique best, > 0)."""
    if walk.heap_va is None:
        return None
    votes = {k: _header_votes(reader, walk.subsegments, walk.lfh_va, k, walk.heap_va)
             for k in keys}
    best = max(votes.values(), default=0)
    winners = [k for k, v in votes.items() if v == best]
    return winners[0] if best and len(winners) == 1 else None


def _unused_agrees(unused: Optional[int], busy: bool) -> bool:
    """``UnusedBytes`` tells the same state as the bitmap bit (LFH form only)."""
    if unused is None or not unused & L.LFH_UNUSED_FLAG:
        return False
    return (unused != L.LFH_UNUSED_FLAG) if busy else (unused == L.LFH_UNUSED_FLAG)


def _unused_bytes(reader: WinReader, sub: LfhSubsegment,
                  first_offset: int) -> Tuple[Optional[int], ...]:
    start = sub.user_blocks + first_offset
    return tuple(reader.u8(start + i * sub.stride + L.LFH_HDR_UNUSED)
                 for i in range(sub.block_count))


def _keyless_offset(reader: WinReader, sub: LfhSubsegment,
                    faos: Sequence[int]) -> Optional[int]:
    """The one legal offset whose every ``UnusedBytes`` agrees with ``BusyBitmap``."""
    bits, _why = busy_bitmap(reader, sub)
    if bits is None:
        return None
    fits = [fao for fao in faos
            if all(_unused_agrees(u, b) for u, b in zip(_unused_bytes(reader, sub, fao), bits))]
    return fits[0] if len(fits) == 1 else None


def _place_blocks(walk: LfhWalk, lfh: int, reader: Optional[WinReader] = None) -> None:
    subs = walk.subsegments
    candidates = {s.va: offset_candidates(s) for s in subs}
    if _plain_offsets(subs, candidates):
        walk.offsets_mode = "plain"
        for sub in subs:
            sub.first_offset = _halves(sub.encoded_offsets)[0]
        return
    keys, why = key_candidates(subs, lfh, candidates)
    key = keys[0] if len(keys) == 1 else None
    if key is None and len(keys) > 1 and reader is not None:
        key = _pick_key(reader, walk, keys)
        why = f"{len(keys)} key candidates survive and the block headers do not pick one"
    if key is not None:
        walk.offsets_mode, walk.key = "key", key
        for sub in subs:
            sub.first_offset = _first_offset(sub, lfh, key)
        return
    walk.offsets_mode = "per-subsegment"
    walk.notes.append(f"RtlpLFHKey not derived: {why}")
    for sub in subs:
        _place_without_key(reader, sub, candidates[sub.va])


def _place_without_key(reader: Optional[WinReader], sub: LfhSubsegment,
                       unique: Sequence[int]) -> None:
    fao = _keyless_offset(reader, sub, unique) if reader is not None else None
    if fao is not None:
        sub.first_offset = fao
    elif len(unique) == 1:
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
    data = reader.read(buffer, bitmap_bytes(sub.block_count))
    if data is None:
        return None, "BusyBitmap buffer not captured"
    return tuple(bool(data[i // 8] >> (i % 8) & 1) for i in range(sub.block_count)), ""


def check_blocks(reader: WinReader, walk: LfhWalk, sub: LfhSubsegment) -> None:
    """Record ``UnusedBytes``, header-code checks and bitmap conflicts of *sub*."""
    if sub.first_offset is None:
        return
    sub.unused = _unused_bytes(reader, sub, sub.first_offset)
    if walk.key is not None and walk.heap_va is not None:
        key, heap = walk.key, walk.heap_va
        sub.header_ok = tuple(_header_matches(reader, va, sub.user_blocks, key, heap)
                              for va in sub.block_vas())
    if sub.busy is not None:
        sub.state_conflicts = tuple(
            i for i, (u, b) in enumerate(zip(sub.unused, sub.busy))
            if u is not None and u & L.LFH_UNUSED_FLAG and not _unused_agrees(u, b))


def _count_key(reader: WinReader, spans: Sequence[_Span], key: int) -> int:
    pattern = key.to_bytes(4, "little")
    hits = 0
    for va, end in spans:
        data = reader.read(va, min(end - va, MAX_KEY_SEARCH_BYTES)) or b""
        hits += sum(1 for at in _find_all(data, pattern) if at % 4 == 0)
    return hits


def _find_all(data: bytes, pattern: bytes) -> List[int]:
    found, at = [], data.find(pattern)
    while at != -1:
        found.append(at)
        at = data.find(pattern, at + 1)
    return found


# -- whole front end ---------------------------------------------------------------------


def walk_lfh(reader: WinReader, lfh: int, mask: bytes,
             key_search_spans: Sequence[_Span] = ()) -> LfhWalk:
    """Report validated LFH subsegments and locate their blocks when possible.

    *key_search_spans* (ntdll's writable data) are searched for the recovered
    key: one aligned hit is independent evidence that the key is ``RtlpLFHKey``.
    """
    walk = LfhWalk(lfh, heap_va=reader.u64(lfh + L.LFH_HEAP))
    zones, complete = list_walk(reader, lfh + L.LFH_SUBSEGMENT_ZONES, MAX_ZONES)
    if not complete:
        walk.notes.append("SubSegmentZones list unreadable or cyclic; walked the readable part")
    for zone in zones:
        _collect_zone(reader, walk, zone, mask)
    if walk.back_pointer_failures:
        walk.notes.append(f"{walk.back_pointer_failures} subsegments refused "
                          "(UserBlocks back pointer / signature)")
    if walk.subsegments:
        _place_blocks(walk, lfh, reader)
    for sub in walk.subsegments:
        if sub.first_offset is not None:
            sub.busy, why = busy_bitmap(reader, sub)
            sub.note = sub.note or (why or None)
            check_blocks(reader, walk, sub)
    if walk.key is not None and key_search_spans:
        walk.key_in_ntdll = _count_key(reader, key_search_spans, walk.key)
    _header_notes(walk)
    return walk


def _header_notes(walk: LfhWalk) -> None:
    bad = sum(1 for s in walk.subsegments for ok in (s.header_ok or ()) if ok is False)
    conflicts = sum(len(s.state_conflicts) for s in walk.subsegments)
    if bad:
        walk.notes.append(f"{bad} LFH block headers do not decode with the recovered key")
    if conflicts:
        walk.notes.append(f"{conflicts} LFH blocks: UnusedBytes contradicts BusyBitmap "
                          "(state left unknown)")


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

"""NT heap backend: ``_HEAP`` validation, ``_HEAP_ENTRY`` decode, segment walk.

* :func:`validate_heap` -- the self-pointer checks of spec A.0 (a heap mapped
  at a VA other than its creator's, like the read-only shared heap, fails
  them and is refused by name);
* :func:`decode_entry` -- undo ``_HEAP.Encoding`` (when ``EncodeFlagMask``
  has ``0x100000``) and check the ``SmallTagIndex`` checksum
  (``b8 ^ b9 ^ b10 == b11``). On 26200 the mask's last two bytes are zero, so
  ``SegmentOffset``/``UnusedBytes`` are effectively stored plain; XOR-ing all
  eight bytes handles both that and the older fully-encoded form;
* :func:`walk_segment` -- ``FirstEntry .. LastValidEntry``, jumping over every
  uncommitted range (UCR); a checksum failure STOPS the segment (no resync);
* :func:`check_free_list` -- every ``FreeLists`` node must be a walked free entry;
* :func:`virtual_alloc_blocks` -- the ``VirtualAllocdBlocks`` large blocks
  (unverified on real data: every list seen was empty).

Reads only; never raises on missing bytes (an unreadable field is a named
stop reason instead).
"""

from __future__ import annotations

import bisect
from dataclasses import dataclass, field
from functools import cached_property
from itertools import accumulate
from typing import List, Optional, Set, Tuple

from memdiver.heap.allocators import ntheap_layouts as L
from memdiver.heap.allocators.winheap_common import WinReader, list_walk

#: Most entries walked in one segment / list nodes followed (budget, not a limit
#: any real heap reaches: a 1 MiB segment holds at most 65536 entries).
MAX_ENTRIES_PER_SEGMENT = 1 << 20
MAX_LIST_NODES = 1 << 16

_Range = Tuple[int, int]


@dataclass(frozen=True)
class HeapEntry:
    """One decoded ``_HEAP_ENTRY`` at ``va`` (the 16-byte header's start)."""

    va: int
    size_units: int
    flags: int
    small_tag: int
    previous_units: int
    segment_offset: int
    unused_raw: int
    checksum_ok: bool

    @property
    def size(self) -> int:
        return self.size_units * L.GRANULARITY

    @property
    def busy(self) -> bool:
        return bool(self.flags & L.ENTRY_BUSY)


@dataclass
class SegmentWalk:
    """The walk of one ``_HEAP_SEGMENT``; ``stop`` names an early end."""

    va: int
    first_entry: int
    last_valid_entry: int
    ucrs: Tuple[_Range, ...] = ()
    entries: List[HeapEntry] = field(default_factory=list)
    stop: Optional[str] = None
    stop_va: Optional[int] = None
    previous_size_mismatches: int = 0

    @property
    def complete(self) -> bool:
        return self.stop is None

    @property
    def uncommitted_bytes(self) -> int:
        return sum(size for _va, size in self.ucrs)

    @cached_property
    def _ucr_index(self) -> Tuple[List[int], List[int]]:
        """UCR starts and the running maximum of their ends (``ucrs`` is sorted)."""
        starts = [a for a, _n in self.ucrs]
        return starts, list(accumulate((a + n for a, n in self.ucrs), max))

    def ucr_at(self, va: int) -> Optional[_Range]:
        """The first (lowest) UCR holding *va*, else ``None``."""
        starts, max_ends = self._ucr_index
        index = bisect.bisect_right(max_ends, va)
        if index < len(starts) and starts[index] <= va:
            return self.ucrs[index]
        return None

    def committed_end(self, va: int) -> int:
        """End of the committed stretch holding *va* (next UCR start or LastValidEntry)."""
        starts, _max_ends = self._ucr_index
        index = bisect.bisect_right(starts, va)
        if index < len(starts):
            return min(starts[index], self.last_valid_entry)
        return self.last_valid_entry


@dataclass(frozen=True)
class LargeBlock:
    """One ``_HEAP_VIRTUAL_ALLOC_ENTRY`` (user data at ``va + 0x40``)."""

    va: int
    commit_size: int
    reserve_size: int
    entry: HeapEntry


@dataclass(frozen=True)
class FreeListCheck:
    """``FreeLists`` cross-check: nodes walked, nodes not matching a walked free entry."""

    head_va: int
    entry_vas: Tuple[int, ...]
    unmatched: Tuple[int, ...]
    complete: bool


@dataclass
class NtHeap:
    """One validated (or refused) NT heap."""

    va: int
    failures: Tuple[str, ...] = ()
    flags: int = 0
    encoded: bool = False
    mask: bytes = bytes(8)
    frontend: Optional[L.FrontEnd] = None
    segments: List[SegmentWalk] = field(default_factory=list)
    large_blocks: List[LargeBlock] = field(default_factory=list)
    free_list: Optional[FreeListCheck] = None
    notes: List[str] = field(default_factory=list)

    @property
    def refused(self) -> bool:
        return bool(self.failures)

    def entries(self) -> List[HeapEntry]:
        return [e for seg in self.segments for e in seg.entries]


# -- validation ---------------------------------------------------------------------


def validate_heap(reader: WinReader, va: int) -> List[str]:
    """List the failed header and segment-list checks for the heap at *va*."""
    failures = []
    if reader.u32(va + L.H_SEGMENT_SIGNATURE) != L.SEGMENT_SIGNATURE:
        failures.append("SegmentSignature != 0xFFEEFFEE")
    if reader.u32(va + L.H_SIGNATURE) != L.HEAP_SIGNATURE:
        failures.append("Signature != 0xEEFFEEFF")
    if reader.u64(va + L.H_HEAP) != va:
        failures.append("Segment.Heap != self")
    if reader.u64(va + L.H_BASE_ADDRESS) != va:
        failures.append("Segment.BaseAddress != self")
    failures += _segment_list_failures(reader, va)
    return failures


def _segment_list_failures(reader: WinReader, va: int) -> List[str]:
    flink = reader.u64(va + L.H_SEGMENT_LIST)
    if flink is None or reader.u64(flink + 8) is None:
        return ["SegmentList unreadable"]
    segment = flink - L.H_SEGMENT_LIST_ENTRY
    if segment != va and reader.u64(segment + L.H_HEAP) != va:
        return ["SegmentList.Flink is not a segment of this heap"]
    return []


# -- entries ------------------------------------------------------------------------


def heap_mask(reader: WinReader, heap: int) -> Tuple[bool, bytes]:
    """``(encoded, mask)``: the XOR mask for entry bytes [8, 16)."""
    flag_mask = reader.u32(heap + L.H_ENCODE_FLAG_MASK) or 0
    mask = reader.read(heap + L.H_ENCODING + 8, 8) or bytes(8)
    encoded = bool(flag_mask & L.ENCODE_FLAG)
    return encoded, (mask if encoded else bytes(8))


def decode_entry(va: int, raw: bytes, mask: bytes) -> HeapEntry:
    """Decode the 8 header bytes ``entry[8:16]`` read at ``va + 8``."""
    plain = int.from_bytes(raw, "little") ^ int.from_bytes(mask, "little")
    flags, small_tag = (plain >> 16) & 0xFF, (plain >> 24) & 0xFF
    return HeapEntry(
        va=va, size_units=plain & 0xFFFF, flags=flags, small_tag=small_tag,
        previous_units=(plain >> 32) & 0xFFFF, segment_offset=(plain >> 48) & 0xFF,
        unused_raw=plain >> 56,
        checksum_ok=(plain & 0xFF) ^ ((plain >> 8) & 0xFF) ^ flags == small_tag)


def read_entry(reader: WinReader, va: int, mask: bytes) -> Optional[HeapEntry]:
    raw = reader.read(va + 8, 8)
    return None if raw is None else decode_entry(va, raw, mask)


# -- segments -----------------------------------------------------------------------


def heap_segments(reader: WinReader, heap: int) -> Tuple[List[int], bool]:
    """Segment VAs of *heap* (``SegmentList`` ring) and whether the ring closed."""
    nodes, complete = list_walk(reader, heap + L.H_SEGMENT_LIST, MAX_LIST_NODES)
    return [node - L.H_SEGMENT_LIST_ENTRY for node in nodes], complete


def uncommitted_ranges(reader: WinReader, segment: int) -> Tuple[List[_Range], bool]:
    """Return uncommitted ranges and whether the list was read in full.

    Ranges contain a virtual address and byte count. A read failure can
    return a partial list.
    """
    nodes, complete = list_walk(reader, segment + L.H_UCR_SEGMENT_LIST, MAX_LIST_NODES)
    ranges: List[_Range] = []
    for node in nodes:
        descriptor = node - L.UCR_SEGMENT_ENTRY
        address = reader.u64(descriptor + L.UCR_ADDRESS)
        size = reader.u64(descriptor + L.UCR_SIZE)
        if address is None or size is None:
            return ranges, False
        ranges.append((address, size))
    return sorted(ranges), complete


def walk_segment(reader: WinReader, heap: int, segment: int, mask: bytes) -> SegmentWalk:
    """Walk committed entries in one segment. Record where and why the walk stops."""
    first = reader.u64(segment + L.H_FIRST_ENTRY)
    last = reader.u64(segment + L.H_LAST_VALID_ENTRY)
    if segment != heap and reader.u32(segment + L.H_SEGMENT_SIGNATURE) != L.SEGMENT_SIGNATURE:
        return SegmentWalk(segment, first or 0, last or 0, stop="segment signature")
    if first is None or last is None or not segment < first <= last:
        return SegmentWalk(segment, first or 0, last or 0, stop="FirstEntry/LastValidEntry")
    ucrs, ucr_complete = uncommitted_ranges(reader, segment)
    walk = SegmentWalk(segment, first, last, tuple(ucrs))
    if not ucr_complete:
        walk.stop, walk.stop_va = "UCR list unreadable or cyclic", first
        return walk
    _walk_entries(reader, walk, mask)
    return walk


def _walk_entries(reader: WinReader, walk: SegmentWalk, mask: bytes) -> None:
    va, previous = walk.first_entry, None
    while va < walk.last_valid_entry:
        ucr = walk.ucr_at(va)
        if ucr is not None:
            va, previous = ucr[0] + ucr[1], None
            continue
        reason, entry = _checked_entry(reader, walk, va, mask)
        if entry is None or reason is not None:
            walk.stop, walk.stop_va = reason, va
            return
        if previous is not None and entry.previous_units != previous:
            walk.previous_size_mismatches += 1
        walk.entries.append(entry)
        va, previous = va + entry.size, entry.size_units


def _checked_entry(reader: WinReader, walk: SegmentWalk, va: int,
                   mask: bytes) -> Tuple[Optional[str], Optional[HeapEntry]]:
    if len(walk.entries) >= MAX_ENTRIES_PER_SEGMENT:
        return "entry budget exhausted", None
    entry = read_entry(reader, va, mask)
    if entry is None:
        return "entry not captured", None
    if not entry.checksum_ok:
        return "SmallTagIndex checksum failed", entry
    if entry.size_units == 0:
        return "zero-size entry", entry
    if va + entry.size > walk.committed_end(va):
        return "entry overruns its committed range", entry
    return None, entry


# -- free lists and large blocks ----------------------------------------------------


def check_free_list(reader: WinReader, heap: int,
                    walked_free: Set[int]) -> FreeListCheck:
    """Cross-check ``_HEAP.FreeLists`` against the free entries of the walk."""
    head = heap + L.H_FREE_LISTS
    nodes, complete = list_walk(reader, head, MAX_LIST_NODES)
    entries = tuple(node - L.FREE_ENTRY_LIST for node in nodes)
    unmatched = tuple(va for va in entries if va not in walked_free)
    return FreeListCheck(head, entries, unmatched, complete)


def virtual_alloc_blocks(reader: WinReader, heap: int,
                         mask: bytes) -> Tuple[List[LargeBlock], List[str]]:
    """Return validated large blocks and diagnostics from the list walk."""
    nodes, complete = list_walk(reader, heap + L.H_VIRTUAL_ALLOCD_BLOCKS, MAX_LIST_NODES)
    blocks, notes = [], [] if complete else ["VirtualAllocdBlocks list unreadable or cyclic"]
    for va in nodes:
        block, reason = _large_block(reader, va, mask)
        if block is not None:
            blocks.append(block)
        else:
            notes.append(f"large block refused: {reason}")
    return blocks, notes


def _large_block(reader: WinReader, va: int,
                 mask: bytes) -> Tuple[Optional[LargeBlock], str]:
    commit = reader.u64(va + L.VALLOC_COMMIT_SIZE)
    reserve = reader.u64(va + L.VALLOC_RESERVE_SIZE)
    entry = read_entry(reader, va + L.VALLOC_BUSY_BLOCK, mask)
    if commit is None or reserve is None or entry is None:
        return None, "header not captured"
    if va % 0x1000 or not L.VALLOC_HEADER < commit <= reserve:
        return None, "CommitSize/ReserveSize/alignment"
    if not entry.checksum_ok or not entry.busy:
        return None, "BusyBlock checksum or busy flag"
    return LargeBlock(va, commit, reserve, entry), ""


# -- whole heap ----------------------------------------------------------------------


def parse_nt_heap(reader: WinReader, va: int) -> NtHeap:
    """Validate an NT heap, walk its backend and large blocks, and check the free list."""
    failures = validate_heap(reader, va)
    if failures:
        return NtHeap(va, failures=tuple(failures))
    encoded, mask = heap_mask(reader, va)
    heap = NtHeap(va, flags=reader.u32(va + L.H_FLAGS) or 0, encoded=encoded, mask=mask,
                  frontend=L.frontend_profile(reader, va))
    segments, complete = heap_segments(reader, va)
    if not complete:
        heap.notes.append("SegmentList ring did not close; walked the readable part")
    heap.segments = [walk_segment(reader, va, seg, mask) for seg in segments]
    walked_free = {e.va for seg in heap.segments for e in seg.entries if not e.busy}
    heap.free_list = check_free_list(reader, va, walked_free)
    heap.large_blocks, notes = virtual_alloc_blocks(reader, va, mask)
    heap.notes += notes
    return heap

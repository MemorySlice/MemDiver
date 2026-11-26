"""PageStateMap decoder using run-length encoded intervals.

Decodes the 2-bit-per-page bitmap into compact PageInterval objects
instead of per-page lists. A 1 GiB region of captured 4 KiB pages uses one interval for 262,144 pages.
"""

import logging
from dataclasses import dataclass
from typing import Iterator, List, Tuple

from .enums import PageState

logger = logging.getLogger("memdiver.msl.page_map")


@dataclass(frozen=True)
class PageInterval:
    """Run-length encoded page state interval."""
    start_page: int
    count: int
    state: PageState

    @property
    def end_page(self) -> int:
        return self.start_page + self.count


#: The 2-bit map value -> its PageState, without an enum call per page.
_STATE_OF_BITS = tuple(PageState(bits) for bits in range(4))


def decode_page_intervals(data: bytes, num_pages: int) -> List[PageInterval]:
    """Decode PageStateMap into RLE intervals. O(map bytes) time, O(runs) space.

    Fast path: if all bytes are zero (all CAPTURED), returns a single interval.
    Pages past the end of ``data`` are FAILED.
    """
    if num_pages == 0:
        return []
    needed_bytes = max(0, (num_pages + 3) // 4)
    if len(data) >= needed_bytes and not any(data[:needed_bytes]):
        return [PageInterval(0, num_pages, PageState.CAPTURED)]
    return _decode_runs(data, num_pages)


def _decode_runs(data: bytes, num_pages: int) -> List[PageInterval]:
    """The byte-skip decode behind :func:`decode_page_intervals`.

    Works a map byte (four pages, MSB first) at a time: a byte whose four
    pages all continue the current run (``state * 0x55``: 0x00, 0x55, 0xAA,
    0xFF) is skipped without decoding its slots, and the pages the map does
    not cover are one FAILED step, so a huge ``num_pages`` cannot stall it.
    Same loop as the stdlib reader's in ``vol3plugins/msl_slim.py``.
    """
    intervals: List[PageInterval] = []
    state, start = -1, 0
    covered = min(num_pages, len(data) * 4)
    for page in range(0, covered, 4):
        byte = data[page >> 2]
        if byte == state * 0x55:
            continue
        for slot in range(min(4, covered - page)):
            bits = (byte >> (6 - 2 * slot)) & 0x03
            if bits != state:
                if state >= 0:
                    intervals.append(PageInterval(
                        start, page + slot - start, _STATE_OF_BITS[state]))
                state, start = bits, page + slot
    if covered < num_pages and state != PageState.FAILED:
        if state >= 0:
            intervals.append(PageInterval(
                start, covered - start, _STATE_OF_BITS[state]))
        state, start = PageState.FAILED, covered
    if state >= 0:
        intervals.append(PageInterval(
            start, num_pages - start, _STATE_OF_BITS[state]))
    return intervals


def expand_page_intervals(intervals: List[PageInterval]) -> List[PageState]:
    """The per-page state list the *intervals* describe (one entry per page).

    How a region's ``page_states`` is derived from its already-decoded
    ``page_intervals`` instead of decoding the PageStateMap a second time.
    """
    states: List[PageState] = []
    for interval in intervals:
        states += [interval.state] * interval.count
    return states


def decode_page_state_map(data: bytes, num_pages: int) -> List[PageState]:
    """Decode into per-page list (backward compatibility).

    Prefer decode_page_intervals() for new code.
    """
    return expand_page_intervals(decode_page_intervals(data, num_pages))


def iter_captured_ranges(
    page_states_or_intervals,
    page_data: bytes,
    base_addr: int,
    page_size: int,
) -> Iterator[Tuple[int, int, memoryview]]:
    """Yield the virtual address, byte length, and data view of each captured run.

    The page map can contain intervals or individual page states. Pass the
    captured page bytes in their stored order. Uncaptured pages contribute
    to the virtual address calculation only.
    """
    if not page_states_or_intervals:
        return
    if isinstance(page_states_or_intervals[0], PageInterval):
        yield from _iter_from_intervals(
            page_states_or_intervals, page_data, base_addr, page_size,
        )
    else:
        intervals = _states_to_intervals(page_states_or_intervals)
        yield from _iter_from_intervals(
            intervals, page_data, base_addr, page_size,
        )


def _iter_from_intervals(
    intervals: List[PageInterval],
    page_data: bytes,
    base_addr: int,
    page_size: int,
) -> Iterator[Tuple[int, int, memoryview]]:
    """Walk virtual page intervals while advancing through captured data only."""
    view = memoryview(page_data)
    data_offset = 0
    for iv in intervals:
        if iv.state == PageState.CAPTURED:
            vaddr = base_addr + iv.start_page * page_size
            length = iv.count * page_size
            yield (vaddr, length, view[data_offset:data_offset + length])
            data_offset += length


def _states_to_intervals(states: List[PageState]) -> List[PageInterval]:
    """Convert per-page states to intervals for backward compat callers."""
    if not states:
        return []
    intervals = []
    current, start = states[0], 0
    for i in range(1, len(states)):
        if states[i] != current:
            intervals.append(PageInterval(start, i - start, current))
            current, start = states[i], i
    intervals.append(PageInterval(start, len(states) - start, current))
    return intervals


def count_captured_pages(page_states_or_intervals) -> int:
    """Count captured pages from either representation."""
    if not page_states_or_intervals:
        return 0
    if isinstance(page_states_or_intervals[0], PageInterval):
        return sum(
            iv.count for iv in page_states_or_intervals
            if iv.state == PageState.CAPTURED
        )
    if isinstance(page_states_or_intervals, (list, tuple)):
        return page_states_or_intervals.count(PageState.CAPTURED)  # C-speed
    return sum(1 for s in page_states_or_intervals if s == PageState.CAPTURED)


def count_region_captured_pages(region) -> int:
    """CAPTURED page count of one region, from its intervals when it has them.

    O(runs) for a decoded region, whose ``page_states`` is expanded from its
    ``page_intervals`` (both describe the same PageStateMap); a region built
    with the per-page list only is counted from that list.
    """
    intervals = getattr(region, "page_intervals", None)
    return count_captured_pages(intervals or region.page_states)


def get_region_page_data(reader, region) -> bytes:
    """Read the captured page data for a region, handling compressed blocks.

    Skips the region block's fixed header (0x20) and its 8-byte-padded
    PageStateMap, then returns the available bytes in the captured-page stream. A truncated
    payload can return fewer bytes than the map describes.
    """
    payload = reader.read_block_payload(region.block_header)
    map_bytes = ((region.num_pages + 3) // 4 + 7) & ~7
    data_start = 0x20 + map_bytes
    num_captured = count_region_captured_pages(region)
    end = data_start + num_captured * region.page_size
    return payload[data_start:end]

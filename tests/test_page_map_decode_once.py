"""The byte-skip PageStateMap decoder against the per-page loop it replaced.

``decode_page_intervals`` used to walk every page in Python (and
``decode_page_state_map`` ran that walk a second time to build the per-page
list). The replacement works a map byte at a time and skips bytes that only
continue the current run. Its output must be the old output exactly — same
intervals, same ``PageState`` members — for every map shape, including
truncated maps, partial last bytes, trailing padding and huge page counts.
"""

from __future__ import annotations

import random
from types import SimpleNamespace
from typing import List

import pytest

from memdiver.msl.enums import PageState
from memdiver.msl.page_map import (
    PageInterval,
    count_captured_pages,
    count_region_captured_pages,
    decode_page_intervals,
    decode_page_state_map,
    expand_page_intervals,
)

C, F, U, N = (PageState.CAPTURED, PageState.FAILED, PageState.UNMAPPED,
              PageState.NOT_RESIDENT)
UNIFORM_BYTES = (0x00, 0x55, 0xAA, 0xFF)


def _reference_intervals(data: bytes, num_pages: int) -> List[PageInterval]:
    """The pre-change per-page decoder, verbatim (the identity oracle)."""
    if num_pages == 0:
        return []
    needed_bytes = (num_pages + 3) // 4
    if len(data) >= needed_bytes and all(data[i] == 0 for i in range(needed_bytes)):
        return [PageInterval(0, num_pages, PageState.CAPTURED)]
    intervals: List[PageInterval] = []
    current_state = None
    run_start = 0
    for i in range(num_pages):
        byte_idx = i // 4
        shift = 6 - 2 * (i % 4)
        if byte_idx < len(data):
            state = PageState((data[byte_idx] >> shift) & 0x03)
        else:
            state = PageState.FAILED
        if state != current_state:
            if current_state is not None:
                intervals.append(PageInterval(run_start, i - run_start, current_state))
            current_state = state
            run_start = i
    if current_state is not None:
        intervals.append(PageInterval(run_start, num_pages - run_start, current_state))
    return intervals


def _reference_states(data: bytes, num_pages: int) -> List[PageState]:
    return [iv.state for iv in _reference_intervals(data, num_pages)
            for _ in range(iv.count)]


def _random_map(rng: random.Random):
    """A (map bytes, page count) pair of one of the shapes real maps take."""
    num_pages = rng.choice([1, 2, 3, 4, 5, 7, 8, 9, 63, 64, 65, 257,
                            rng.randrange(1, 3000)])
    nbytes = (num_pages + 3) // 4
    shape = rng.randrange(4)
    if shape == 0:    # arbitrary 2-bit codes
        data = bytes(rng.randrange(256) for _ in range(nbytes))
    elif shape == 1:  # long uniform runs, the byte-skip path
        data = b"".join(bytes([rng.choice(UNIFORM_BYTES)]) * rng.randint(1, 40)
                        for _ in range(nbytes))[:nbytes]
    elif shape == 2:  # all CAPTURED but a few pages
        buf = bytearray(nbytes)
        for _ in range(rng.randrange(1, 4)):
            buf[rng.randrange(nbytes)] = rng.randrange(1, 256)
        data = bytes(buf)
    else:             # uniform runs broken by arbitrary bytes
        data = bytes(rng.choice(UNIFORM_BYTES + (rng.randrange(256),))
                     for _ in range(nbytes))
    cut = rng.choice(["exact", "short", "padded"])
    if cut == "short":
        data = data[:rng.randrange(len(data) + 1)]
    elif cut == "padded":
        data += bytes(rng.randrange(256) for _ in range(rng.randrange(1, 9)))
    return data, num_pages


def _assert_same(got: List[PageInterval], want: List[PageInterval]) -> None:
    assert got == want
    assert all(g.state is w.state for g, w in zip(got, want))


def test_decode_matches_per_page_reference_on_random_maps():
    rng = random.Random(20261121)
    for _ in range(4000):
        data, num_pages = _random_map(rng)
        _assert_same(decode_page_intervals(data, num_pages),
                     _reference_intervals(data, num_pages))


def test_state_map_matches_per_page_reference_on_random_maps():
    rng = random.Random(7)
    for _ in range(1000):
        data, num_pages = _random_map(rng)
        got = decode_page_state_map(data, num_pages)
        want = _reference_states(data, num_pages)
        assert got == want
        assert all(g is w for g, w in zip(got, want))
        assert isinstance(got, list)


@pytest.mark.parametrize("data,num_pages", [
    (b"", 0), (b"", 5), (b"\x00", 0), (b"\x00", 4), (b"\x00", 9),
    (b"\x55\x55", 8), (b"\x55\x55", 11), (b"\xaa\xff\x00", 12),
    (b"\x1b", 4), (b"\x1b", 3), (b"\x00\x00\x00\x01", 16),
    (b"\x00" * 8, 5), (b"\x40" + b"\x00" * 7, 5),
])
def test_decode_edge_shapes_match_reference(data, num_pages):
    _assert_same(decode_page_intervals(data, num_pages),
                 _reference_intervals(data, num_pages))


def test_negative_page_count_keeps_the_old_answer():
    """Not producible from a region header, but the old fast path answered it."""
    for num_pages in (-1, -5):
        _assert_same(decode_page_intervals(b"\x55", num_pages),
                     _reference_intervals(b"\x55", num_pages))


def test_huge_page_count_with_short_map_does_not_walk_every_page():
    """Pages past the map are ONE FAILED step, not 2**40 loop iterations."""
    intervals = decode_page_intervals(b"\x05", 1 << 40)  # CAP CAP FAIL FAIL
    assert intervals == [PageInterval(0, 2, C), PageInterval(2, (1 << 40) - 2, F)]


def test_all_captured_fast_path_single_interval():
    assert decode_page_intervals(bytes(8), 30) == [PageInterval(0, 30, C)]


def test_expand_page_intervals_is_the_per_page_list():
    intervals = [PageInterval(0, 2, C), PageInterval(2, 3, U), PageInterval(5, 1, N)]
    assert expand_page_intervals(intervals) == [C, C, U, U, U, N]
    assert expand_page_intervals([]) == []


def test_count_captured_pages_list_tuple_and_generic_inputs_agree():
    states = [C, F, C, U, C, N]
    assert count_captured_pages(states) == 3
    assert count_captured_pages(tuple(states)) == 3
    assert count_captured_pages([int(s) for s in states]) == 3
    assert count_captured_pages(bytearray(int(s) for s in states)) == 3
    assert count_captured_pages([]) == 0


def test_count_region_captured_pages_prefers_intervals():
    decoded = SimpleNamespace(page_intervals=[PageInterval(0, 2, C), PageInterval(2, 1, F)],
                              page_states=[C, C, F])
    assert count_region_captured_pages(decoded) == 2


def test_count_region_captured_pages_falls_back_to_states():
    states_only = SimpleNamespace(page_states=[C, F, C, C])
    assert count_region_captured_pages(states_only) == 3
    empty_intervals = SimpleNamespace(page_intervals=[], page_states=[C, F])
    assert count_region_captured_pages(empty_intervals) == 1

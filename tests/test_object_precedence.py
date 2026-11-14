"""Object-level correspondence beats positional correspondence (R2 step 4).

Under ``propagate=True`` the VAs a paired object covers in ANY member leave the
VA-identity keyed (``va:`` / ``anon:va:``) positional slab of EVERY member, so
one VA is never aligned two ways. Covers the range set, the page-index cut,
the positional rebuild and the no-overlap = no-rebuild guarantee.
"""

from __future__ import annotations

from typing import Iterator, List, Tuple

import pytest

from memdiver.core.region_align import (_exclusion_cut, build_va_page_index)
from memdiver.core.va_ranges import VaRangeSet
from memdiver.engine.consensus_propagation import ObjectPairing, give_objects_precedence
from memdiver.engine.consensus_va import build_va_consensus, object_excluded_bytes
from memdiver.engine.pointer_alignment import PairedObject

P = 0x1000
BASE = 0x10000
PAGES = 3


class _VaSource:
    """A captured VA range ``[BASE, BASE + PAGES pages)`` read through a raw stream."""

    supports_va_alignment = True

    def __init__(self, fill: int) -> None:
        self.data = bytes((fill + i) & 0xFF for i in range(PAGES * P))

    def iter_ranges(self, view: str = "raw") -> Iterator[Tuple[int, int, int]]:
        yield BASE, BASE + PAGES * P, 0

    def read_range(self, offset: int, length: int, view: str = "raw") -> bytes:
        return self.data[offset:offset + length]


def _keys(index) -> List[Tuple[str, int]]:
    return sorted((k, r.page_size) for k, r in index.region_map.regions.items())


# -- the range set --------------------------------------------------------------------


def test_ranges_merge_when_they_overlap_or_touch():
    ranges = VaRangeSet([(30, 40), (10, 20), (20, 25), (35, 50), (60, 60)])
    assert list(ranges) == [(10, 25), (30, 50)]
    assert ranges.total_bytes == 35 and len(ranges) == 2 and bool(ranges)
    assert not VaRangeSet()


@pytest.mark.parametrize("va, end, expected", [
    (0, 100, (10, False)),    # outside, up to the next range
    (10, 100, (25, True)),    # inside, up to the range end
    (12, 15, (15, True)),     # inside, clipped to the piece
    (25, 28, (28, False)),    # outside, no range starts before end
    (55, 100, (100, False)),  # past every range
])
def test_cut_returns_a_piece_wholly_inside_or_outside(va, end, expected):
    assert VaRangeSet([(10, 25), (30, 50)]).cut(va, end) == expected


# -- the page index -------------------------------------------------------------------


def test_an_excluded_range_cuts_its_page_and_is_counted():
    exclude = VaRangeSet([(BASE + P + 0x100, BASE + P + 0x200)])
    index = build_va_page_index(0, _VaSource(0), exclude_va=exclude)
    assert index.object_excluded_bytes == 0x100
    assert _keys(index) == [(f"va:{BASE:016x}", P), (f"va:{BASE + P:016x}", 0x100),
                            (f"va:{BASE + P + 0x200:016x}", P - 0x200),
                            (f"va:{BASE + 2 * P:016x}", P)]


def test_without_an_exclusion_the_index_is_unchanged():
    plain = build_va_page_index(0, _VaSource(0))
    empty = build_va_page_index(0, _VaSource(0), exclude_va=VaRangeSet())
    assert _keys(plain) == _keys(empty) and len(_keys(plain)) == PAGES
    assert plain.object_excluded_bytes == 0


def test_offset_keys_are_never_cut():
    exclude = VaRangeSet([(0, 1 << 48)])
    assert _exclusion_cut("mod:/usr/bin/app:+0x10", 0x10, 0x20, exclude) == (0x20, False)
    assert _exclusion_cut("heap:+0x10", 0x10, 0x20, exclude) == (0x20, False)
    assert _exclusion_cut("anon:va:0xc000000000:+0x10", 0x10, 0x20, exclude) == (0x20, True)
    assert _exclusion_cut(None, 0x10, 0x20, exclude) == (0x20, False)


def test_the_positional_slab_loses_exactly_the_excluded_bytes():
    sources = [_VaSource(0), _VaSource(7)]
    exclude = VaRangeSet([(BASE + 0x80, BASE + 0x100)])
    full = build_va_consensus(sources)
    cut = build_va_consensus(sources, exclude_va=exclude)
    assert full.total_bytes - cut.total_bytes == 0x80
    assert object_excluded_bytes(sources, exclude) == [0x80, 0x80]
    for _slab, length, vas in cut.layout:
        assert all(va + length <= BASE + 0x80 or va >= BASE + 0x100 for va in vas)


# -- the rebuild ----------------------------------------------------------------------


def _pairing(*member_vas: Tuple[int, ...], length: int = 0x40) -> ObjectPairing:
    return ObjectPairing([], [PairedObject(length, vas, "span:21:x#4", 0, "go_span", "free")
                              for vas in member_vas])


def test_an_object_overlapping_the_positional_slab_triggers_one_rebuild():
    sources, calls = [_VaSource(0), _VaSource(7)], []
    # member 0's copy sits at BASE+0x100, member 1's at BASE+0x800 -- both VAs
    # leave the positional slab of BOTH members.
    pairing = _pairing((BASE + 0x100, BASE + 0x800))
    report = give_objects_precedence(sources, pairing, calls.append,
                                     keying="virtual_address", heap_keys=True)
    assert report["rebuilt"] and report["excluded_bytes"] == [0x80, 0x80]
    assert len(calls) == 1 and list(calls[0]) == [(BASE + 0x100, BASE + 0x140),
                                                  (BASE + 0x800, BASE + 0x840)]


def test_an_object_outside_the_positional_slab_changes_nothing():
    sources, calls = [_VaSource(0), _VaSource(7)], []
    pairing = _pairing((0x900000, 0x980000))
    report = give_objects_precedence(sources, pairing, calls.append,
                                     keying="virtual_address", heap_keys=True)
    assert not report["rebuilt"] and report["excluded_bytes"] == [0, 0] and not calls
    assert report["footprint_bytes"] == 0x80

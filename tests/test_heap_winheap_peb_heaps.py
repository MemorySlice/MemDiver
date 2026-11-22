"""``winheap_common.read_peb_heaps``: every inconsistent PEB heap list yields ``None``."""
from __future__ import annotations

import struct

import pytest

from memdiver.heap.allocators import winheap_common as W

PEB = 0x7FF0_0000_0000
ARRAY = 0x7FF0_0001_0000
HEAPS = (0x1000_0000, 0x2000_0000)


class _Reader:
    def __init__(self, fields, array=None):
        self.fields, self.array = fields, array

    def u64(self, va):
        return self.fields.get(va)

    def u32(self, va):
        return self.fields.get(va)

    def read(self, va, size):
        return self.array if va == ARRAY else None


def _fields(**over):
    base = {"process_heap": HEAPS[0], "count": len(HEAPS), "maximum": 16, "array": ARRAY}
    base.update(over)
    return {PEB + W.PEB_PROCESS_HEAP: base["process_heap"],
            PEB + W.PEB_NUMBER_OF_HEAPS: base["count"],
            PEB + W.PEB_MAXIMUM_NUMBER_OF_HEAPS: base["maximum"],
            PEB + W.PEB_PROCESS_HEAPS: base["array"]}


RAW = struct.pack(f"<{len(HEAPS)}Q", *HEAPS)


def test_consistent_peb_heap_list_is_read():
    found = W.read_peb_heaps(_Reader(_fields(), RAW), PEB)
    assert found == W.PebHeaps(PEB, HEAPS[0], HEAPS)


@pytest.mark.parametrize("over", [
    {"process_heap": None}, {"count": None}, {"maximum": None}, {"array": None},
    {"count": 0}, {"count": 17, "maximum": 16}, {"maximum": W.MAX_PEB_HEAPS + 1, "count": 2},
    {"process_heap": 0x3000_0000},
])
def test_inconsistent_peb_heap_list_is_none(over):
    assert W.read_peb_heaps(_Reader(_fields(**over), RAW), PEB) is None


def test_unreadable_heap_array_is_none():
    assert W.read_peb_heaps(_Reader(_fields(), None), PEB) is None

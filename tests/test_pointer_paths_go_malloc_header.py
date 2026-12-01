"""A Go malloc header type-tags its object for value-rooted paths, synthetic.

Go objects of 512 B .. 32 KiB start with an 8-byte malloc header holding the object's
``*_type`` (a pointer into the binary's read-only data); the parsed heap reports the user
extent past it and the header as a non-followable ``"header"`` extent. wireguard-go's
``device.Keypair`` is such an object, its ``send`` AEAD data pointer at user ``+0x10``::

    slot: [hdr = app.rodata+0x40][..][itab][send ->key]   =>  [app+0x1040]@T+0x18 -> key+0x0

Only a header of the SAME allocation tags it: an unrelated header-state extent in front of
the object does not.
"""

from __future__ import annotations

import struct
from typing import Dict, List, Optional

from memdiver.core.module_relative import AlignmentVma
from memdiver.engine.pointer_alignment import STATE_HEADER, Member, ObjectExtent
from memdiver.engine.pointer_paths import value_rooted_paths_to_key

PAGE = 0x1000
KEY = bytes(range(0x40, 0x60))
APP = "/opt/app"
BASE, HEAP = 0x10000, 0x40_0000_0000
TYPE_TAG = PAGE + 0x40               # module-relative, in the r-- segment
SLOT, SLOT_SIZE, HEADER = HEAP + 0x400, 0x300, 8
KEY_VA = HEAP + 0x1000


class _Memory:
    def __init__(self, segments: Dict[int, bytearray]) -> None:
        self.segments = segments

    def read(self, va: int, n: int) -> Optional[bytes]:
        for start, data in self.segments.items():
            if start <= va and va + n <= start + len(data):
                return bytes(data[va - start:va - start + n])
        return None


class _GoObjects:
    """Like ``GoHeapObjects``: a slot's header word is a ``"header"`` extent of the slot."""

    size_slack = 0

    def __init__(self, slots: List[tuple]) -> None:
        self.slots = slots                         # (slot start, slot size, header length)

    def object_at(self, va: int) -> Optional[ObjectExtent]:
        for start, size, header in self.slots:
            if start <= va < start + size:
                if va < start + header:
                    return ObjectExtent(start, size, STATE_HEADER)
                return ObjectExtent(start + header, size - header, "in_use")
        return None


def _member(header: int = HEADER, tag_offset: int = TYPE_TAG) -> Member:
    heap = bytearray(2 * PAGE)

    def put(va: int, value: int) -> None:
        heap[va - HEAP:va - HEAP + 8] = struct.pack("<Q", value)
    put(SLOT, BASE + tag_offset)                   # the malloc header (or a first field)
    put(SLOT + header + 0x10, KEY_VA)              # Keypair.send's data pointer
    heap[KEY_VA - HEAP:KEY_VA - HEAP + len(KEY)] = KEY
    perms = {0: "r-x", PAGE: "r--", 2 * PAGE: "rw-"}
    vmas = [AlignmentVma(BASE + off, BASE + off + PAGE, APP, True, False, perm)
            for off, perm in perms.items()]
    vmas.append(AlignmentVma(HEAP, HEAP + len(heap), "", False, True, "rw-"))
    segments = {BASE + off: bytearray(PAGE) for off in perms}
    segments[HEAP] = heap
    objects = _GoObjects([(SLOT, SLOT_SIZE, header), (KEY_VA, 0x20, 0)])
    return Member(_Memory(segments), objects, vmas)


def _described(member: Member) -> List[str]:
    return [p.describe() for p in value_rooted_paths_to_key(member, KEY).paths]


def test_the_malloc_header_type_tags_its_object():
    assert _described(_member()) == ["[app+0x1040]@T+0x18 -> key+0x0"]


def test_without_a_header_the_first_field_tags_as_before():
    # header length 0: the same word is the object's first field, 0x10 before the pointer
    assert _described(_member(header=0)) == ["[app+0x1040]@T+0x10 -> key+0x0"]


def test_a_header_pointing_outside_read_only_data_is_no_tag():
    assert _described(_member(tag_offset=2 * PAGE + 0x40)) == []


def test_a_header_extent_of_another_allocation_does_not_tag():
    member = _member()
    # the word in front of the object belongs to a different (smaller) slot's header
    member.objects.slots[0] = (SLOT + HEADER, SLOT_SIZE - HEADER, 0)
    member.objects.slots.insert(0, (SLOT, HEADER, HEADER))
    assert _described(member) == []

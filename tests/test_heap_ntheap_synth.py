"""Byte-exact synthetic NT heap (``_HEAP``) builder for the ntheap tests.

:class:`NtHeapImage` lays out one 64-bit NT heap the way ntdll does (offsets of
the WINHEAP spec): the ``_HEAP`` header with its first segment embedded,
encoded ``_HEAP_ENTRY`` headers with a valid ``SmallTagIndex`` checksum,
uncommitted ranges (left uncaptured), the ``FreeLists`` ring, an optional LFH
front end (``_LFH_HEAP`` -> zone -> subsegments -> UserBlocks with encoded
offsets and a ``BusyBitmap``) and optional ``VirtualAllocdBlocks``. The image is
served through a real regioned raw dump, so the parser runs over a real
:class:`~memdiver.heap.memory.VaMemory` and the real signature scan.

No real dump, key or host name is involved; every VA and key is invented.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

import pytest

from memdiver.heap.allocators import ntheap_layouts as L
from memdiver.heap.memory import VaMemory
from memdiver.heap.platform import TargetPlatform
from memdiver.heap.registry import DetectContext
from tests.fixtures import synth_heap as sh

WINDOWS = TargetPlatform("windows", "arm64", 8, "little", "test")
NTDLL = "C:\\Windows\\System32\\ntdll.dll"
HEAP_VA = 0x1_2340_0000
FIRST_ENTRY_OFFSET = 0x300
#: Mask for entry bytes [8, 16): the 26200 form leaves bytes 14 and 15 zero.
MASK_26200 = bytes([0x5A, 0xC3, 0x91, 0x27, 0x6E, 0xB4, 0x00, 0x00])
MASK_FULL = bytes([0x5A, 0xC3, 0x91, 0x27, 0x6E, 0xB4, 0x3D, 0xE8])
LFH_KEY = 0x9E37_79B9
PROFILE_1903 = (0x198, 0x1A2)
#: ``UnusedBytes`` of a busy synthetic LFH block: requested size = stride - 0x10.
LFH_BUSY_UNUSED = 0x90
PROFILE_1507 = (0x170, 0x17A)


@dataclass
class _Extra:
    va: int
    buf: bytearray
    name: str


@dataclass
class NtHeapImage:
    """One synthetic NT heap; call the builders in address order, then :meth:`finish`."""

    va: int = HEAP_VA
    size: int = 0x10000
    mask: bytes = MASK_26200
    encoded: bool = True
    buf: bytearray = field(init=False)
    extras: List[_Extra] = field(default_factory=list)
    entries: List[Tuple[int, int, bool]] = field(default_factory=list)  # (va, size, busy)
    ucrs: List[Tuple[int, int]] = field(default_factory=list)
    large: List[int] = field(default_factory=list)
    subsegments: List[Dict[str, int]] = field(default_factory=list)
    block_headers: bool = True

    def __post_init__(self) -> None:
        self.buf = bytearray(self.size)
        self.cursor = self.va + FIRST_ENTRY_OFFSET
        self.prev_units = 0
        self._header()

    # -- raw writes -------------------------------------------------------------------

    def _locate(self, va: int, n: int) -> Tuple[bytearray, int]:
        if self.va <= va and va + n <= self.va + self.size:
            return self.buf, va - self.va
        for extra in self.extras:
            if extra.va <= va and va + n <= extra.va + len(extra.buf):
                return extra.buf, va - extra.va
        raise ValueError(f"{va:#x} is outside the synthetic image")

    def put(self, va: int, fmt: str, value: int) -> None:
        buf, off = self._locate(va, struct.calcsize(fmt))
        struct.pack_into(fmt, buf, off, value)

    def put_bytes(self, va: int, data: bytes) -> None:
        buf, off = self._locate(va, len(data))
        buf[off:off + len(data)] = data

    def get_bytes(self, va: int, n: int) -> bytes:
        buf, off = self._locate(va, n)
        return bytes(buf[off:off + n])

    def region(self, va: int, size: int, name: str) -> None:
        self.extras.append(_Extra(va, bytearray(size), name))

    def ring(self, head: int, nodes: Sequence[int]) -> None:
        ring = [head, *nodes]
        for i, node in enumerate(ring):
            self.put(node, "<Q", ring[(i + 1) % len(ring)])
            self.put(node + 8, "<Q", ring[i - 1])

    # -- the heap ---------------------------------------------------------------------

    def _header(self) -> None:
        v = self.va
        self.put(v + L.H_SEGMENT_SIGNATURE, "<I", L.SEGMENT_SIGNATURE)
        self.put(v + L.H_SIGNATURE, "<I", L.HEAP_SIGNATURE)
        self.put(v + L.H_HEAP, "<Q", v)
        self.put(v + L.H_BASE_ADDRESS, "<Q", v)
        self.put(v + L.H_FIRST_ENTRY, "<Q", v + FIRST_ENTRY_OFFSET)
        self.put(v + L.H_LAST_VALID_ENTRY, "<Q", v + self.size)
        self.put(v + L.H_FLAGS, "<I", 0x1002)
        self.put(v + L.H_ENCODE_FLAG_MASK, "<I", L.ENCODE_FLAG if self.encoded else 0)
        self.put_bytes(v + L.H_ENCODING + 8, self.mask)

    def header_bytes(self, size: int, flags: int, unused: int, prev_units: int) -> bytes:
        units = size // L.GRANULARITY
        tag = (units & 0xFF) ^ (units >> 8) ^ flags
        plain = struct.pack("<HBBHBB", units, flags, tag, prev_units, 0, unused)
        return bytes(a ^ b for a, b in zip(plain, self.mask)) if self.encoded else plain

    def entry(self, size: int, busy: bool = True, flags: int = 0, unused: int = 0,
              fill: int = 0x41) -> int:
        va, all_flags = self.cursor, flags | (L.ENTRY_BUSY if busy else 0)
        self.put_bytes(va + 8, self.header_bytes(size, all_flags, unused, self.prev_units))
        self.put_bytes(va + 0x10, bytes([fill]) * (size - 0x10))
        self.entries.append((va, size, busy))
        self.cursor, self.prev_units = va + size, size // L.GRANULARITY
        return va

    def ucr(self, size: int) -> None:
        self.ucrs.append((self.cursor, size))
        self.cursor += size
        self.prev_units = 0

    def corrupt_checksum(self, index: int) -> None:
        va = self.entries[index][0]
        self.put(va + 0xB, "<B", self.get_bytes(va + 0xB, 1)[0] ^ 0x5A)

    # -- LFH ------------------------------------------------------------------------------

    def lfh(self, subs: Sequence[Tuple[int, int, Sequence[int]]], *, key: int = LFH_KEY,
            plain: bool = False, profile: Tuple[int, int] = PROFILE_1903,
            lfh_va: int = HEAP_VA + 0x20_0000, back_pointer: Optional[int] = None,
            host_slack: int = 0, block_headers: bool = True) -> None:
        """Front end with one zone of *subs* = ``(stride, count, busy indices)``.

        The layout is the Win10 19045 x64 one: ``FirstAllocationOffset`` =
        align16(0x38 + bitmap bytes), and (with *block_headers*) every block's
        ``_HEAP_ENTRY`` carries the encoded ``SubSegmentCode`` and ``UnusedBytes``
        (``0x80`` free, ``0x80 | 0x10`` busy).
        """
        self.block_headers = block_headers
        zone = lfh_va + 0x1000
        self.region(lfh_va, 0x2000, "lfh")
        self.put(self.va + profile[0], "<Q", lfh_va)
        self.put(self.va + profile[1], "<B", L.FRONTEND_LFH)
        self.put(lfh_va + L.LFH_HEAP, "<Q", self.va if back_pointer is None else back_pointer)
        self.ring(lfh_va + L.LFH_SUBSEGMENT_ZONES, [zone])
        self.put(zone + L.ZONE_NEXT_INDEX, "<I", len(subs))
        for i, (stride, count, busy) in enumerate(subs):
            self._subsegment(zone + 0x20 + i * L.SUBSEGMENT_SIZE, lfh_va, stride, count,
                             busy, key, plain, host_slack)

    def _subsegment(self, sub: int, lfh_va: int, stride: int, count: int,
                    busy: Sequence[int], key: int, plain: bool, slack: int) -> None:
        fao = -(-(L.UD_BITMAP_DATA + -(-count // 64) * 8 + L.FAO_BITMAP_PAD) // 16) * 16
        host = self.entry(0x10 + fao + count * stride + slack, flags=L.ENTRY_VIRTUAL_ALLOC,
                          fill=0)
        user = host + 0x10
        offsets = (stride << 16) | fao
        if not plain:
            offsets ^= (user ^ lfh_va ^ key) & 0xFFFF_FFFF
        self.put(sub + L.SUB_USER_BLOCKS, "<Q", user)
        self.put(sub + L.SUB_BLOCK_SIZE, "<H", stride // 16)
        self.put(sub + L.SUB_BLOCK_COUNT, "<H", count)
        self.put(user + L.UD_SUBSEGMENT, "<Q", sub)
        self.put(user + L.UD_SIGNATURE, "<I", L.USERDATA_SIGNATURE)
        self.put(user + L.UD_ENCODED_OFFSETS, "<I", offsets)
        self.put(user + L.UD_BITMAP_SIZE, "<Q", count)
        self.put(user + L.UD_BITMAP_BUFFER, "<Q", user + L.UD_BITMAP_DATA)
        bitmap = bytearray(-(-count // 64) * 8)
        for index in busy:
            bitmap[index // 8] |= 1 << (index % 8)
        self.put_bytes(user + L.UD_BITMAP_DATA, bytes(bitmap))
        if self.block_headers:
            self._block_headers(user, fao, stride, count, busy, key)
        self.subsegments.append({"va": sub, "user": user, "fao": fao, "stride": stride,
                                 "count": count, "host": host})

    def _block_headers(self, user: int, fao: int, stride: int, count: int,
                       busy: Sequence[int], key: int) -> None:
        for index in range(count):
            entry = user + fao + index * stride
            code = L.lfh_header_code(key, self.va, entry, user)
            unused = LFH_BUSY_UNUSED if index in busy else L.LFH_UNUSED_FLAG
            self.put(entry + L.LFH_HDR_CODE, "<I", code)
            self.put(entry + L.LFH_HDR_UNUSED, "<B", unused)

    # -- large blocks ----------------------------------------------------------------------

    def large_block(self, commit: int, va: Optional[int] = None) -> int:
        va = va if va is not None else self.va + 0x40_0000 + len(self.large) * 0x10_0000
        self.region(va, commit, "large")
        self.put(va + L.VALLOC_COMMIT_SIZE, "<Q", commit)
        self.put(va + L.VALLOC_RESERVE_SIZE, "<Q", commit + 0x1000)
        flags = L.ENTRY_BUSY | L.ENTRY_VIRTUAL_ALLOC
        self.put_bytes(va + L.VALLOC_BUSY_BLOCK + 8, self.header_bytes(0x200, flags, 0, 0))
        self.large.append(va)
        return va

    # -- finish -----------------------------------------------------------------------------

    def finish(self, *, fill_free: bool = True) -> "NtHeapImage":
        end = self.va + self.size
        if fill_free and self.cursor < end:
            self.entry(end - self.cursor, busy=False, fill=0)
        self.ring(self.va + L.H_SEGMENT_LIST, [self.va + L.H_SEGMENT_LIST_ENTRY])
        self._ucr_descriptors()
        free = [va + L.FREE_ENTRY_LIST for va, _size, busy in self.entries if not busy]
        self.ring(self.va + L.H_FREE_LISTS, free)
        self.ring(self.va + L.H_VIRTUAL_ALLOCD_BLOCKS, self.large)
        return self

    def _ucr_descriptors(self) -> None:
        nodes = []
        if self.ucrs:
            table = self.va + 0x10_0000
            self.region(table, 0x1000, "ucr-descriptors")
            for i, (address, size) in enumerate(self.ucrs):
                desc = table + i * 0x30
                self.put(desc + L.UCR_ADDRESS, "<Q", address)
                self.put(desc + L.UCR_SIZE, "<Q", size)
                nodes.append(desc + L.UCR_SEGMENT_ENTRY)
        self.ring(self.va + L.H_UCR_SEGMENT_LIST, nodes)

    def synth(self) -> sh.SynthHeap:
        """The image as regions; every UCR is left out (uncommitted = not captured)."""
        regions, data = [], b""
        start = self.va
        for address, size in sorted(self.ucrs) + [(self.va + self.size, 0)]:
            if address > start:
                regions.append((start, address - start, "nt-heap"))
                data += bytes(self.buf[start - self.va:address - self.va])
            start = address + size
        for extra in sorted(self.extras, key=lambda e: e.va):
            regions.append((extra.va, len(extra.buf), extra.name))
            data += bytes(extra.buf)
        return sh.SynthHeap(data=data, base_va=self.va, allocator="ntheap", pointer_size=8,
                            regions=regions, chunks=[])


@pytest.fixture
def open_image(tmp_path):
    """``open_image(*images, platform=, modules=) -> DetectContext`` over a regioned raw dump."""
    opened = []

    def _open(*heaps: sh.SynthHeap, platform: TargetPlatform = WINDOWS,
              modules: Sequence[str] = (NTDLL,)) -> DetectContext:
        path = sh.as_regioned_raw(tmp_path / f"img{len(opened)}", heaps)
        source = sh.open_regioned(path)
        opened.append(source)
        ctx = DetectContext(source, platform=platform, modules=list(modules))
        ctx.__dict__["memory"] = VaMemory(source, platform)
        return ctx

    yield _open
    for source in opened:
        source.close()


# -- the builder's own invariants -------------------------------------------------------


def test_builder_entries_tile_the_committed_segment():
    image = NtHeapImage()
    image.entry(0x40)
    image.ucr(0x2000)
    image.entry(0x100, busy=False)
    image.finish()
    committed = sum(size for _va, size, _busy in image.entries)
    assert committed == image.size - FIRST_ENTRY_OFFSET - 0x2000


def test_builder_header_checksum_holds_after_decoding():
    image = NtHeapImage(mask=MASK_FULL)
    raw = image.header_bytes(0x120, L.ENTRY_BUSY, 7, 3)
    plain = bytes(a ^ b for a, b in zip(raw, MASK_FULL))
    assert plain[0] ^ plain[1] ^ plain[2] == plain[3]
    assert raw[6:] != plain[6:]  # the full mask encodes the last two bytes too

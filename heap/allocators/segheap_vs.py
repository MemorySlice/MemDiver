"""Segment heap VS (variable size) subsegments and their encoded chunk headers.

``_HEAP_VS_SUBSEGMENT`` sits at the start of a ``0x0f`` page range:
``Size`` (u16, 16-byte units) at +0x20 and ``Signature:15`` at +0x24 with
``(Signature & 0x7fff) ^ Size == 0x2BED``. Chunks fill
``[sub + 0x30, sub + 0x30 + Size * 16)`` exactly.

A ``_HEAP_VS_CHUNK_HEADER`` (0x10) is encoded: ``u64@chunk ^ chunk ^ HeapKey``
gives ``MemoryCost`` (bits 0-15), ``UnsafeSize`` (16-31, 16-byte units incl. the
header), ``UnsafePrevSize`` (32-47), ``Allocated`` (48-55, 0/1) and zero top
bits. For a busy chunk the low byte of the u32 at +8 decodes to the chunk's
page offset in the subsegment, and bit 8 announces a
``_HEAP_VS_UNUSED_BYTES_INFO`` u16 at the chunk end. Every header is checked
(allocated in {0, 1}, top byte 0, size > 0, prev size == the previous chunk's
size, chunk inside the area); the walk stops at the first failure and the
subsegment is then reported partial -- never resynchronised by guessing.
Verified on 26200 data: 4062/4062 chunks, 110/110 subsegments walked to the end.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional

from memdiver.heap.allocators import segheap_layouts as L
from memdiver.heap.allocators.winheap_common import FieldReader, WinReader

_UNUSED_PRESENT_BIT = 1 << 8
#: Maximum number of chunks to walk in one subsegment.
MAX_VS_CHUNKS = 1 << 16


@dataclass(frozen=True)
class VsHeader:
    """A decoded VS chunk header."""

    memory_cost: int
    size16: int
    prev16: int
    allocated: int
    top: int

    @property
    def size(self) -> int:
        return self.size16 * 16


@dataclass(frozen=True)
class VsChunk:
    """One walked VS chunk."""

    va: int
    size: int
    allocated: bool
    unused_bytes: int
    page_offset_ok: Optional[bool]


@dataclass
class VsSubsegment:
    """Store decoded VS chunks and any reason the walk stopped early."""

    va: int
    area_end: int
    chunks: List[VsChunk] = field(default_factory=list)
    complete: bool = False
    stop_reason: Optional[str] = None


def decode_vs_header(raw: int, chunk: int, heap_key: int) -> VsHeader:
    plain = raw ^ chunk ^ heap_key
    return VsHeader(plain & 0xFFFF, (plain >> 16) & 0xFFFF, (plain >> 32) & 0xFFFF,
                    (plain >> 48) & 0xFF, plain >> 56)


def header_plausible(header: VsHeader, prev16: Optional[int], chunk: int, end: int) -> bool:
    """Check header flags, size, predecessor size when known, and the range end."""
    return (header.size16 > 0 and header.allocated in (0, 1) and header.top == 0
            and (prev16 is None or header.prev16 == prev16)
            and chunk + header.size <= end)


def vs_area(reader: WinReader, sub: int) -> Optional[int]:
    """End of the chunk area of the VS subsegment at *sub*, or ``None`` if invalid."""
    size16 = reader.u16(sub + L.VS_SUBSEGMENT_SIZE16)
    signature = reader.u16(sub + L.VS_SUBSEGMENT_SIGNATURE)
    if size16 is None or signature is None:
        return None
    if (signature & 0x7FFF) ^ size16 != L.VS_SUBSEGMENT_SIGNATURE_XOR:
        return None
    return sub + L.VS_SUBSEGMENT_HEADER + size16 * 16


def first_header_decodes(reader: WinReader, sub: int, heap_key: int) -> Optional[bool]:
    """Check the first decoded header. Return ``None`` if the check cannot run."""
    end = vs_area(reader, sub)
    chunk = sub + L.VS_SUBSEGMENT_HEADER
    raw = reader.u64(chunk)
    if end is None or raw is None:
        return None
    return header_plausible(decode_vs_header(raw, chunk, heap_key), None, chunk, end)


def walk_vs_subsegment(reader: WinReader, sub: int, heap_key: int) -> Optional[VsSubsegment]:
    """Walk valid VS chunks until a read, validation, or budget limit stops the walk.

    Return ``None`` if the subsegment header is unreadable or invalid.
    """
    end = vs_area(reader, sub)
    if end is None:
        return None
    result = VsSubsegment(sub, end)
    area = reader.window(sub, end - sub)  # every header and tail lies in [sub, end)
    chunk, prev16 = sub + L.VS_SUBSEGMENT_HEADER, None
    while chunk < end and len(result.chunks) < MAX_VS_CHUNKS:
        raw, acb = area.u64(chunk), area.u32(chunk + 8)
        if raw is None or acb is None:
            result.stop_reason = "chunk header not captured"
            return result
        header = decode_vs_header(raw, chunk, heap_key)
        if not header_plausible(header, prev16, chunk, end):
            result.stop_reason = "chunk header failed its self-checks"
            return result
        result.chunks.append(_chunk(area, sub, chunk, header, acb, heap_key))
        prev16, chunk = header.size16, chunk + header.size
    result.complete = chunk == end
    if not result.complete:
        result.stop_reason = "chunk budget exhausted"
    return result


def _chunk(reader: FieldReader, sub: int, chunk: int, header: VsHeader, acb: int,
           heap_key: int) -> VsChunk:
    if not header.allocated:
        return VsChunk(chunk, header.size, False, 0, None)
    page_ok = ((acb ^ chunk ^ heap_key) & 0xFF) == (((chunk - sub) >> 12) & 0xFF)
    return VsChunk(chunk, header.size, True, _unused_bytes(reader, chunk, header.size, acb),
                   page_ok)


def _unused_bytes(reader: FieldReader, chunk: int, size: int, acb: int) -> int:
    """``UnusedBytes`` of a busy chunk (bit 8 of the +8 word is stored plain)."""
    if not acb & _UNUSED_PRESENT_BIT:
        return 0
    tail = reader.u16(chunk + size - 2)
    if tail is None:
        return 0
    unused = 1 if tail & 0x8000 else tail & 0x1FFF
    return min(unused, max(size - L.VS_CHUNK_HEADER, 0))


__all__ = [
    "MAX_VS_CHUNKS", "VsChunk", "VsHeader", "VsSubsegment", "decode_vs_header",
    "first_header_decodes", "header_plausible", "vs_area", "walk_vs_subsegment",
]

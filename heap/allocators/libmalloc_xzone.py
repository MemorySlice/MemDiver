"""Offline reader for the normal Tiny xzone layout observed on macOS 26 arm64."""

from struct import Struct

from memdiver.heap.memory import VaMemory
from memdiver.heap.model import ChunkState, HeapChunk, HeapRegion
from memdiver.heap.registry import DetectContext, ParseOptions

_SLICE_SIZE = 16 * 1024
_SEGMENT_SIZE = 4 * 1024 * 1024
_SLICE_COUNT = _SEGMENT_SIZE // _SLICE_SIZE
_TABLE_ENTRIES = 16384
_TABLE = Struct(f"<{_TABLE_ENTRIES}I")
_NORMAL_ENTRY = 1 << 31
_ZONE_VERSION = 16
_ZONE_ENTRY_SIZE = 96
_SEGMENT_HEADER = Struct("<QIIIB19xQ8x")
_SLICE_ENTRY_SIZE = 56
_TINY = 2
_FREE_NULL = 0x400
_THREAD_CACHE = 63
_U64 = Struct("<Q")
_U32 = Struct("<I")
_U16 = Struct("<H")


def _u64(data: bytes, offset: int) -> int:
    return _U64.unpack_from(data, offset)[0]


def decode_xzones(
    mem: VaMemory, ctx: DetectContext, options: ParseOptions, budget: int,
    excluded_bases: set[int],
) -> tuple[list[HeapRegion], list[HeapChunk], bool]:
    """Validate the main zone and its direct segment table before decoding Tiny slabs."""
    if (ctx.platform.os, ctx.platform.arch, ctx.platform.endianness) != ("macos", "arm64", "little"):
        return [], [], False
    mappings = {
        mapping.va: mapping for mapping in ctx.regions
        if mapping.captured and "w" in mapping.perms and not mapping.module_path
    }
    bodies = {
        va: mapping for va, mapping in mappings.items()
        if va % _SEGMENT_SIZE == 0 and va // _SEGMENT_SIZE < _TABLE_ENTRIES
        and va not in excluded_bases
        and mapping.size == _SEGMENT_SIZE and options.selects(mapping)
    }
    if not bodies:
        return [], [], False
    executable = [mapping for mapping in ctx.regions if "x" in mapping.perms]
    for base, mapping in mappings.items():
        if base % _SLICE_SIZE or mapping.size < _TABLE.size:
            continue
        header = mem.read(base, 0x218)
        if not header or _U32.unpack_from(header, 0x68)[0] != _ZONE_VERSION:
            continue
        if _U16.unpack_from(header, 0xD0)[0] != 1 or _u64(header, 0xF8):
            continue
        if any(
            not any(r.va <= _u64(header, offset) < r.end for r in executable)
            for offset in (0x10, 0x18, 0x20)
        ):
            continue
        zone_end = base + _u64(header, 0x188)
        zones, table_va = _u64(header, 0xD8), _u64(header, 0x200)
        count = header[0xD2]
        if not (
            base + len(header) <= zones < zones + count * _ZONE_ENTRY_SIZE <= table_va
            and table_va % _SLICE_SIZE == 0
            and table_va + _TABLE.size <= zone_end <= mapping.end
        ):
            continue
        table = mem.read(table_va, _TABLE.size)
        zone_data = mem.read(zones, count * _ZONE_ENTRY_SIZE)
        if table is None or zone_data is None:
            continue
        entries = _TABLE.unpack(table)
        regions, blocks = [], []
        for body, region in bodies.items():
            entry = entries[body // _SEGMENT_SIZE]
            if not entry & _NORMAL_ENTRY:
                continue
            metadata = (entry & (_NORMAL_ENTRY - 1)) * _SLICE_SIZE
            decoded = _decode_segment(mem, metadata, body, base, zone_end, zone_data,
                                      budget - len(blocks))
            if decoded is None:
                continue
            chunks, truncated = decoded
            regions.append(HeapRegion(body, _SEGMENT_SIZE, region.name or "xzone segment", "xzone"))
            blocks.extend(chunks)
            if truncated:
                return regions, blocks, True
        if regions:
            return regions, blocks, False
    return [], [], False


def _decode_segment(
    mem: VaMemory, metadata: int, body: int, zone: int, zone_end: int,
    zones: bytes, budget: int,
) -> tuple[list[HeapChunk], bool] | None:
    data = mem.read(metadata, _SEGMENT_HEADER.size + _SLICE_COUNT * _SLICE_ENTRY_SIZE)
    if data is None:
        return None
    group, used, count, entries, kind, body_pointer = _SEGMENT_HEADER.unpack_from(data)
    if not (
        zone <= group < zone_end and kind == 0 and 0 < used <= _SLICE_COUNT
        and count == entries == _SLICE_COUNT and body_pointer == body
    ):
        return None
    blocks = []
    for index in range(_SLICE_COUNT):
        offset = _SEGMENT_HEADER.size + index * _SLICE_ENTRY_SIZE
        bits, zone_index = data[offset + 32:offset + 34]
        if bits & 0xF != _TINY or _U16.unpack_from(data, offset + 34)[0] != 1:
            continue
        zone_offset = zone_index * _ZONE_ENTRY_SIZE
        if not 0 < zone_offset < len(zones):
            continue
        size = _u64(zones, zone_offset + 48)
        capacity = _U32.unpack_from(zones, zone_offset + 68)[0]
        if not (
            16 <= size <= 4096 and size % 16 == 0 and capacity == _SLICE_SIZE // size
            and zones[zone_offset + 80] == zone_index
            and _U16.unpack_from(zones, zone_offset + 82)[0] == 1
        ):
            continue
        atomic = _u64(data, offset)
        head, free_count, installed = atomic & 0x7FF, (atomic >> 11) & 0x7FF, (atomic >> 22) & 0x3F
        # A null freelist means every free slot is above the bump cursor.
        # A thread-installed slab may have additional free slots in its cache.
        if head != _FREE_NULL or free_count > capacity or installed == _THREAD_CACHE:
            continue
        for slot in range(capacity - free_count):
            if len(blocks) >= budget:
                return blocks, True
            address = body + index * _SLICE_SIZE + slot * size
            blocks.append(HeapChunk(
                va=address, size=size, header_len=0, user_va=address, user_len=size,
                state=ChunkState.IN_USE,
                extra={"source": "apple_xzone", "region_va": body, "zone_index": zone_index},
                confidence=0.98,
            ))
    return blocks, False

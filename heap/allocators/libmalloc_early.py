"""Decode Apple's 64-bit, 4 MiB early malloc arena used by xzone."""

from struct import Struct

from memdiver.heap.memory import VaMemory
from memdiver.heap.model import ChunkState, HeapChunk
from memdiver.heap.platform import MappedRegion

# Apple libmalloc src/early_malloc.c. The 16 KiB page maximum rounds the
# payload to the last 252 pages of the arena on this layout.
ARENA_SIZE = 4 * 1024 * 1024
PAYLOAD_OFFSET = 64 * 1024
_QUANTUM = 16
_MAX_QUANTA = (ARENA_SIZE - PAYLOAD_OFFSET) // _QUANTUM
_MAX_LIVE_QUANTA = 16 * 1024 // _QUANTUM
_SIZE_MASK = ARENA_SIZE // _QUANTUM - 1
_HEADER = Struct("<IIQQQ")
_SENTINEL = Struct("<QQ")
_SENTINEL_OFFSET = 208
_BITMAP_OFFSET = _SENTINEL_OFFSET + _SENTINEL.size
_PAIR = Struct("<QQ")


def decode_early_arena(
    mem: VaMemory, region: MappedRegion, budget: int,
) -> tuple[list[HeapChunk], bool] | None:
    """Return blocks only if the size, state, and accounting metadata agree."""
    if (
        region.size != ARENA_SIZE or region.va % 4096 or not region.captured
        or region.module_path or "w" not in region.perms
    ):
        return None

    header = mem.read(region.va, _BITMAP_OFFSET)
    if header is None:
        return None
    _, live_quanta, bump, high_water, live_count = _HEADER.unpack_from(header)
    if (
        not 0 < live_count <= live_quanta <= bump <= high_water < _MAX_QUANTA
        or _SENTINEL.unpack_from(header, _SENTINEL_OFFSET) != (0, 1 << 63)
    ):
        return None

    bitmap = mem.read(region.va + _BITMAP_OFFSET, (bump // 64 + 1) * _PAIR.size)
    if bitmap is None:
        return None
    starts = []
    states = []
    for word_index, (bounds, state) in enumerate(_PAIR.iter_unpack(bitmap)):
        states.append(state)
        while bounds:
            bit = (bounds & -bounds).bit_length() - 1
            index = word_index * 64 + bit
            if index > bump:
                return None
            starts.append(index)
            bounds &= bounds - 1
    if len(starts) < 2 or starts[0] != 0 or starts[-1] != bump:
        return None

    blocks = []
    counted_live = counted_quanta = 0
    for start, end in zip(starts, starts[1:]):
        units = end - start
        last = end - 1
        allocated = _state_bits(states, start, 1)
        if allocated != _state_bits(states, last, 1):
            return None
        if units >= 64 and (
            _state_bits(states, start + 1, _SIZE_MASK) != units - 1
            or _state_bits(states, last - _SIZE_MASK.bit_length(), _SIZE_MASK) != units - 1
        ):
            return None
        if allocated:
            if units > _MAX_LIVE_QUANTA:
                return None
            counted_live += 1
            counted_quanta += units
        if len(blocks) < budget:
            va = region.va + PAYLOAD_OFFSET + start * _QUANTUM
            size = units * _QUANTUM
            blocks.append(HeapChunk(
                va=va, size=size, header_len=0, user_va=va, user_len=size,
                state=ChunkState.IN_USE if allocated else ChunkState.FREE,
                extra={"source": "apple_early_malloc", "region_va": region.va},
                confidence=0.98,
            ))

    if (counted_live, counted_quanta) != (live_count, live_quanta):
        return None
    return blocks, len(starts) - 1 > budget


def _state_bits(words: list[int], start: int, mask: int) -> int:
    word, shift = divmod(start, 64)
    value = words[word] >> shift
    if shift + mask.bit_length() > 64:
        value |= words[word + 1] << (64 - shift)
    return value & mask

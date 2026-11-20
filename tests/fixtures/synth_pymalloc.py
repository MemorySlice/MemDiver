"""Synthetic CPython (pymalloc) process memory, byte by byte.

A "binary" stretch holds type objects (``type`` -- its own type --, ``bytes``, ``int``,
``tuple``, a heap class with managed dict/weakref, and one whose ``ob_type`` points at
zeros) and their ``tp_name`` strings; an arena stretch holds pools laid out exactly as
``Objects/obmalloc.c`` leaves them: the 48-byte header, carved blocks, a free list whose
links overwrite each freed block's first word, and a virgin tail.

Shared by ``tests/test_vol3plugins_secrets_cpython_heap.py`` (the layout core) and
``tests/test_heap_cpython.py`` (the MemDiver allocator).
"""

from __future__ import annotations

import struct
from typing import Dict, List, Optional, Sequence, Tuple

from memdiver.vol3plugins.linux.secrets import cpython_heap as ch
from tests.fixtures.synth_heap import SynthHeap

BIN = 0x5555_5555_0000
BIN_SIZE = 0x2000
NAMES = BIN + 0x1000
ARENA16 = 0x7F00_0010_0000
ARENA4 = 0x7F00_0020_0000
#: Bytes of the synthetic arena stretch (four pools: excess, A, B, never used).
ARENA_POOLS = 4

TYPE_T, BYTES_T, INT_T, TUPLE_T, MANAGED_T, BAD_T = (BIN + 0x100 * i for i in range(6))
_GC, _READY, _SUB = ch.TPFLAGS_HAVE_GC, ch.TPFLAGS_READY, ch.TPFLAGS_TYPE_SUBCLASS
_MANAGED = ch.TPFLAGS_MANAGED_DICT | ch.TPFLAGS_MANAGED_WEAKREF

SECRET32 = bytes(range(0x40, 0x60))
SECRET33 = bytes(range(0x80, 0xA1))
BIG = (1 << 255) + 12345
L312 = ch.layout_for((3, 12))
L39 = ch.layout_for((3, 9))

#: Pool A: 80-byte blocks (szidx 4) -- 0 live bytes(32), 1 freed bytes(33),
#: 2 live int, 3 freed int, 4 freed (never typed), 5 live untyped; free list 3 -> 1 -> 4.
POOL_A_FREE = (3, 1, 4)
POOL_A_CARVED = 6
#: Pool B: 64-byte blocks (szidx 3) -- 0 GC tuple, 1 managed-dict instance.
POOL_B_CARVED = 2


def type_object(meta: int, name_ptr: int, basic: int, item: int, flags: int) -> bytes:
    data = bytearray(ch.PYTYPE_READ_SIZE)
    struct.pack_into("<QQqQqq", data, 0, 1, meta, 0, name_ptr, basic, item)
    struct.pack_into("<Q", data, ch.PYTYPE_FLAGS_OFFSET, flags)
    return bytes(data)


def binary() -> bytes:
    """Type objects at TYPE_T.. and their tp_name strings at NAMES."""
    data = bytearray(BIN_SIZE)
    specs = [(TYPE_T, TYPE_T, "type", 920, 40, _READY | _SUB | _GC),
             (BYTES_T, TYPE_T, "bytes", 33, 1, _READY),
             (INT_T, TYPE_T, "int", 24, 4, _READY),
             (TUPLE_T, TYPE_T, "tuple", 24, 8, _READY | _GC),
             (MANAGED_T, TYPE_T, "Transport", 16, 0, _READY | _GC | _MANAGED),
             (BAD_T, BIN + 0x700, "bogus", 16, 0, _READY)]
    for i, (va, meta, name, basic, item, flags) in enumerate(specs):
        name_va = NAMES + 0x40 * i
        data[va - BIN:va - BIN + ch.PYTYPE_READ_SIZE] = type_object(meta, name_va, basic,
                                                                    item, flags)
        data[name_va - BIN:name_va - BIN + len(name) + 1] = name.encode() + b"\x00"
    return bytes(data)


def bytes_object(payload: bytes, refcnt: int = 1) -> bytes:
    return struct.pack("<QQqq", refcnt, BYTES_T, len(payload), -1) + payload + b"\x00"


def int_object(value: int, layout: ch.PyLayout, refcnt: int = 1) -> bytes:
    digits = ch.int_to_digits(value)
    ndigits = len(digits) // 4 if value else 0
    if layout.long_layout == ch.LONG_LAYOUT_LV_TAG:
        sign = 1 if value == 0 else (2 if value < 0 else 0)
        size_word = struct.pack("<Q", ndigits << 3 | sign)
    else:
        size_word = struct.pack("<q", -ndigits if value < 0 else ndigits)
    return struct.pack("<QQ", refcnt, INT_T) + size_word + digits


def tuple_object(item_ptr: int) -> bytes:
    return struct.pack("<QQ", 0, 0) + struct.pack("<QQqQ", 2, TUPLE_T, 1, item_ptr)


def managed_object() -> bytes:
    return struct.pack("<QQ", 0, 0) + struct.pack("<QQ", 0, 0) + struct.pack("<QQ", 3, MANAGED_T)


def pool_bytes(va: int, szidx: int, pool_size: int, arenaindex: int,
               blocks: Dict[int, bytes], free: Sequence[int] = (),
               carved: Optional[int] = None, nextpool: int = 0, prevpool: int = 0,
               count: Optional[int] = None) -> bytes:
    """A pool: *blocks* ``{index: content}``, free list *free* (walk order), *carved* blocks."""
    size = (szidx + 1) * 16
    carved = carved if carved is not None else max(list(blocks) + list(free) + [1]) + 1
    data = bytearray(pool_size)
    for index, content in blocks.items():
        offset = 48 + index * size
        data[offset:offset + len(content)] = content
    chain: List[Optional[int]] = list(free) + [None]
    for here, nxt in zip(chain, chain[1:]):
        assert here is not None
        struct.pack_into("<Q", data, 48 + here * size,
                         0 if nxt is None else va + 48 + nxt * size)
    freeblock = va + 48 + free[0] * size if free else 0
    live = carved - len(free) if count is None else count
    struct.pack_into("<IIQQQIIII", data, 0, live, 0, freeblock, nextpool, prevpool, arenaindex,
                     szidx, 48 + carved * size, pool_size - size)
    return bytes(data)


def pool_vas(base: int, pool_size: int) -> Tuple[int, int]:
    """VAs of pools A and B in the arena stretch at *base*."""
    return base + pool_size, base + 2 * pool_size


def arena(base: int, pool_size: int, layout: ch.PyLayout, with_managed: bool = True) -> bytes:
    """Two pools: A (80-byte blocks: bytes, ints, free list) and B (64-byte: GC objects)."""
    pool_a, pool_b = pool_vas(base, pool_size)
    blocks_a = {0: bytes_object(SECRET32), 1: bytes_object(SECRET33, refcnt=0),
                2: int_object(BIG, layout), 3: int_object(-BIG, layout, refcnt=0)}
    data = bytearray(ARENA_POOLS * pool_size)
    data[pool_size:2 * pool_size] = pool_bytes(pool_a, 4, pool_size, 7, blocks_a,
                                               free=POOL_A_FREE, carved=POOL_A_CARVED)
    blocks_b = {0: tuple_object(pool_a + 48)}
    if with_managed:
        blocks_b[1] = managed_object()
    data[2 * pool_size:3 * pool_size] = pool_bytes(pool_b, 3, pool_size, 7, blocks_b,
                                                   carved=POOL_B_CARVED, nextpool=pool_a,
                                                   prevpool=pool_a)
    return bytes(data)


def segments(pool_size: int = 16384, layout: ch.PyLayout = L312,
             with_managed: bool = True) -> List[Tuple[int, bytes]]:
    base = ARENA16 if pool_size == 16384 else ARENA4
    return [(BIN, binary()), (base, arena(base, pool_size, layout, with_managed))]


def python_process(pool_size: int = 16384, layout: ch.PyLayout = L312) -> List[SynthHeap]:
    """The type stretch and the arena stretch as :class:`SynthHeap` regions (anonymous rw-)."""
    base = ARENA16 if pool_size == 16384 else ARENA4
    data = arena(base, pool_size, layout)
    return [SynthHeap(binary(), BIN, "cpython", 8, [(BIN, BIN_SIZE, "")], []),
            SynthHeap(data, base, "cpython", 8, [(base, len(data), "")], [])]


#: ``(va, size, path)`` of a zero-filled interpreter image (version from its file name).
PYTHON_MODULE = (0x40_0000, 0x2000, "/usr/bin/python3.12")

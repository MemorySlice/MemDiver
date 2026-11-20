"""Known-answer tests for vol3plugins/linux/secrets/cpython_heap.py (pymalloc + object layout).

Every fixture is a synthetic process image built byte by byte in
``tests/fixtures/synth_pymalloc.py``: a "binary" stretch
holding type objects and their names, and an arena stretch holding pools laid out exactly as
``Objects/obmalloc.c`` leaves them (header, carved blocks, a free list whose links overwrite
each freed block's first word, a virgin tail). Both pool/arena configurations (16 KiB / 1 MiB
and 4 KiB / 256 KiB) and both ``int`` layouts (``ob_size`` before 3.12, ``lv_tag`` after)
are covered.
"""

import struct

import pytest

from memdiver.vol3plugins.linux.secrets import cpython_heap as ch
from tests.fixtures.synth_pymalloc import (ARENA16, BAD_T, BIG, BYTES_T, INT_T, L39, L312,
                                           NAMES, SECRET32, SECRET33, TUPLE_T, TYPE_T,
                                           bytes_object, int_object, pool_bytes, segments)


def _heap(pool_size=16384, version=(3, 12), with_managed=True):
    stretches = segments(pool_size, ch.layout_for(version), with_managed)
    return ch.scan_pymalloc(stretches, version), ch.TypeResolver(ch.SegmentReader(stretches))


# --------------------------------------------------------------------------- version table


def test_layout_table_covers_38_to_313_with_both_size_configs():
    assert sorted(ch.PY_LAYOUTS) == [(3, m) for m in range(8, 14)]
    assert (L39.arena_size, L39.pool_size, L39.long_layout) == (256 << 10, 4096, "ob_size")
    assert (L312.arena_size, L312.pool_size, L312.long_layout) == (1 << 20, 16384, "lv_tag")
    assert ch.layout_for((3, 10)).pool_size == 16384
    assert ch.layout_for((3, 11)).long_layout == "ob_size"
    assert L312.immortal_refcnt == 0x3FFFFFFF and L39.immortal_refcnt is None
    assert ch.layout_for((3, 11)).managed_preheader and not ch.layout_for((3, 10)).managed_preheader


def test_layout_for_unknown_versions():
    assert ch.layout_for(None) == ch.PY_LAYOUTS[ch.PY_DEFAULT_VERSION]
    assert ch.layout_for((3, 14)) == ch.PY_LAYOUTS[(3, 13)]
    assert ch.layout_for((2, 7)) == ch.PY_LAYOUTS[ch.PY_DEFAULT_VERSION]
    assert ch.layout_for((3, 12, 3)) == L312


def test_size_classes_and_overhead():
    assert ch.PYMALLOC_NB_SMALL_SIZE_CLASSES == 32
    header = ch.PoolHeader(ARENA16, 0, 0, 0, 0, 0, 31, 48 + 1024, 16384 - 512)
    assert (header.block_size, header.pool_size, header.total_blocks) == (512, 16384, 31)


# --------------------------------------------------------------------------- pool headers


def _valid_header(**changes):
    fields = dict(va=ARENA16 + 0x4000, count=2, freeblock=ARENA16 + 0x4000 + 48 + 80,
                  nextpool=0, prevpool=0, arenaindex=7, szidx=4, nextoffset=48 + 4 * 80,
                  maxnextoffset=16384 - 80)
    fields.update(changes)
    return ch.PoolHeader(**fields)


def test_valid_header_passes():
    assert ch.pool_header_problem(_valid_header()) is None


@pytest.mark.parametrize("changes, reason", [
    (dict(szidx=32, maxnextoffset=16384 - 528), "szidx"),
    (dict(maxnextoffset=16384 - 64), "maxnextoffset"),
    (dict(va=ARENA16 + 0x1000), "maxnextoffset"),
    (dict(nextoffset=48 + 80), "nextoffset outside"),
    (dict(nextoffset=48 + 4 * 80 + 8), "block boundary"),
    (dict(count=5), "ref.count"),
    (dict(freeblock=ARENA16 + 0x4000 + 48 + 4 * 80), "freeblock outside"),
    (dict(freeblock=ARENA16 + 0x4000 + 48 + 8), "freeblock not on"),
])
def test_inconsistent_headers_are_rejected(changes, reason):
    assert reason in ch.pool_header_problem(_valid_header(**changes))


def test_zero_page_is_not_a_pool():
    assert list(ch.iter_pool_headers(ARENA16, bytes(0x10000))) == []


# --------------------------------------------------------------------------- pools, arenas, blocks


@pytest.mark.parametrize("pool_size, version", [(16384, (3, 12)), (4096, (3, 9))])
def test_find_pools_and_one_confirmed_arena(pool_size, version):
    heap, _ = _heap(pool_size, version)
    assert [p.size for p in heap.pools] == [pool_size, pool_size]
    assert [p.header.block_size for p in heap.pools] == [80, 64]
    assert len(heap.arenas) == 1
    arena = heap.arenas[0]
    assert arena.arenaindex == 7 and arena.confirmed and len(arena.pools) == 2


def test_block_states_from_the_free_list_walk():
    heap, _ = _heap()
    pool = heap.pools[0]
    assert pool.free_offsets == tuple(48 + 80 * i for i in (3, 1, 4))
    assert pool.freelist_note is None and pool.count_consistent
    states = [b.state for b in pool.blocks()]
    assert states[:6] == ["live", "free", "live", "free", "free", "live"]
    assert set(states[6:]) == {"virgin"} and len(states) == (16384 - 48) // 80
    assert [b.index for b in pool.blocks(include_virgin=False)] == list(range(6))


def test_block_at_maps_any_interior_address():
    heap, _ = _heap()
    pool = heap.pools[0]
    block = heap.block_at(pool.va + 48 + 80 + 40)
    assert (block.va, block.index, block.state) == (pool.va + 48 + 80, 1, "free")
    assert heap.block_at(pool.va + 10) is None          # pool header
    assert heap.block_at(pool.end - 1) is None          # slack after the last block
    assert heap.block_at(ARENA16) is None               # before the first pool


def test_broken_free_list_marks_unwalked_blocks_unknown():
    va = ARENA16 + 0x4000
    data = bytearray(pool_bytes(va, 4, 16384, 1, {}, free=(2, 0), carved=4))
    struct.pack_into("<Q", data, 48 + 2 * 80, va + 48 + 8)   # link into the middle of a block
    pool = ch.find_pools([(va, bytes(data))])[0]
    assert "leaves" in pool.freelist_note and not pool.count_consistent
    assert [b.state for b in pool.blocks(False)] == ["unknown", "unknown", "free", "unknown"]


def test_free_list_cycle_is_reported():
    va = ARENA16 + 0x4000
    data = bytearray(pool_bytes(va, 4, 16384, 1, {}, free=(0, 1), carved=3))
    struct.pack_into("<Q", data, 48 + 80, va + 48)
    assert "cycles" in ch.find_pools([(va, bytes(data))])[0].freelist_note


def test_lone_pool_is_unconfirmed_unless_linked():
    va = ARENA16 + 0x4000
    lone = pool_bytes(va, 1, 16384, 3, {}, carved=2)
    assert not ch.group_arenas(ch.find_pools([(va, lone)]))[0].confirmed
    other = 0x7F00_0900_0000
    linked = pool_bytes(va, 1, 16384, 3, {}, carved=2, nextpool=other)
    pools = ch.find_pools([(va, linked), (other, pool_bytes(other, 2, 16384, 9, {}, carved=2))])
    assert [a.confirmed for a in ch.group_arenas(pools)] == [True, True]


def test_same_arenaindex_beyond_one_arena_span_splits():
    near, far = ARENA16 + 0x4000, ARENA16 + (3 << 20)
    pools = ch.find_pools([(near, pool_bytes(near, 1, 16384, 5, {}, carved=2)),
                           (far, pool_bytes(far, 1, 16384, 5, {}, carved=2))])
    assert len(ch.group_arenas(pools, 1 << 20)) == 2


def test_partially_captured_pool_keeps_its_captured_part():
    va = ARENA16 + 0x4000
    data = pool_bytes(va, 4, 16384, 1, {0: bytes_object(SECRET32)}, carved=1 + 1)
    pool = ch.find_pools([(va, data[:4096])])[0]
    assert not pool.complete and len(pool.data) == 4096


# --------------------------------------------------------------------------- types and objects


def test_type_resolver_validates_the_metatype_chain():
    _, resolver = _heap()
    assert resolver.type_at(TYPE_T).name == "type"
    assert resolver.type_at(BYTES_T).name == "bytes"
    assert resolver.type_at(BAD_T) is None            # ob_type points at zeros
    assert resolver.type_at(NAMES) is None            # a string is not a type
    assert resolver.type_at(0x10) is None and resolver.type_at(BYTES_T + 4) is None


def test_typed_blocks_live_and_freed():
    heap, resolver = _heap()
    typed = {(t.pool.header.block_size, t.block.index): t
             for t in ch.iter_typed_blocks(heap, resolver)}
    live_bytes, freed_bytes = typed[(80, 0)].obj, typed[(80, 1)].obj
    assert (live_bytes.type.name, live_bytes.preheader, live_bytes.refcnt) == ("bytes", 0, 1)
    assert (freed_bytes.type.name, freed_bytes.refcnt) == ("bytes", None)
    assert typed[(80, 3)].obj.type.name == "int"
    assert typed[(80, 4)].obj is None and typed[(80, 5)].obj is None
    gc_tuple, managed = typed[(64, 0)].obj, typed[(64, 1)].obj
    assert (gc_tuple.type.name, gc_tuple.preheader, gc_tuple.refcnt) == ("tuple", 16, 2)
    assert (managed.type.name, managed.preheader) == ("Transport", 32)


def test_pre_311_layout_has_no_managed_preheader():
    heap, resolver = _heap(4096, (3, 9))
    block = heap.pools[1].block_at(heap.pools[1].va + 48 + 64)
    data = heap.pools[1].block_bytes(block)
    assert ch.object_in_block(block.va, data, block.state, resolver, L39) is None
    assert ch.object_in_block(block.va, data, block.state, resolver, L312).preheader == 32


def test_wrong_preheader_does_not_validate():
    _, resolver = _heap()
    gc_type_at_zero = struct.pack("<QQ", 1, TUPLE_T) + bytes(48)
    assert ch.object_in_block(ARENA16, gc_type_at_zero, "live", resolver, L312) is None


def test_object_extents():
    heap, resolver = _heap()
    typed = [t for t in ch.iter_typed_blocks(heap, resolver) if t.obj is not None]
    extents = {(t.obj.type.name, t.block.state): ch.object_extent(
        t.obj, t.pool.block_bytes(t.block), heap.layout) for t in typed}
    assert extents[("bytes", "live")] == 33 + 32 and extents[("bytes", "free")] == 33 + 33
    assert extents[("int", "live")] == 24 + 4 * 9
    assert extents[("tuple", "live")] == 24 + 8 and extents[("Transport", "live")] == 16


# --------------------------------------------------------------------------- decoders


def test_decode_bytes_live_and_freed():
    heap, _ = _heap()
    pool = heap.pools[0]
    live = ch.decode_bytes(pool.block_bytes(pool.block_at(pool.va + 48)), 0, pool.va + 48, 80)
    assert (live.length, live.payload, live.payload_va, live.hash_cached) == \
        (32, SECRET32, pool.va + 48 + 32, False)
    freed_block = pool.block_at(pool.va + 48 + 80)
    freed = ch.decode_bytes(pool.block_bytes(freed_block), 0, freed_block.va, 80)
    assert (freed.length, freed.payload) == (33, SECRET33)


def test_decode_bytes_rejects_bad_objects():
    good = bytes_object(SECRET32) + bytes(15)
    assert ch.decode_bytes(good, 0, 0, 80) is not None
    assert ch.decode_bytes(good, 0, 0, 64) is None                        # does not fit
    assert ch.decode_bytes(good[:32 + 32] + b"\x01" + bytes(15), 0, 0, 80) is None  # no NUL
    negative = struct.pack("<QQqq", 1, BYTES_T, -1, -1) + bytes(48)
    assert ch.decode_bytes(negative, 0, 0, 80) is None


@pytest.mark.parametrize("version", [(3, 9), (3, 11), (3, 12), (3, 13)])
@pytest.mark.parametrize("value", [0, 1, -7, (1 << 30), BIG, -BIG])
def test_decode_int_both_layouts(version, value):
    layout = ch.layout_for(version)
    data = int_object(value, layout)
    decoded = ch.decode_int(data, 0, 0x1000, len(data), layout)
    assert decoded.value == value and decoded.negative == (value < 0)


def test_decode_int_freed_and_invalid():
    heap, _ = _heap(4096, (3, 9))
    pool = heap.pools[0]
    freed = pool.block_at(pool.va + 48 + 3 * 80)
    assert freed.state == "free"
    assert ch.decode_int(pool.block_bytes(freed), 0, freed.va, 80, L39).value == -BIG
    bad_digit = struct.pack("<QQQ", 1, INT_T, 1 << 3) + struct.pack("<I", 1 << 30)
    assert ch.decode_int(bad_digit, 0, 0, 28, L312) is None
    bad_sign = struct.pack("<QQQ", 1, INT_T, 3) + bytes(4)
    assert ch.decode_int(bad_sign, 0, 0, 28, L312) is None
    assert ch.decode_int(int_object(BIG, L312), 0, 0, 40, L312) is None   # does not fit


def test_int_to_digits_known_answers():
    assert ch.int_to_digits(0) == bytes(4)
    assert ch.int_to_digits((1 << 30) + 5) == struct.pack("<II", 5, 1)
    assert ch.int_to_digits(3, ndigits=2) == struct.pack("<II", 3, 0)


# --------------------------------------------------------------------------- census


def test_census_counts_states_and_types():
    heap, resolver = _heap()
    stats = ch.census(heap, resolver)
    assert stats["arenas"] == 1 and stats["pools"] == 2 and stats["unconfirmed_arenas"] == 0
    assert stats["pools_by_block_size"] == {64: 1, 80: 1}
    assert stats["blocks"]["live"] == 3 + 2 and stats["blocks"]["free"] == 3
    assert stats["inconsistent_pools"] == 0
    live = {row["type"]: row["count"] for row in stats["top_types"]["live"]}
    freed = {row["type"]: row["count"] for row in stats["top_types"]["free"]}
    assert live == {"bytes": 1, "int": 1, "tuple": 1, "Transport": 1}
    assert freed == {"bytes": 1, "int": 1}


# --------------------------------------------------------------------------- reader and version


def test_segment_reader_spans_adjacent_segments_only():
    read = ch.SegmentReader([(0x1000, b"ab"), (0x1002, b"cd"), (0x2000, b"zz")])
    assert read(0x1001, 3) == b"bcd"
    assert read(0x1003, 2) is None and read(0x0FFF, 1) is None and read(0x2000, 2) == b"zz"


def test_version_from_module_names_and_hex():
    assert ch.version_from_module_names(["/usr/lib/libc.so.6", "/usr/bin/python3.12"]) == (3, 12)
    assert ch.version_from_module_names(["libpython3.9.so.1.0"]) == (3, 9)
    assert ch.version_from_module_names(["python2.7", "pythonista"]) is None
    assert ch.version_from_hex(0x030C03F0) == (3, 12, 3)
    assert ch.version_from_hex(0x020703F0) is None


def _elf(base, relocated):
    """A minimal PIE: PT_LOAD + PT_DYNAMIC, .dynsym/.dynstr, and Py_Version = 3.11.4."""
    image = bytearray(0x3000)
    struct.pack_into("<4sBB", image, 0, b"\x7fELF", 2, 1)
    struct.pack_into("<HHIQQQ", image, 16, 3, 62, 1, 0, 64, 0)
    struct.pack_into("<HH", image, 54, 56, 2)
    struct.pack_into("<IIQQQQQQ", image, 64, 1, 5, 0, 0, 0, 0x3000, 0x3000, 0x1000)
    struct.pack_into("<IIQQQQQQ", image, 120, 2, 6, 0x1000, 0x1000, 0x1000, 80, 80, 8)
    strtab = b"\x00_PyRuntime\x00Py_Version\x00"
    rel = base if relocated else 0
    for i, (tag, value) in enumerate([(6, rel + 0x1100), (5, rel + 0x1200), (10, len(strtab)),
                                      (11, 24), (0, 0)]):
        struct.pack_into("<qQ", image, 0x1000 + 16 * i, tag, value)
    struct.pack_into("<IBBHQQ", image, 0x1100 + 24, 1, 0x11, 0, 1, 0x2100, 8)
    struct.pack_into("<IBBHQQ", image, 0x1100 + 48, 12, 0x11, 0, 1, 0x2000, 8)
    image[0x1200:0x1200 + len(strtab)] = strtab
    struct.pack_into("<Q", image, 0x2000, 0x030B04F0)
    return bytes(image)


@pytest.mark.parametrize("relocated", [False, True])
def test_read_py_version_from_the_mapped_elf(relocated):
    base = 0x5600_0000_0000
    read = ch.SegmentReader([(base, _elf(base, relocated))])
    assert ch.elf_dynamic_symbol(read, base, "Py_Version") == base + 0x2000
    assert ch.elf_dynamic_symbol(read, base, "_PyRuntime") == base + 0x2100
    assert ch.elf_dynamic_symbol(read, base, "missing") is None
    assert ch.read_py_version(read, base) == (3, 11, 4)


def test_read_py_version_without_capture():
    assert ch.read_py_version(ch.SegmentReader([]), 0x5600_0000_0000) is None
    assert ch.read_py_version(ch.SegmentReader([(0x1000, b"not an elf" * 10)]), 0x1000) is None

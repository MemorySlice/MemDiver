"""``vol3plugins/memdiver/go_itab``: Go interface values by itab name, on synthetic Go memory.

The fixture (``tests/_go_itab_fixtures.py``) builds a pcHeader, a types section, static itabs,
``firstmoduledata`` per layout and a heap with interface words and decoys.
"""
import struct
import subprocess
import sys
from pathlib import Path

import pytest

from memdiver.vol3plugins.memdiver import go_itab as gi
from tests._go_itab_fixtures import (
    HEAP, ITAB_PAIRS, LAYOUT_OFFSETS, RUN_SIZE, WANTED, build_go_process, corrupt)

GO_ITAB_PATH = Path(gi.__file__)
LAYOUT_NAMES = sorted(LAYOUT_OFFSETS)


def _module(fixture):
    memory = gi.SegmentMemory(fixture.segments)
    module, reason = gi.find_module_or_reason(memory)
    assert module is not None, reason
    return memory, module


# --------------------------------------------------------------------------- SegmentMemory


def test_segment_memory_reads_words_and_refuses_gaps():
    memory = gi.SegmentMemory([(0x2000, b"\x02" * 8), (0x1000, struct.pack("<QI", 7, 9))])
    assert memory.u64(0x1000) == 7 and memory.u32(0x1008) == 9 and memory.i32(0x1008) == 9
    assert memory.read(0x100C, 1) is None and memory.read(0x0FFF, 2) is None
    assert memory.readable(0x2007) and not memory.readable(0x2008)


def test_segment_memory_stitches_adjacent_runs_only():
    memory = gi.SegmentMemory([(0x1000, b"ab"), (0x1002, b"cd"), (0x1005, b"ef")])
    assert memory.read(0x1001, 3) == b"bcd"
    assert memory.read(0x1003, 2) is None


def test_windows_clip_runs_to_ranges():
    memory = gi.SegmentMemory([(0x1000, bytes(0x100)), (0x2000, bytes(0x100))])
    got = [(s, lo, hi) for s, _d, lo, hi in memory.windows([(0x1080, 0x2010)])]
    assert got == [(0x1000, 0x80, 0x100), (0x2000, 0, 0x10)]


def test_find_aligned_skips_unaligned_hits():
    memory = gi.SegmentMemory([(0x1000, b"\0" * 4 + b"XYZW" + b"XYZW" + b"\0" * 4)])
    assert list(gi.find_aligned(memory, b"XYZW")) == [0x1008]


# --------------------------------------------------------------------------- module search


@pytest.mark.parametrize("layout", LAYOUT_NAMES)
def test_module_found_per_layout(layout):
    fixture = build_go_process(layout)
    memory, module = _module(fixture)
    assert (module.va, module.layout) == (fixture.module_va, layout)
    assert module.go_magic == LAYOUT_OFFSETS[layout][0]
    assert set(module.itabs) == set(fixture.itabs)
    assert gi.find_module(memory).va == fixture.module_va


@pytest.mark.parametrize("layout", LAYOUT_NAMES)
def test_ranges_restrict_the_module_search(layout):
    fixture = build_go_process(layout)
    memory = gi.SegmentMemory(fixture.segments)
    rodata, data = fixture.segments[0][0], fixture.segments[1][0]
    module = gi.find_module(memory, [(rodata, rodata + RUN_SIZE)], [(data, data + RUN_SIZE)])
    assert module is not None and module.va == fixture.module_va
    _none, reason = gi.find_module_or_reason(memory, [(rodata, rodata + RUN_SIZE)], [(HEAP, HEAP + 8)])
    assert "none validated" in reason and "0 referencing" in reason


def test_absent_pc_header_gives_a_reason():
    memory = gi.SegmentMemory(build_go_process(with_pc_header=False).segments)
    module, reason = gi.find_module_or_reason(memory)
    assert module is None and "no Go pcHeader" in reason


@pytest.mark.parametrize("offset_name,value", [
    ("types", 0x7FFF0000),          # types > etypes
    ("itablinks", 0xDEAD0000),      # itablinks pointer unreadable
    ("itablinks_len", 1 << 21),     # insane length
    ("itablinks_cap", 1),           # cap < len
    ("data", 0xFFFFFFFFFFFF),       # data > edata
])
def test_corrupted_moduledata_is_rejected_with_a_reason(offset_name, value):
    fixture = build_go_process("go1.20-1.25")
    _magic, types, _et, _tl, itablinks = LAYOUT_OFFSETS["go1.20-1.25"]
    offset = {"types": types, "itablinks": itablinks, "itablinks_len": itablinks + 8,
              "itablinks_cap": itablinks + 16, "data": 208}[offset_name]
    module, reason = gi.find_module_or_reason(gi.SegmentMemory(corrupt(fixture, offset, value)))
    assert module is None and "none validated" in reason


def test_itab_outside_the_types_section_rejects_the_module():
    fixture = build_go_process()
    bogus = struct.pack("<QQ", 0x10, 0x20)
    segments = [(va, data) for va, data in fixture.segments]
    itab = min(fixture.itabs)
    rva, rdata = segments[0]
    segments[0] = (rva, rdata[:itab - rva] + bogus + rdata[itab - rva + 16:])
    assert gi.find_module(gi.SegmentMemory(segments)) is None


def test_refuses_non_64bit_little_endian():
    memory = gi.SegmentMemory(build_go_process().segments)
    for kwargs in ({"pointer_size": 4}, {"little_endian": False}):
        module, reason = gi.find_module_or_reason(memory, **kwargs)
        assert module is None and "64-bit little-endian" in reason


# --------------------------------------------------------------------------- names


def test_itab_names_strip_the_extra_star():
    fixture = build_go_process()
    memory, module = _module(fixture)
    names = {itab: gi.itab_names(memory, module, itab) for itab in module.itabs}
    assert names == fixture.itabs
    assert set(names.values()) == set(ITAB_PAIRS)


def test_type_name_is_cached_and_rejects_non_types():
    memory, module = _module(build_go_process())
    inter = memory.u64(min(module.itabs))
    assert gi.type_name(memory, module, inter) == "cipher.AEAD"
    assert module.names[inter] == "cipher.AEAD"
    assert gi.type_name(memory, module, inter + 4) is None          # unaligned
    assert gi.type_name(memory, module, module.etypes) is None      # past the section
    assert gi.itab_names(memory, module, inter) is None             # a type is no itab


def test_read_name_two_byte_varint():
    long_name = "x" * 200
    raw = b"\x03" + bytes([200 & 0x7F | 0x80, 200 >> 7]) + long_name.encode()
    assert gi.read_name(gi.SegmentMemory([(0x1000, raw)]), 0x1000) == long_name
    assert gi.read_name(gi.SegmentMemory([(0x1000, b"\x00\x02ab")]), 0x1000) == "ab"


def test_itabs_named_filters_by_predicate():
    fixture = build_go_process()
    memory, module = _module(fixture)
    found = gi.itabs_named(memory, module, gi.pair_filter(WANTED))
    assert set(found.values()) == WANTED
    aead = gi.itabs_named(memory, module, lambda iface, _c: iface == "cipher.AEAD")
    assert len(aead) == 2


# --------------------------------------------------------------------------- interface values


@pytest.mark.parametrize("layout", LAYOUT_NAMES)
def test_interface_values_found_exactly_decoys_not(layout):
    fixture = build_go_process(layout)
    memory, module = _module(fixture)
    itabs = gi.itabs_named(memory, module, gi.pair_filter(WANTED))
    values = gi.interface_values(memory, module, itabs, fixture.heap_range)
    expected = sorted((va, itab) for va, itab in fixture.values if fixture.itabs[itab] in WANTED)
    assert [(v.word_va, v.itab) for v in values] == expected
    assert all((v.iface, v.concrete) == fixture.itabs[v.itab] for v in values)
    assert all(memory.readable(v.data_ptr) for v in values)
    assert not {v.word_va for v in values} & set(fixture.decoys)


def test_unwanted_itab_values_are_not_reported():
    fixture = build_go_process()
    memory, module = _module(fixture)
    itabs = gi.itabs_named(memory, module, gi.pair_filter(WANTED))
    unwanted = next(i for i, names in fixture.itabs.items() if names not in WANTED)
    values = gi.interface_values(memory, module, itabs, fixture.heap_range)
    assert unwanted not in {v.itab for v in values} and len(values) == 3


def test_unrestricted_search_also_hits_the_itablinks_array():
    """Without heap ranges the static itablinks array (itab, next itab) looks like a value:
    the reason a caller passes the writable/anonymous mappings."""
    fixture = build_go_process()
    memory, module = _module(fixture)
    itabs = gi.itabs_named(memory, module, gi.pair_filter(WANTED))
    every = gi.interface_values(memory, module, itabs)
    heap_only = gi.interface_values(memory, module, itabs, fixture.heap_range)
    assert set(heap_only) < set(every)
    assert all(v.word_va < HEAP for v in set(every) - set(heap_only))


# --------------------------------------------------------------------------- import hygiene


STANDALONE = r"""
import importlib.util, sys
for blocked in ("memdiver", "volatility3", "numpy", "cryptography"):
    sys.modules[blocked] = None
before = set(sys.modules)
spec = importlib.util.spec_from_file_location("go_itab", sys.argv[1])
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
new = sorted(m.split(".")[0] for m in set(sys.modules) - before)
memory = module.SegmentMemory([(0x1000, bytes(8))])
assert module.find_module(memory) is None
print("ok", *sorted(set(new) - set(sys.stdlib_module_names)))
"""


def test_imports_only_the_standard_library_standalone():
    proc = subprocess.run([sys.executable, "-I", "-c", STANDALONE, str(GO_ITAB_PATH)],
                          capture_output=True, text=True, timeout=60, cwd="/")
    assert proc.returncode == 0, proc.stderr[-2000:]
    assert proc.stdout.strip() == "ok"

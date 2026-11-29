"""Synthetic Go process memory for ``vol3plugins/memdiver/go_itab`` tests.

:func:`build_go_process` lays out, for one ``runtime.moduledata`` layout:

* an rodata run: a ``pcHeader``, a types section (``abi.Type`` records + ``abi.Name``s), the
  static itabs and the ``itablinks`` / ``typelinks`` arrays;
* a data run holding ``firstmoduledata`` (first word = the pcHeader address);
* a heap run (``HEAP``) with interface words ``(itab, data pointer)`` plus decoys.

Offsets follow ``heap/allocators/golang_layouts_data.py`` (64-bit, amd64 = arm64).
"""
import struct
from collections import namedtuple

RODATA = 0x400000
DATA = 0x600000
HEAP = 0xC000000000
RUN_SIZE = 0x4000
PC_HEADER_OFF = 0x100
TYPES_OFF = 0x1000
MODULEDATA_OFF = 0x40

KIND_INTERFACE, KIND_POINTER, KIND_STRUCT = 20, 22, 25

#: layout name -> (magic, types, etypes, typelinks, itablinks)
LAYOUT_OFFSETS = {
    "go1.18-1.19": (0xFFFFFFF0, 280, 288, 336, 360),
    "go1.20-1.25": (0xFFFFFFF1, 296, 304, 352, 376),
    "go1.26": (0xFFFFFFF1, 296, 304, 360, 384),
}

#: (interface, concrete) of each itab the fixture builds; extra-star encoding for concrete.
ITAB_PAIRS = (
    ("cipher.AEAD", "*aes.gcmAsm"),
    ("cipher.AEAD", "*chacha20poly1305.xchacha20poly1305"),
    ("cipher.Block", "*aes.aesCipherGCM"),
    ("io.Reader", "*os.File"),            # not wanted by the tests
)
WANTED = frozenset(ITAB_PAIRS[:3])

GoFixture = namedtuple("GoFixture", "segments itabs values decoys module_va layout heap_range")


class _Image(object):
    """A bytearray at a base VA with a bump allocator."""

    def __init__(self, base, size, cursor):
        self.base, self.buf, self.cursor = base, bytearray(size), cursor

    def put(self, data, align=8):
        self.cursor += -self.cursor % align
        va = self.base + self.cursor
        self.buf[self.cursor:self.cursor + len(data)] = data
        self.cursor += len(data)
        return va

    def write(self, va, data):
        off = va - self.base
        self.buf[off:off + len(data)] = data


def _name(text):
    raw = text.encode()
    assert len(raw) < 0x4000
    length = bytes([len(raw)]) if len(raw) < 0x80 else bytes([len(raw) & 0x7F | 0x80, len(raw) >> 7])
    return b"\x03" + length + raw


def _type(rodata, types_va, name, kind, extra_star):
    """One 48-byte ``abi.Type`` (+ an ``interfacetype`` tail for interfaces)."""
    name_va = rodata.put(_name("*" + name if extra_star else name), align=1)
    header = struct.pack("<QQIBBBBQQiI", 16, 8, 0x1234, 0x02 if extra_star else 0, 8, 8,
                         kind, 0, 0, name_va - types_va, 0)
    tail = bytes(32) if kind == KIND_INTERFACE else bytes(16)
    return rodata.put(header + tail)


def _build_types(rodata, types_va):
    """``{name: type VA}`` for every interface and concrete type of :data:`ITAB_PAIRS`."""
    vas = {}
    for iface, concrete in ITAB_PAIRS:
        if iface not in vas:
            vas[iface] = _type(rodata, types_va, iface, KIND_INTERFACE, extra_star=False)
        if concrete not in vas:
            vas[concrete] = _type(rodata, types_va, concrete, KIND_POINTER, extra_star=True)
    vas["main.unused"] = _type(rodata, types_va, "main.unused", KIND_STRUCT, extra_star=True)
    return vas


def _build_itabs(rodata, types):
    itabs = {}
    for iface, concrete in ITAB_PAIRS:
        itab = rodata.put(struct.pack("<QQI4xQ", types[iface], types[concrete], 0xABCD, 0x401000))
        itabs[itab] = (iface, concrete)
    return itabs


def _moduledata(layout, pc_header, types_va, etypes_va, typelinks, itablinks):
    _magic, t_off, et_off, tl_off, il_off = LAYOUT_OFFSETS[layout]
    md = bytearray(600)
    words = {0: pc_header, 176: RODATA, 184: RODATA + 0x100, 192: DATA, 200: DATA + 0x40,
             208: DATA + 0x800, 216: DATA + 0x900, 224: DATA + 0x900, 232: DATA + 0xA00,
             t_off: types_va, et_off: etypes_va}
    for off, value in words.items():
        struct.pack_into("<Q", md, off, value)
    struct.pack_into("<QQQ", md, tl_off, *typelinks)
    struct.pack_into("<QQQ", md, il_off, *itablinks)
    return bytes(md)


def _heap(itabs, data_target):
    """Heap run: one interface value per itab, then the decoys. Returns (bytes, values, decoys)."""
    heap = _Image(HEAP, RUN_SIZE, 0x100)
    values, decoys = [], []
    for itab in sorted(itabs):
        values.append((heap.put(struct.pack("<QQ", itab, data_target)), itab))
    wanted = min(itabs)
    decoys.append(heap.put(b"\0\0\0\0" + struct.pack("<QQ", wanted, data_target)) + 4)  # unaligned
    decoys.append(heap.put(struct.pack("<QQ", wanted, 0x4141414141414141)))           # bad data
    decoys.append(heap.put(struct.pack("<QQ", wanted, 0)))                            # nil data
    return bytes(heap.buf), values, decoys


def build_go_process(layout="go1.20-1.25", with_pc_header=True):
    """A :class:`GoFixture` whose ``segments`` are ``[(va, bytes)]`` runs."""
    magic = LAYOUT_OFFSETS[layout][0]
    rodata = _Image(RODATA, RUN_SIZE, PC_HEADER_OFF)
    if with_pc_header:
        rodata.put(struct.pack("<IBBBB", magic, 0, 0, 1, 8) + bytes(8))
    rodata.cursor = TYPES_OFF
    types_va = RODATA + TYPES_OFF
    types = _build_types(rodata, types_va)
    etypes_va = rodata.put(b"\0" * 8)
    itabs = _build_itabs(rodata, types)
    typelinks = rodata.put(struct.pack("<%di" % len(types), *(v - types_va for v in types.values())))
    itablinks = rodata.put(struct.pack("<%dQ" % len(itabs), *itabs))
    data = _Image(DATA, RUN_SIZE, MODULEDATA_OFF)
    module_va = data.put(_moduledata(layout, RODATA + PC_HEADER_OFF, types_va, etypes_va,
                                     (typelinks, len(types), len(types)),
                                     (itablinks, len(itabs), len(itabs) + 2)))
    heap_bytes, values, decoys = _heap(itabs, data_target=DATA + 0x800)
    segments = [(RODATA, bytes(rodata.buf)), (DATA, bytes(data.buf)), (HEAP, heap_bytes)]
    return GoFixture(segments, itabs, values, decoys, module_va, layout,
                     ((HEAP, HEAP + RUN_SIZE),))


def corrupt(fixture, offset, value):
    """A copy of *fixture*'s segments with the moduledata word at *offset* replaced."""
    out = []
    for va, data in fixture.segments:
        if va <= fixture.module_va < va + len(data):
            buf = bytearray(data)
            struct.pack_into("<Q", buf, fixture.module_va - va + offset, value)
            data = bytes(buf)
        out.append((va, data))
    return out

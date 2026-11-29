"""Go interface values found by their itab names, from one process's memory (stdlib only).

A non-empty Go interface value is two words: ``itab`` and ``data``. The itab names both the
interface (``cipher.AEAD``) and the concrete type behind it (``*aes.gcmAsm``), so a wanted
(interface, concrete) pair turns into a handful of 8-byte needles -- the addresses of the
matching static itabs -- that one ``bytes.find`` per needle locates in a whole process.

This engine works on plain bytes (a :class:`SegmentMemory` of ``(virtual address, bytes)``
runs), knows nothing about Volatility, MemDiver or any program, and imports only the standard
library, so it is unit-tested on synthetic memory and runs unchanged inside a ``vol`` plugin.
It is the stdlib port of MemDiver's ``heap/allocators/golang_moduledata.py`` (moduledata
search, ``_type`` names) and ``golang_objects.interface_values``, without heap typing.

Steps (64-bit little-endian Go 1.18+, amd64 and arm64 share every offset used here)
-----------------------------------------------------------------------------------
1. ``runtime.pcHeader``: magic ``0xfffffff1`` (Go 1.20+) or ``0xfffffff0`` (1.18/1.19), two
   zero pad bytes, ``minLC`` in (1, 2, 4), ``ptrSize`` 8 -- 8-aligned in read-only memory.
2. ``runtime.firstmoduledata``: its first word is the pcHeader address; found as an aligned
   word in writable memory and decoded with each :data:`LAYOUTS` entry of the magic's family.
   A candidate is kept only if its section bounds are ordered, ``types < etypes``, the
   ``typelinks``/``itablinks`` slices are sane (``len <= cap``, ``len < 2**20``) and every
   sampled itab's ``inter`` and ``_type`` lie in ``[types, etypes)``.
3. ``abi.Type`` names: ``str`` (int32 @40) is a name offset from ``types``; the name is a flag
   byte, a uvarint length and the bytes. ``tflag & 2`` (extra star) drops a leading ``*``.
4. ``itab``: ``inter`` @0 (an ``interfacetype`` starting with an ``abi.Type`` of kind
   interface), ``_type`` @8. Only the static itabs listed in ``itablinks`` are considered.
5. Interface values: every 8-aligned word equal to a wanted itab whose next word is a pointer
   into readable memory.

Nothing here reports a key; a caller decides what the ``data`` word leads to.
"""
import struct
from bisect import bisect_right
from collections import namedtuple

MAGIC_GO120 = 0xFFFFFFF1
MAGIC_GO118 = 0xFFFFFFF0
KIND_MASK = 0x1F
KIND_INTERFACE = 20
TFLAG_EXTRA_STAR = 0x02
TYPE_HEADER_SIZE = 48
MAX_LINKS = 1 << 20
MAX_NAME = 4096
ITAB_SAMPLE = 64
MIN_LC = (1, 2, 4)

#: ``runtime.moduledata`` offsets of one Go release family (bytes).
Layout = namedtuple("Layout", "name magic types etypes typelinks itablinks")
LAYOUTS = (
    Layout("go1.20-1.25", MAGIC_GO120, 296, 304, 352, 376),
    Layout("go1.26", MAGIC_GO120, 296, 304, 360, 384),
    Layout("go1.18-1.19", MAGIC_GO118, 280, 288, 336, 360),
)
#: ``(start, end)`` offsets of the section bounds every layout shares.
SECTION_BOUNDS = ((176, 184), (192, 200), (208, 216), (224, 232))

InterfaceValue = namedtuple("InterfaceValue", "word_va itab iface concrete data_ptr")


class SegmentMemory(object):
    """Readable bytes of one process: ``(start va, bytes)`` runs, sorted, non-overlapping.

    Runs are kept as given (never joined); a read that crosses into a directly adjacent run is
    stitched on demand.
    """

    def __init__(self, segments):
        runs = sorted((int(va), bytes(data)) for va, data in segments if data)
        self.segments = runs
        self._starts = [va for va, _ in runs]

    def _index(self, va):
        index = bisect_right(self._starts, va) - 1
        if index < 0 or va >= self._starts[index] + len(self.segments[index][1]):
            return None
        return index

    def readable(self, va):
        """Whether the byte at *va* is in a run."""
        return self._index(va) is not None

    def read(self, va, n):
        """*n* bytes at *va*, or ``None`` unless every byte is readable."""
        index = self._index(va) if n >= 0 else None
        if index is None:
            return None
        start, data = self.segments[index]
        piece = data[va - start:va - start + n]
        while len(piece) < n:
            end, index = start + len(data), index + 1
            if index >= len(self.segments) or self.segments[index][0] != end:
                return None
            start, data = self.segments[index]
            piece += data[:n - len(piece)]
        return piece

    def u64(self, va):
        raw = self.read(va, 8)
        return None if raw is None else struct.unpack("<Q", raw)[0]

    def u32(self, va):
        raw = self.read(va, 4)
        return None if raw is None else struct.unpack("<I", raw)[0]

    def i32(self, va):
        raw = self.read(va, 4)
        return None if raw is None else struct.unpack("<i", raw)[0]

    def windows(self, ranges=None):
        """``(run start, run bytes, lo, hi)``: the run offsets ``[lo, hi)`` inside *ranges*
        (``None``: every run whole). No bytes are copied."""
        for start, data in self.segments:
            end = start + len(data)
            for lo, hi in ((start, end),) if ranges is None else ranges:
                lo, hi = max(lo, start), min(hi, end)
                if lo < hi:
                    yield start, data, lo - start, hi - start


def find_aligned(memory, needle, ranges=None):
    """Every 8-aligned VA where *needle* starts inside *ranges* (``None``: everywhere).

    The scan looks for the needle's first 4 bytes and checks the rest per hit: a pointer's
    zero high bytes make CPython's ``bytes.find`` up to 5x slower on real memory.
    """
    probe = needle[:4]
    for start, data, lo, hi in memory.windows(ranges):
        pos = data.find(probe, lo, hi)
        while pos >= 0:
            if (start + pos) % 8 == 0 and data.startswith(needle, pos, hi):
                yield start + pos
            pos = data.find(probe, pos + 1, hi)


# --------------------------------------------------------------------------- the module


class GoModule(object):
    """One validated ``runtime.moduledata`` (the executable's) and a per-module name cache."""

    __slots__ = ("va", "layout", "pc_header", "go_magic", "types", "etypes", "itabs", "names")

    def __init__(self, va, layout, pc_header, types, etypes, itabs):
        self.va, self.layout, self.pc_header = va, layout.name, pc_header
        self.go_magic, self.types, self.etypes = layout.magic, types, etypes
        self.itabs = tuple(itabs)
        self.names = {}  # type VA -> name (None: not a readable type)

    def is_type(self, va):
        """True for an 8-aligned address inside the types section."""
        return va is not None and self.types <= va < self.etypes and va % 8 == 0

    def __repr__(self):
        return "GoModule(va=%#x, layout=%s, itabs=%d)" % (self.va, self.layout, len(self.itabs))


def pc_headers(memory, ranges=None):
    """``(va, magic)`` of every pcHeader-shaped 8-byte header inside *ranges*."""
    found = []
    for magic in (MAGIC_GO120, MAGIC_GO118):
        for va in find_aligned(memory, struct.pack("<I", magic) + b"\0\0", ranges):
            tail = memory.read(va + 6, 2)
            if tail is not None and tail[0] in MIN_LC and tail[1] == 8:
                found.append((va, magic))
    return found


def find_module_or_reason(memory, readonly_ranges=None, writable_ranges=None,
                          pointer_size=8, little_endian=True):
    """``(GoModule, "")`` or ``(None, reason)``.

    *readonly_ranges* narrows the pcHeader search and *writable_ranges* the moduledata search
    (``(start, end)`` VA pairs; ``None``: all of *memory*).
    """
    if pointer_size != 8 or not little_endian:
        return None, "unsupported target: only 64-bit little-endian Go is read"
    headers = pc_headers(memory, readonly_ranges)
    if not headers:
        return None, "no Go pcHeader (Go 1.18+ pclntab magic) in the searched memory"
    candidates = 0
    for header, magic in headers:
        for va in find_aligned(memory, struct.pack("<Q", header), writable_ranges):
            candidates += 1
            for layout in (lay for lay in LAYOUTS if lay.magic == magic):
                module = decode_module(memory, va, layout, header)
                if module is not None:
                    return module, ""
    return None, ("Go moduledata not found: %d pcHeader candidate(s), %d referencing word(s),"
                  " none validated" % (len(headers), candidates))


def find_module(memory, readonly_ranges=None, writable_ranges=None):
    """The validated :class:`GoModule`, or ``None`` (see :func:`find_module_or_reason`)."""
    return find_module_or_reason(memory, readonly_ranges, writable_ranges)[0]


def decode_module(memory, va, layout, header):
    """The module at *va* decoded with *layout*, or ``None`` unless it validates."""
    if memory.u64(va) != header or not _ordered_sections(memory, va):
        return None
    types, etypes = memory.u64(va + layout.types), memory.u64(va + layout.etypes)
    if types is None or etypes is None or not types < etypes:
        return None
    if _slice(memory, va + layout.typelinks, 4) is None:
        return None
    itabs = _slice(memory, va + layout.itablinks, 8)
    if itabs is None:
        return None
    module = GoModule(va, layout, header, types, etypes, itabs)
    return module if _itabs_point_at_types(memory, module) else None


def _ordered_sections(memory, va):
    for lo_off, hi_off in SECTION_BOUNDS:
        lo, hi = memory.u64(va + lo_off), memory.u64(va + hi_off)
        if lo is None or hi is None or lo > hi:
            return False
    return True


def _slice(memory, va, width):
    """The elements of a Go slice header at *va* (``()`` when empty, ``None`` when insane)."""
    raw = memory.read(va, 24)
    if raw is None:
        return None
    ptr, length, cap = struct.unpack("<QQQ", raw)
    if length > MAX_LINKS or cap < length or (length and not ptr):
        return None
    if not length:
        return ()
    body = memory.read(ptr, width * length)
    if body is None:
        return None
    return struct.unpack("<%d%s" % (length, "i" if width == 4 else "Q"), body)


def _itabs_point_at_types(memory, module):
    """Every sampled itab is readable and its ``inter`` / ``_type`` lie in the types section."""
    itabs = module.itabs
    step = max(1, len(itabs) // ITAB_SAMPLE)
    for itab in itabs[::step]:
        raw = memory.read(itab, 16)
        if raw is None:
            return False
        inter, typ = struct.unpack("<QQ", raw)
        if not (module.is_type(inter) and module.is_type(typ)):
            return False
    return True


# --------------------------------------------------------------------------- names and itabs


def type_name(memory, module, type_va):
    """The runtime's type string (``*aes.gcmAsm``, ``cipher.AEAD``) of a type; cached."""
    if type_va not in module.names:
        module.names[type_va] = _read_type_name(memory, module, type_va)
    return module.names[type_va]


def _read_type_name(memory, module, type_va):
    if not module.is_type(type_va):
        return None
    raw = memory.read(type_va, TYPE_HEADER_SIZE)
    if raw is None:
        return None
    tflag, str_off = raw[20], struct.unpack_from("<i", raw, 40)[0]
    text = read_name(memory, module.types + str_off)
    if text and tflag & TFLAG_EXTRA_STAR and text.startswith("*"):
        text = text[1:]
    return text


def read_name(memory, va):
    """An ``abi.Name``: one flag byte, a uvarint length (at most 2 bytes here), the bytes."""
    head = memory.read(va, 3)
    if head is None:
        head = memory.read(va, 2)  # a 1-byte length at the very end of a run
    if head is None:
        return None
    length, pos = head[1] & 0x7F, 2
    if head[1] & 0x80:
        if len(head) < 3 or head[2] & 0x80:
            return None
        length, pos = length | head[2] << 7, 3
    text = memory.read(va + pos, length) if 0 < length <= MAX_NAME else None
    return text.decode("utf-8", "replace") if text is not None else None


def type_kind(memory, module, type_va):
    """``abi.Kind`` of a type (``& 0x1f``), ``None`` when unreadable or outside types."""
    raw = memory.read(type_va, 24) if module.is_type(type_va) else None
    return None if raw is None else raw[23] & KIND_MASK


def itab_names(memory, module, itab):
    """``(interface name, concrete type name)`` of an itab, ``None`` unless it is one."""
    raw = memory.read(itab, 16) if itab and itab % 8 == 0 else None
    if raw is None:
        return None
    inter, typ = struct.unpack("<QQ", raw)
    if type_kind(memory, module, inter) != KIND_INTERFACE:
        return None
    iface, concrete = type_name(memory, module, inter), type_name(memory, module, typ)
    if iface is None or concrete is None:
        return None
    return iface, concrete


def itabs_named(memory, module, want):
    """``{itab VA: (interface, concrete)}`` of the module's static itabs ``want`` accepts.

    *want* is ``want(iface, concrete) -> bool``.
    """
    found = {}
    for itab in module.itabs:
        names = itab_names(memory, module, itab)
        if names is not None and want(*names):
            found[itab] = names
    return found


def pair_filter(pairs):
    """A ``want`` predicate accepting exactly the given ``(interface, concrete)`` pairs."""
    wanted = frozenset(pairs)
    return lambda iface, concrete: (iface, concrete) in wanted


# --------------------------------------------------------------------------- interface values


def interface_values(memory, module, itabs, heap_segments=None):
    """Interface values whose itab is one of *itabs* (a mapping as :func:`itabs_named` returns).

    A hit is an 8-aligned word equal to a wanted itab whose next word points into readable
    memory. *heap_segments* (``(start, end)`` VA pairs, e.g. the writable anonymous mappings)
    restricts the search; ``None`` searches every run. *module* is unused today (the wanted
    itabs already carry their names); it keeps the signature stable for dynamic-itab checks.
    """
    hits = []
    for itab, (iface, concrete) in sorted(itabs.items()):
        for word_va in find_aligned(memory, struct.pack("<Q", itab), heap_segments):
            data_ptr = memory.u64(word_va + 8)
            if data_ptr and memory.readable(data_ptr):
                hits.append(InterfaceValue(word_va, itab, iface, concrete, data_ptr))
    hits.sort()
    return hits


__all__ = ["SegmentMemory", "GoModule", "InterfaceValue", "Layout", "LAYOUTS",
           "find_aligned", "pc_headers", "find_module", "find_module_or_reason",
           "decode_module", "type_name", "read_name", "type_kind", "itab_names",
           "itabs_named", "pair_filter", "interface_values"]

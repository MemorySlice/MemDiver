"""Find ``runtime.firstmoduledata`` without symbols and read Go ``_type`` records.

The linker writes the pclntab header (``runtime.pcHeader``) into read-only
module data and stores its address in ``firstmoduledata.pcHeader``, the
first word of the struct, in ``.noptrdata``. So: find the header magic in
the captured read-only module mappings, find that address as an aligned
word in the writable module mappings, decode the candidate struct with the
release's generated layout and keep it only if it is self-consistent --
ordered section bounds, a non-empty types section and, decisively, GC
pointer masks whose bit counts equal the data/bss sizes in words.

:class:`GoTypes` then reads ``_type`` records inside the module's types
section: name, kind, size, pointer bytes, per-word pointer mask, pointer
element and struct fields; :meth:`GoModule.itab_type` resolves an ``itab``.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Dict, Iterator, List, Mapping, Optional, Sequence, Tuple

from memdiver.heap.allocators.golang_meta_layouts import (
    KIND_GC_PROG, KIND_MASK, KIND_NAMES, MIN_METADATA_MINOR, TFLAG_EXTRA_STAR,
    TFLAG_GC_MASK_ON_DEMAND, MetaLayout, meta_layout_for, meta_layouts)
from memdiver.heap.allocators.golang_runtime import go_minor
from memdiver.heap.memory import VaMemory
from memdiver.heap.platform import MappedRegion

_MIN_LC = (1, 2, 4)
_MAX_NAME = 4096
_MAX_FIELDS = 1024
_MAX_LINKS = 1 << 20
_GO_ARCH = {"x86_64": "amd64", "arm64": "arm64"}


def go_arch(platform_arch: str) -> Optional[str]:
    """GOARCH of a MemDiver platform arch (``None``: no generated metadata)."""
    return _GO_ARCH.get(platform_arch)


class Words:
    """Little-/big-endian word reads over a :class:`VaMemory`."""

    def __init__(self, memory: VaMemory):
        self.memory = memory
        self.order = "<" if memory.platform.endianness == "little" else ">"

    def read(self, va: int, length: int) -> Optional[bytes]:
        return self.memory.read(va, length)

    def u64(self, va: int) -> Optional[int]:
        raw = self.memory.read(va, 8)
        return None if raw is None else struct.unpack(self.order + "Q", raw)[0]

    def u32(self, va: int) -> Optional[int]:
        raw = self.memory.read(va, 4)
        return None if raw is None else struct.unpack(self.order + "I", raw)[0]

    def i32s(self, va: int, count: int) -> Optional[Tuple[int, ...]]:
        raw = self.memory.read(va, 4 * count)
        return None if raw is None else struct.unpack(f"{self.order}{count}i", raw)

    def u64s(self, va: int, count: int) -> Optional[Tuple[int, ...]]:
        raw = self.memory.read(va, 8 * count)
        return None if raw is None else struct.unpack(f"{self.order}{count}Q", raw)


# -- the module -----------------------------------------------------------------------


@dataclass(frozen=True)
class GoModule:
    """One validated ``runtime.moduledata`` (the first module: the executable)."""

    va: int
    layout: MetaLayout
    fields: Mapping[str, int]
    pc_header: int
    typelinks: Tuple[int, ...] = ()          # type offsets from ``types``
    itablinks: Tuple[int, ...] = ()          # itab addresses
    data_mask: Tuple[int, int] = (0, 0)      # (bit count, mask VA) over data
    bss_mask: Tuple[int, int] = (0, 0)       # (bit count, mask VA) over bss
    module_name: Optional[str] = None

    def bounds(self, name: str) -> Tuple[int, int]:
        """``(start, end)`` of ``data``, ``bss``, ``noptrdata``, ``noptrbss``, ``types``..."""
        return self.fields[name], self.fields["e" + name]

    def section_of(self, va: int) -> Optional[str]:
        """The global section holding *va* (``data``, ``bss``, ``noptrdata``,
        ``noptrbss``), else ``None``."""
        for name in ("data", "bss", "noptrdata", "noptrbss"):
            lo, hi = self.bounds(name)
            if lo <= va < hi:
                return name
        return None

    def summary(self) -> Dict[str, object]:
        """JSON-safe facts (addresses as ints)."""
        return {"moduledata_va": self.va, "layout": self.layout.name,
                "pc_header": self.pc_header, "types": list(self.bounds("types")),
                "data": list(self.bounds("data")), "bss": list(self.bounds("bss")),
                "typelinks": len(self.typelinks), "itablinks": len(self.itablinks),
                "module_name": self.module_name}


@dataclass
class ModuleSearch:
    """The result of :func:`find_moduledata`: the module, or why there is none."""

    module: Optional[GoModule] = None
    diagnostics: List[str] = field(default_factory=list)
    candidates: int = 0


def find_moduledata(memory: VaMemory, regions: Sequence[MappedRegion],
                    go_version: Optional[str]) -> ModuleSearch:
    """Locate and validate ``firstmoduledata`` in captured module memory.

    With a known Go version only that release's generated layout is tried;
    an unknown version tries every generated layout. Go < 1.20 and an
    architecture without generated metadata are reported, never guessed.
    """
    search = ModuleSearch()
    layouts = _layouts_to_try(memory, go_version, search.diagnostics)
    if not layouts:
        return search
    words = Words(memory)
    headers = {m.pclntab_magic: _pc_headers(memory, regions, m.pclntab_magic) for m in layouts}
    for layout in layouts:
        for header in headers[layout.pclntab_magic]:
            for va in _referrers(memory, regions, header):
                search.candidates += 1
                module = _decode(words, va, layout, header)
                if module is not None:
                    search.module = module
                    return search
    search.diagnostics.append(
        f"Go moduledata not found: {sum(map(len, headers.values()))} pcHeader "
        f"candidate(s), {search.candidates} referencing word(s), none validated")
    return search


def _layouts_to_try(memory: VaMemory, go_version: Optional[str],
                    notes: List[str]) -> Tuple[MetaLayout, ...]:
    arch = go_arch(memory.platform.arch)
    if memory.platform.pointer_size != 8 or arch is None:
        notes.append(f"Go runtime metadata: no generated layout for "
                     f"{memory.platform.arch}/{memory.platform.pointer_size * 8}-bit")
        return ()
    minor = go_minor(go_version)
    if minor is None:
        return meta_layouts(arch)
    if minor < MIN_METADATA_MINOR:
        notes.append(f"Go runtime metadata needs Go >= 1.{MIN_METADATA_MINOR} "
                     f"(moduledata layout); {go_version} is not supported")
        return ()
    layout = meta_layout_for(minor, arch)
    if layout is None:
        notes.append(f"Go runtime metadata: no generated layout for {go_version}")
        return ()
    return (layout,)


def _readonly_modules(regions: Sequence[MappedRegion]) -> List[MappedRegion]:
    return [r for r in regions if r.module_path and r.captured
            and "w" not in r.perms and "x" not in r.perms]


def _writable_modules(regions: Sequence[MappedRegion]) -> List[MappedRegion]:
    return [r for r in regions if r.module_path and r.captured and "w" in r.perms]


def _region_bytes(memory: VaMemory, region: MappedRegion) -> Iterator[Tuple[int, bytes]]:
    whole = memory.read(region.va, region.size)
    if whole is not None:
        yield region.va, whole
        return
    for _off, va, length in memory.view_window_segments(region.va, region.size, "vas"):
        lo, hi = max(va, region.va), min(va + length, region.end)
        data = memory.read(lo, hi - lo) if hi > lo else None
        if data is not None:
            yield lo, data


def _pc_headers(memory: VaMemory, regions: Sequence[MappedRegion], magic: int) -> List[int]:
    """VAs of ``pcHeader``-shaped bytes: magic, two zero pads, minLC, ptrSize 8."""
    order = "<" if memory.platform.endianness == "little" else ">"
    needle = struct.pack(order + "I", magic) + b"\0\0"
    found = []
    for region in _readonly_modules(regions):
        for va, data in _region_bytes(memory, region):
            pos = data.find(needle)
            while pos >= 0:
                if pos % 8 == 0 and data[pos + 6:pos + 8] in (bytes([lc, 8]) for lc in _MIN_LC):
                    found.append(va + pos)
                pos = data.find(needle, pos + 1)
    return found


def _referrers(memory: VaMemory, regions: Sequence[MappedRegion], target: int) -> Iterator[int]:
    order = "<" if memory.platform.endianness == "little" else ">"
    needle = struct.pack(order + "Q", target)
    for region in _writable_modules(regions):
        for va, data in _region_bytes(memory, region):
            pos = data.find(needle)
            while pos >= 0:
                if (va + pos) % 8 == 0:
                    yield va + pos
                pos = data.find(needle, pos + 1)


def _decode(words: Words, va: int, layout: MetaLayout, header: int) -> Optional[GoModule]:
    raw = words.u64s(va, layout.moduledata_size // 8)
    if raw is None:
        return None
    f = {name: raw[off // 8] for name, off in layout.moduledata.items()}
    data_mask = _bitvector(words, va + layout.moduledata["gcdatamask"])
    bss_mask = _bitvector(words, va + layout.moduledata["gcbssmask"])
    if f["pcHeader"] != header or not _consistent(f, data_mask, bss_mask):
        return None
    return GoModule(va=va, layout=layout, fields=f, pc_header=header,
                    typelinks=_slice(words, va + layout.moduledata["typelinks"], 4) or (),
                    itablinks=_slice(words, va + layout.moduledata["itablinks"], 8) or (),
                    data_mask=data_mask, bss_mask=bss_mask,
                    module_name=_string(words, va + layout.moduledata["modulename"]))


def _bitvector(words: Words, va: int) -> Tuple[int, int]:
    n, ptr = words.u32(va), words.u64(va + 8)
    return (n or 0, ptr or 0)


def _consistent(f: Mapping[str, int], data_mask: Tuple[int, int],
                bss_mask: Tuple[int, int]) -> bool:
    ordered = (f["text"] < f["etext"] and f["minpc"] <= f["maxpc"]
               and f["types"] < f["etypes"] and f["noptrdata"] <= f["enoptrdata"]
               and f["data"] <= f["edata"] and f["bss"] <= f["ebss"]
               and f["noptrbss"] <= f["enoptrbss"] and f["enoptrbss"] <= f["end"])
    return (ordered and data_mask[0] == (f["edata"] - f["data"]) // 8
            and bss_mask[0] == (f["ebss"] - f["bss"]) // 8
            and (data_mask[1] != 0 or data_mask[0] == 0)
            and (bss_mask[1] != 0 or bss_mask[0] == 0))


def _slice(words: Words, va: int, width: int) -> Optional[Tuple[int, ...]]:
    ptr, length = words.u64(va), words.u64(va + 8)
    if not ptr or not length or length > _MAX_LINKS:
        return ()
    return words.i32s(ptr, length) if width == 4 else words.u64s(ptr, length)


def _string(words: Words, va: int) -> Optional[str]:
    ptr, length = words.u64(va), words.u64(va + 8)
    if not ptr or not length or length > _MAX_NAME:
        return None
    raw = words.read(ptr, length)
    return raw.decode("utf-8", "replace") if raw is not None else None


# -- _type records ----------------------------------------------------------------------


@dataclass(frozen=True)
class TypeHeader:
    """The fields of one ``_type`` record the reader uses."""

    va: int
    size: int
    ptrbytes: int
    tflag: int
    kind_bits: int
    gcdata: int
    str_off: int

    @property
    def kind(self) -> str:
        index = self.kind_bits & KIND_MASK
        return KIND_NAMES[index] if index < len(KIND_NAMES) else "?"


class GoTypes:
    """Reads ``_type`` records inside one module's types section (cached)."""

    def __init__(self, words: Words, module: GoModule):
        self.words, self.module = words, module
        self.layout = module.layout.types
        self.lo, self.hi = module.bounds("types")
        self._itab_types: Dict[int, Optional[int]] = {}
        self.header = lru_cache(maxsize=None)(self._header)
        self.name = lru_cache(maxsize=None)(self._name)
        self.ptrmask = lru_cache(maxsize=None)(self._ptrmask)
        self.fields = lru_cache(maxsize=None)(self._fields)

    def is_type(self, va: Optional[int]) -> bool:
        """True for an aligned address inside the module's types section."""
        return va is not None and self.lo <= va < self.hi and va % 8 == 0

    def _header(self, va: int) -> Optional[TypeHeader]:
        if not self.is_type(va):
            return None
        lay = self.layout
        raw = self.words.read(va, lay.size)
        if raw is None:
            return None
        order = self.words.order

        def get(off: int, fmt: str) -> int:
            return struct.unpack_from(order + fmt, raw, off)[0]

        return TypeHeader(va, get(lay.size_off, "Q"), get(lay.ptrbytes_off, "Q"),
                          raw[lay.tflag_off], raw[lay.kind_off], get(lay.gcdata_off, "Q"),
                          get(lay.str_off, "i"))

    def _name(self, va: int) -> Optional[str]:
        """The runtime's type string (``*aes.gcmAsm``, ``[]uint8``, ``cipher.AEAD``)."""
        head = self.header(va)
        if head is None:
            return None
        text = _decode_name(self.words, self.lo + head.str_off)
        if text and head.tflag & TFLAG_EXTRA_STAR and text.startswith("*"):
            text = text[1:]
        return text

    def kind(self, va: int) -> Optional[str]:
        head = self.header(va)
        return head.kind if head else None

    def elem(self, va: int) -> Optional[int]:
        """The element type of a pointer, slice or array type."""
        if self.kind(va) not in ("pointer", "slice", "array"):
            return None
        target = self.words.u64(va + self.layout.elem_off)
        return target if self.is_type(target) else None

    def pointee(self, va: int) -> int:
        """*va*'s element type when it is a pointer type, else *va* itself."""
        return (self.elem(va) or va) if self.kind(va) == "pointer" else va

    def _ptrmask(self, va: int) -> Optional[Tuple[int, ...]]:
        """Byte offsets of the pointer words of one value; ``None`` when unknown
        (a GC program, an on-demand mask not built yet, unreadable)."""
        head = self.header(va)
        if head is None:
            return None
        if not head.ptrbytes:
            return ()
        if head.kind_bits & KIND_GC_PROG:
            return None
        mask_va = head.gcdata
        if head.tflag & TFLAG_GC_MASK_ON_DEMAND:
            mask_va = self.words.u64(head.gcdata) or 0
        nwords = head.ptrbytes // 8
        mask = self.words.read(mask_va, (nwords + 7) // 8) if mask_va else None
        if mask is None:
            return None
        return tuple(8 * i for i in range(nwords) if mask[i // 8] >> (i % 8) & 1)

    def _fields(self, va: int) -> Tuple[Tuple[str, int, int], ...]:
        """``(name, offset, type VA)`` of a struct type's fields."""
        if self.kind(va) != "struct":
            return ()
        lay = self.layout
        ptr, count = self.words.u64(va + lay.fields_off), self.words.u64(va + lay.fields_off + 8)
        if not ptr or not count or count > _MAX_FIELDS:
            return ()
        raw = self.words.read(ptr, count * lay.field_size)
        if raw is None:
            return ()
        out = []
        for i in range(count):
            base = i * lay.field_size
            name_va, = struct.unpack_from(self.words.order + "Q", raw, base)
            typ, = struct.unpack_from(self.words.order + "Q", raw, base + lay.field_typ_off)
            off, = struct.unpack_from(self.words.order + "Q", raw, base + lay.field_offset_off)
            out.append((_decode_name(self.words, name_va) or "?", off, typ))
        return tuple(out)

    def field_at(self, va: int, offset: int) -> Optional[Tuple[str, int]]:
        """``(field name, field type)`` of the struct field starting at *offset*."""
        for name, off, typ in self.fields(va):
            if off == offset:
                return name, typ
        return None

    def itab_type(self, itab: int) -> Optional[int]:
        """The dynamic type of an ``itab``, ``None`` unless *itab* is one."""
        if itab not in self._itab_types:
            self._itab_types[itab] = self._check_itab(itab)
        return self._itab_types[itab]

    def _check_itab(self, itab: int) -> Optional[int]:
        if not itab or itab % 8:
            return None
        inter = self.words.u64(itab)
        if not self.is_type(inter) or self.kind(inter or 0) != "interface":
            return None  # only a types-section word can be an itab's inter
        typ = self.words.u64(itab + self.layout.itab_type_off)
        return typ if self.is_type(typ) else None

    def interface_of(self, itab: int) -> Optional[str]:
        """The interface type name of an ``itab`` (``cipher.AEAD``)."""
        return self.name(self.words.u64(itab) or 0) if self.itab_type(itab) else None

    def typelink_names(self) -> Iterator[Tuple[int, Optional[str]]]:
        for off in self.module.typelinks:
            yield self.lo + off, self.name(self.lo + off)


def _decode_name(words: Words, va: int) -> Optional[str]:
    """An ``abi.Name``: flag byte, uvarint length, bytes."""
    head = words.read(va, 1 + 10) if va else None
    if head is None:
        return None
    length = shift = 0
    pos = 1
    while pos < len(head):
        byte = head[pos]
        pos += 1
        length |= (byte & 0x7F) << shift
        if byte < 0x80:
            break
        shift += 7
    if not 0 < length <= _MAX_NAME:
        return None
    text = words.read(va + pos, length)
    return text.decode("utf-8", "replace") if text is not None else None


__all__ = ["Words", "GoModule", "ModuleSearch", "GoTypes", "TypeHeader",
           "find_moduledata", "go_arch"]

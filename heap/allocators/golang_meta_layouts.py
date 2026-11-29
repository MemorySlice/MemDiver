"""Go runtime type-metadata layouts, derived from the generated DWARF records.

The Go heap parser (:mod:`~.golang`) finds spans; reading *what* a heap
object is needs the module metadata too: ``runtime.moduledata`` (types
section, ``typelinks`` / ``itablinks``, the data/bss bounds and their GC
pointer masks), the ``_type`` header (``internal/abi.Type`` from 1.21),
the ``itab`` and the struct/pointer type records. Their field offsets
change between releases (1.21 adds ``inittasks``, 1.24 moves ``bad``,
1.26 adds ``epclntab``), so every offset here is read from the
``golang_layouts_data`` records that ``tools/go_runtime_layouts`` extracts
from real binaries -- none is hand-typed.

Supported: Go >= 1.20 (:data:`MIN_METADATA_MINOR`, the ``0xfffffff1``
pcHeader and the moduledata shape this reader validates). Object typing
needs malloc headers (Go >= 1.22, :data:`MIN_TYPING_MINOR`); older heaps
keep the pointer/type bitmap in ``heapArena.bitmap``, which is not read.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, Iterable, Mapping, Optional, Sequence, Tuple

from memdiver.heap.allocators.golang_layouts_data import LAYOUTS

MIN_METADATA_MINOR = 20
MIN_TYPING_MINOR = 22

#: ``internal/abi`` constants (stable since Go 1.20; ``TFLAG_GC_MASK_ON_DEMAND``
#: exists from 1.24 and the ``KIND_GC_PROG`` bit up to 1.23, both harmless
#: elsewhere because the other releases never set them).
KIND_MASK = 0x1F
KIND_GC_PROG = 0x40
TFLAG_EXTRA_STAR = 0x02
TFLAG_GC_MASK_ON_DEMAND = 0x10

#: ``abi.Kind`` names, indexed by ``Kind_ & KIND_MASK``.
KIND_NAMES: Tuple[str, ...] = (
    "invalid", "bool", "int", "int8", "int16", "int32", "int64", "uint", "uint8",
    "uint16", "uint32", "uint64", "uintptr", "float32", "float64", "complex64",
    "complex128", "array", "chan", "func", "interface", "map", "pointer", "slice",
    "string", "struct", "unsafe.Pointer")

#: Reader attribute -> candidate DWARF member names (old runtime.*, new abi.*).
_MODULEDATA_MEMBERS = (
    "pcHeader", "text", "etext", "minpc", "maxpc", "noptrdata", "enoptrdata", "data",
    "edata", "bss", "ebss", "noptrbss", "enoptrbss", "end", "gcdata", "gcbss", "types",
    "etypes", "rodata", "typelinks", "itablinks", "modulename", "gcdatamask",
    "gcbssmask", "next")
_TYPE_MEMBERS = {"size": ("Size_", "size"), "ptrbytes": ("PtrBytes", "ptrdata"),
                 "tflag": ("TFlag", "tflag"), "kind": ("Kind_", "kind"),
                 "gcdata": ("GCData", "gcdata"), "str": ("Str", "str")}
_STRUCTS = {"type": ("internal/abi.Type", "runtime._type"),
            "itab": ("internal/abi.ITab", "runtime.itab"),
            "structtype": ("internal/abi.StructType", "runtime.structtype"),
            "structfield": ("internal/abi.StructField", "runtime.structfield"),
            "ptrtype": ("internal/abi.PtrType", "runtime.ptrtype")}


@dataclass(frozen=True)
class TypeLayout:
    """Where the ``_type`` / ``itab`` / struct and pointer type fields sit."""

    size: int                 # sizeof(_type): a struct/pointer type's extra fields follow
    size_off: int
    ptrbytes_off: int
    tflag_off: int
    kind_off: int
    gcdata_off: int
    str_off: int
    itab_type_off: int        # itab.Type (the dynamic type)
    elem_off: int             # PtrType.Elem (also SliceType/ArrayType.Elem)
    fields_off: int           # StructType.Fields (a []StructField)
    field_size: int           # sizeof(StructField): Name, Typ, Offset
    field_typ_off: int
    field_offset_off: int


@dataclass(frozen=True)
class MetaLayout:
    """The metadata layout of one Go release family (``name`` = minor range)."""

    name: str
    minors: Tuple[int, ...]
    pclntab_magic: int
    moduledata: Mapping[str, int]       # member -> byte offset
    moduledata_size: int
    types: TypeLayout
    large_type_off: Optional[int]       # mspan.largeType (malloc-header releases)

    @property
    def typing(self) -> bool:
        """True when heap objects carry malloc headers / ``largeType``."""
        return self.large_type_off is not None and min(self.minors) >= MIN_TYPING_MINOR


def _members(record: Mapping[str, Any], struct: str) -> Dict[str, Tuple[int, int]]:
    return {f[0]: (f[1], f[2]) for f in record["structs"][struct]["fields"]}


def _struct(record: Mapping[str, Any], role: str) -> str:
    names = [n for n in _STRUCTS[role] if n in record["structs"]]
    if not names:
        raise KeyError(f"{record['go_version']}: no {role} struct in the generated record")
    return names[0]


def _offset(members: Mapping[str, Tuple[int, int]], names: Iterable[str]) -> int:
    for name in names:
        if name in members:
            return members[name][0]
    raise KeyError(f"none of {tuple(names)} in the generated struct")


def _type_layout(record: Mapping[str, Any]) -> TypeLayout:
    typ = _members(record, _struct(record, "type"))
    field = _members(record, _struct(record, "structfield"))
    return TypeLayout(
        size=record["structs"][_struct(record, "type")]["size"],
        **{f"{attr}_off": _offset(typ, names) for attr, names in _TYPE_MEMBERS.items()},
        itab_type_off=_offset(_members(record, _struct(record, "itab")), ("Type", "_type")),
        elem_off=_offset(_members(record, _struct(record, "ptrtype")), ("Elem", "elem")),
        fields_off=_offset(_members(record, _struct(record, "structtype")),
                           ("Fields", "fields")),
        field_size=record["structs"][_struct(record, "structfield")]["size"],
        field_typ_off=_offset(field, ("Typ", "typ")),
        field_offset_off=_offset(field, ("Offset", "offset")))


def _large_type_off(record: Mapping[str, Any]) -> Optional[int]:
    members = _members(record, "runtime.mspan")
    return members["largeType"][0] if "largeType" in members else None


def _moduledata(record: Mapping[str, Any]) -> Dict[str, int]:
    members = _members(record, "runtime.moduledata")
    return {name: members[name][0] for name in _MODULEDATA_MEMBERS}


def _key(record: Mapping[str, Any]) -> Tuple[Any, ...]:
    return (record["pclntab_magic"], tuple(sorted(_moduledata(record).items())),
            _type_layout(record), _large_type_off(record))


def _minor(record: Mapping[str, Any]) -> int:
    return int(str(record["go_version"]).split(".")[1])


def build_meta_layouts(records: Mapping[str, Mapping[str, Any]],
                       arch: str = "amd64") -> Tuple[MetaLayout, ...]:
    """One :class:`MetaLayout` per distinct layout of *arch*'s records (>= 1.20)."""
    groups: Dict[Tuple[Any, ...], list] = {}
    for record in records.values():
        if record.get("goarch") == arch and _minor(record) >= MIN_METADATA_MINOR \
                and "runtime.moduledata" in record.get("structs", {}):
            groups.setdefault(_key(record), []).append(record)
    return tuple(sorted((_meta(group) for group in groups.values()),
                        key=lambda m: m.minors[0]))


def _meta(group: Sequence[Mapping[str, Any]]) -> MetaLayout:
    first, minors = group[0], tuple(sorted({_minor(r) for r in group}))
    name = f"go1.{minors[0]}" + (f"-1.{minors[-1]}" if len(minors) > 1 else "")
    return MetaLayout(
        name=name, minors=minors, pclntab_magic=int(first["pclntab_magic"]),
        moduledata=_moduledata(first),
        moduledata_size=first["structs"]["runtime.moduledata"]["size"],
        types=_type_layout(first), large_type_off=_large_type_off(first))


_BY_ARCH: Dict[str, Tuple[MetaLayout, ...]] = {}


def meta_layouts(arch: str = "amd64") -> Tuple[MetaLayout, ...]:
    """The generated metadata layouts of *arch*, oldest first (cached)."""
    if arch not in _BY_ARCH:
        _BY_ARCH[arch] = build_meta_layouts(LAYOUTS, arch)
    return _BY_ARCH[arch]


def meta_layout_for(minor: Optional[int], arch: str = "amd64") -> Optional[MetaLayout]:
    """The layout of Go ``1.<minor>``: an exact generated match, else the newest
    layout for a release newer than the data, else ``None`` (unsupported/unknown)."""
    layouts = meta_layouts(arch)
    if minor is None or minor < MIN_METADATA_MINOR or not layouts:
        return None
    exact = next((m for m in layouts if minor in m.minors), None)
    if exact is not None:
        return exact
    newest = layouts[-1]
    return newest if minor > newest.minors[-1] else None


__all__ = [
    "MIN_METADATA_MINOR", "MIN_TYPING_MINOR", "KIND_MASK", "KIND_GC_PROG",
    "TFLAG_EXTRA_STAR", "TFLAG_GC_MASK_ON_DEMAND", "KIND_NAMES", "TypeLayout",
    "MetaLayout", "build_meta_layouts", "meta_layouts", "meta_layout_for",
]

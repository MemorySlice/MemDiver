"""Go runtime version profiles, built from the generated layout data.

``golang_layouts_data.LAYOUTS`` holds one record per ``go1.X.Y/GOARCH``,
extracted from real toolchains by ``tools/go_runtime_layouts/generate.py``
(DWARF struct layouts, the size-class tables read from the binary, runtime
constants, the arena-hint rule and the build's GC experiments). This
module reduces each record to what the symbol-free parser reads
(:class:`GoRelease`) and collapses releases whose facts are identical into
one :class:`RuntimeProfile` with a version range. No offset is hand-typed.

SPAN GEOMETRY (``N = npages * 8192``, ``e = elemsize``) is the one rule
not expressed as data; the generated record only says which variant a
release uses (``experiments``) and its constants are cross-checked:

* legacy (<= 1.21): ``nelems = N // e``;
* allocheaders (1.22-1.25): scan spans with ``e <= 512`` keep their
  pointer bitmap in the last ``N/64`` bytes: ``nelems = (N - N/64) // e``;
  bigger scan objects carry an 8-byte type header at the object start;
* green tea (1.26 default, 1.25 with ``GOEXPERIMENT=greenteagc``): spans
  with ``16 <= e <= 512`` also reserve 128 bytes of inline mark bits
  (``sizeof(runtime.spanInlineMarkBits)``).
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from memdiver.heap.allocators.golang_layouts_data import LAYOUTS

#: Objects up to this size keep pointer bits in the span (1.22+, 64-bit).
MIN_SIZE_FOR_MALLOC_HEADER = 512
MALLOC_HEADER_SIZE = 8
INLINE_MARK_BITS_SIZE = 128
#: Unknown future releases fall into the newest profile up to this minor.
OPEN_ENDED_MAX_MINOR = 99

#: Parser attribute -> ``runtime.mspan`` DWARF member name.
MSPAN_MEMBERS: Mapping[str, str] = {
    "start_addr": "startAddr", "npages": "npages", "freeindex": "freeindex",
    "nelems": "nelems", "alloc_bits": "allocBits", "alloc_count": "allocCount",
    "spanclass": "spanclass", "state": "state", "elemsize": "elemsize",
    "limit": "limit",
}


# -- layouts ------------------------------------------------------------------------


@dataclass(frozen=True)
class Field:
    """One ``mspan`` field: byte offset and width (1, 2 or 8)."""

    offset: int
    width: int


@dataclass(frozen=True)
class MspanLayout:
    """Where the fields the parser reads sit inside ``runtime.mspan``."""

    name: str
    struct_size: int
    freeindex: Field
    nelems: Field
    alloc_bits: Field
    alloc_count: Field
    spanclass: Field
    state: Field
    elemsize: Field
    limit: Field
    start_addr: Field = Field(24, 8)
    npages: Field = Field(32, 8)

    @property
    def read_length(self) -> int:
        """Bytes to read so every field above is inside the record."""
        return max(f.offset + f.width for f in self._fields())

    @property
    def field_key(self) -> Tuple[Field, ...]:
        """The read fields only: equal keys decode records identically."""
        return self._fields()

    def _fields(self) -> Tuple[Field, ...]:
        return (self.freeindex, self.nelems, self.alloc_bits, self.alloc_count,
                self.spanclass, self.state, self.elemsize, self.limit,
                self.start_addr, self.npages)


class SpanGeometry(str, Enum):
    """How a small span's object count follows from its size class."""

    LEGACY = "legacy"
    ALLOC_HEADERS = "allocheaders"
    GREEN_TEA = "greentea"

    def nelems(self, elemsize: int, span_bytes: int, noscan: bool) -> int:
        """Count whole slots after reserving any in-span runtime metadata."""
        return (span_bytes - self._reserve(elemsize, span_bytes, noscan)) // elemsize

    def _reserve(self, elemsize: int, span_bytes: int, noscan: bool) -> int:
        if self is SpanGeometry.LEGACY or elemsize > MIN_SIZE_FOR_MALLOC_HEADER:
            return 0
        bitmap = 0 if noscan else span_bytes // 64
        marks = (INLINE_MARK_BITS_SIZE
                 if self is SpanGeometry.GREEN_TEA and elemsize >= 16 else 0)
        return bitmap + marks


@dataclass(frozen=True)
class SizeClasses:
    """``class_to_size`` / ``class_to_allocnpages`` of one release."""

    to_size: Tuple[int, ...]
    to_allocnpages: Tuple[int, ...]

    @property
    def count(self) -> int:
        return len(self.to_size)


@dataclass(frozen=True)
class ArenaHint:
    """64-bit ``mallocinit`` hint rule: ``i << shift | low`` for ``i <= max_index``."""

    shift: int
    low: int
    max_index: int

    def matches(self, va: int) -> bool:
        mask = (1 << self.shift) - 1
        return (va & mask) == self.low and va >> self.shift <= self.max_index


# -- releases (one generated record each) ----------------------------------------------


@dataclass(frozen=True)
class GoRelease:
    """One ``go1.X.Y/GOARCH`` record reduced to what the parser reads."""

    version: str
    minor: int
    arch: str
    layout: MspanLayout
    geometry: SpanGeometry
    classes: SizeClasses
    page_size: int
    arena_hint: Optional[ArenaHint]
    randomized_heap_base: bool

    @property
    def profile_key(self) -> Tuple[Any, ...]:
        """Group releases by the fields and geometry used to decode spans."""
        return (self.layout.field_key, self.geometry, self.classes, self.page_size)


def _members(record: Mapping[str, Any], struct: str) -> Dict[str, Tuple[int, int]]:
    fields = record["structs"][struct]["fields"]
    return {name: (offset, size) for name, offset, size, _type in fields}


def _layout(record: Mapping[str, Any], name: str = "") -> MspanLayout:
    members = _members(record, "runtime.mspan")
    fields = {attr: Field(*members[dwarf]) for attr, dwarf in MSPAN_MEMBERS.items()}
    return MspanLayout(name=name, struct_size=record["structs"]["runtime.mspan"]["size"],
                       **fields)


def _geometry(record: Mapping[str, Any]) -> SpanGeometry:
    """Choose a span geometry from build flags and validate its constants."""
    experiments, constants = record["experiments"], record["constants"]
    if experiments["greenteagc"]:
        marks = record["structs"]["runtime.spanInlineMarkBits"]["size"]
        _expect(record, "spanInlineMarkBits size", marks, INLINE_MARK_BITS_SIZE)
    if experiments["allocheaders"]:
        _expect(record, "minSizeForMallocHeader",
                constants["min_size_for_malloc_header"], MIN_SIZE_FOR_MALLOC_HEADER)
        _expect(record, "mallocHeaderSize", constants["malloc_header_size"],
                MALLOC_HEADER_SIZE)
    if experiments["greenteagc"]:
        return SpanGeometry.GREEN_TEA
    return SpanGeometry.ALLOC_HEADERS if experiments["allocheaders"] else SpanGeometry.LEGACY


def _expect(record: Mapping[str, Any], what: str, got: int, want: int) -> None:
    if got != want:
        raise ValueError(f"{record['go_version']}/{record['goarch']}: {what} is {got}, "
                         f"the span geometry rules assume {want}")


def _arena_hint(record: Mapping[str, Any]) -> Optional[ArenaHint]:
    hint = record.get("arena_hint")
    return None if hint is None else ArenaHint(hint["shift"], hint["low"], hint["max_index"])


def release_from_record(record: Mapping[str, Any]) -> GoRelease:
    """Read a generated toolchain record and check its geometry constants."""
    tables = record["tables"]
    return GoRelease(
        version=record["go_version"], minor=_minor(record["go_version"]),
        arch=record["goarch"], layout=_layout(record), geometry=_geometry(record),
        classes=SizeClasses(tuple(tables["class_to_size"]),
                            tuple(tables["class_to_allocnpages"])),
        page_size=record["constants"]["page_size"], arena_hint=_arena_hint(record),
        randomized_heap_base=bool(record["experiments"]["randomizedheapbase"]))


def _minor(version: str) -> int:
    return int(version.split(".")[1])


# -- profiles (identical releases collapsed) ---------------------------------------------


@dataclass(frozen=True)
class RuntimeProfile:
    """One Go release family: ``mspan`` layout, span geometry, size classes."""

    name: str
    min_minor: int
    max_minor: int
    layout: MspanLayout
    geometry: SpanGeometry
    classes: Optional[SizeClasses] = None
    versions: Tuple[str, ...] = ()
    arches: Tuple[str, ...] = ()

    @property
    def malloc_headers(self) -> bool:
        """Check whether the profile supports in-object malloc type headers."""
        return self.geometry is not SpanGeometry.LEGACY

    def covers(self, minor: int) -> bool:
        return self.min_minor <= minor <= self.max_minor


def _range_name(minors: Sequence[int]) -> str:
    lo, hi = min(minors), max(minors)
    return f"go1.{lo}" if lo == hi else f"go1.{lo}-1.{hi}"


def _group(releases: Sequence[GoRelease],
           key: Callable[[GoRelease], Any]) -> List[List[GoRelease]]:
    """Releases grouped by *key*, groups ordered by their oldest minor."""
    groups: Dict[Any, List[GoRelease]] = {}
    for release in releases:
        groups.setdefault(key(release), []).append(release)
    return sorted(groups.values(), key=lambda g: min(r.minor for r in g))


def _named_layouts(releases: Sequence[GoRelease]) -> Dict[Tuple[Field, ...], MspanLayout]:
    """One named layout per distinct field set (largest struct size wins)."""
    out = {}
    for group in _group(releases, lambda r: r.layout.field_key):
        base = max((r.layout for r in group), key=lambda lay: lay.struct_size)
        name = _range_name([r.minor for r in group])
        out[base.field_key] = MspanLayout(name, base.struct_size, *base.field_key)
    return out


def build_profiles(records: Mapping[str, Mapping[str, Any]]) -> Tuple[RuntimeProfile, ...]:
    """Collapse the generated *records* into profiles, oldest first.

    The newest profile stays open-ended (``max_minor = 99``) so a release
    newer than the data still gets a default; validation decides anyway.
    """
    releases = [release_from_record(r) for r in records.values()]
    layouts = _named_layouts(releases)
    groups = _group(releases, lambda r: r.profile_key)
    profiles = [_profile(group, layouts) for group in groups]
    if profiles:
        last = profiles[-1]
        profiles[-1] = RuntimeProfile(last.name, last.min_minor, OPEN_ENDED_MAX_MINOR,
                                      last.layout, last.geometry, last.classes,
                                      last.versions, last.arches)
    return tuple(profiles)


def _profile(group: Sequence[GoRelease],
             layouts: Mapping[Tuple[Field, ...], MspanLayout]) -> RuntimeProfile:
    first, minors = group[0], [r.minor for r in group]
    return RuntimeProfile(
        name=_range_name(minors), min_minor=min(minors), max_minor=max(minors),
        layout=layouts[first.layout.field_key], geometry=first.geometry,
        classes=first.classes,
        versions=tuple(sorted({r.version for r in group}, key=_minor)),
        arches=tuple(sorted({r.arch for r in group})))


def arena_hints(records: Mapping[str, Mapping[str, Any]]) -> Dict[str, Tuple[ArenaHint, ...]]:
    """Collect distinct arena-hint rules by Go architecture."""
    out: Dict[str, List[ArenaHint]] = {}
    for record in records.values():
        hint = _arena_hint(record)
        if hint is not None and hint not in out.setdefault(record["goarch"], []):
            out[record["goarch"]].append(hint)
    return {arch: tuple(hints) for arch, hints in sorted(out.items())}


def releases() -> Tuple[GoRelease, ...]:
    """Every generated release record, decoded."""
    return tuple(release_from_record(r) for r in LAYOUTS.values())


PROFILES: Tuple[RuntimeProfile, ...] = build_profiles(LAYOUTS)
ARENA_HINTS: Dict[str, Tuple[ArenaHint, ...]] = arena_hints(LAYOUTS)


def layout_for_minor(minor: int) -> MspanLayout:
    """The ``mspan`` layout of Go ``1.<minor>`` (``KeyError`` when unknown)."""
    profile = next((p for p in PROFILES if p.covers(minor)), None)
    if profile is None:
        raise KeyError(f"go1.{minor}: no generated layout")
    return profile.layout


__all__ = [
    "MIN_SIZE_FOR_MALLOC_HEADER", "MALLOC_HEADER_SIZE", "INLINE_MARK_BITS_SIZE",
    "MSPAN_MEMBERS", "Field", "MspanLayout", "SpanGeometry", "SizeClasses",
    "ArenaHint", "GoRelease", "RuntimeProfile", "PROFILES", "ARENA_HINTS",
    "build_profiles", "arena_hints", "release_from_record", "releases",
    "layout_for_minor",
]

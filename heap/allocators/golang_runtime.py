"""Go runtime heap facts for a symbol-free parser (64-bit, Go 1.18-1.26).

Pure data and rules, no dump access: the size-class tables, the ``mspan``
field layouts per Go release, the span geometry rules (how ``nelems`` and
``limit`` follow from the size class), the ``mspan`` validation rules, the
allocation-state rule of one object slot, and the ``.go.buildinfo`` header.

The generated ``mspan`` layouts, size-class tables, and arena-hint rules
come from
:mod:`~.golang_profiles`, which builds them from the generated
``golang_layouts_data`` module (DWARF + symbol bytes of real linux/amd64
and linux/arm64 binaries, one per Go minor 1.18-1.26; see
``tools/go_runtime_layouts/README.md``). The go1.22 layout is also
confirmed on real dumps: the stripped go1.22.2 gocryptfs daemons of the
v2b/v2c captures. The geometry rules (see :class:`SpanGeometry`) come from
``mheap.initSpan`` / ``mcentral.grow`` / ``mcache.allocLarge``.

``limit`` is ``start + (N // e) * e`` up to 1.22 and ``start + nelems * e``
from 1.23; both are accepted. A large span (size class 0) holds one
object, ``elemsize == N`` and ``limit = start + requested size``. A manual
span (state 2: goroutine stacks, GC work buffers) has ``nelems == 0`` and
``limit == start + N``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal, Optional, Sequence, Tuple

from memdiver.heap.allocators.golang_profiles import (
    ARENA_HINTS, INLINE_MARK_BITS_SIZE, MALLOC_HEADER_SIZE, MIN_SIZE_FOR_MALLOC_HEADER,
    PROFILES, Field, MspanLayout, RuntimeProfile, SizeClasses, SpanGeometry,
    layout_for_minor)

# Cross-checked against every generated record by tests/test_go_runtime_layouts.py.
PAGE_SIZE = 8192
MAX_SMALL_SIZE = 32768
#: ``1 <= npages <= MAX_SPAN_PAGES`` (8 GiB) before the arena-bounds check.
MAX_SPAN_PAGES = 1 << 20

SPAN_DEAD, SPAN_IN_USE, SPAN_MANUAL = 0, 1, 2

#: Size classes of the newest profile; every generated release agrees today
#: and :func:`span_violations` takes a profile's own table when given one.
DEFAULT_CLASSES: SizeClasses = next(
    p.classes for p in reversed(PROFILES) if p.classes is not None)
CLASS_TO_SIZE: Tuple[int, ...] = DEFAULT_CLASSES.to_size
CLASS_TO_ALLOCNPAGES: Tuple[int, ...] = DEFAULT_CLASSES.to_allocnpages
NUM_SIZE_CLASSES = DEFAULT_CLASSES.count

BUILDINFO_MAGIC = b"\xff Go buildinf:"
_BUILDINFO_HEADER = 32
_FLAG_INLINE_STRINGS = 0x2
_GO_MINOR = re.compile(r"go1\.(\d+)")


# -- rule names (what a rejected record violated) ------------------------------

OUTSIDE_ARENA = "outside_arena"
UNALIGNED_START = "unaligned_start"
NPAGES_RANGE = "npages_range"
BAD_STATE = "bad_state"
BAD_SIZECLASS = "bad_sizeclass"
ELEMSIZE_MISMATCH = "elemsize_mismatch"
NPAGES_MISMATCH = "npages_mismatch"
NELEMS_MISMATCH = "nelems_mismatch"
LIMIT_MISMATCH = "limit_mismatch"
COUNT_OVERFLOW = "count_overflow"

ALLOCATED, FREE, UNKNOWN = "allocated", "free", "unknown"


# -- layouts and profiles (generated; see golang_profiles) -------------------------

LAYOUT_GO118: MspanLayout = layout_for_minor(18)
LAYOUT_GO121: MspanLayout = layout_for_minor(21)
LAYOUT_GO122: MspanLayout = layout_for_minor(22)
MAX_READ_LENGTH = max(p.layout.read_length for p in PROFILES)


def profile_for_minor(minor: Optional[int]) -> Optional[RuntimeProfile]:
    """Return the profile for Go ``1.<minor>``, or ``None`` if no profile covers it."""
    if minor is None:
        return None
    return next((p for p in PROFILES if p.covers(minor)), None)


# -- span records ---------------------------------------------------------------------


@dataclass(frozen=True)
class GoSpan:
    """One decoded ``mspan`` record (``va`` = the record's own address).

    ``alloc_bits`` holds the bytes behind the ``allocBits`` pointer when
    they were captured; ``source`` says how the record was found
    (``"table"``: the ``heapArena.spans`` index, ``"scan"``: memory scan).
    """

    va: int
    start: int
    npages: int
    spanclass: int
    state: int
    elemsize: int
    nelems: int
    freeindex: int
    alloc_count: int
    alloc_bits_va: int
    limit: int
    alloc_bits: Optional[bytes] = None
    source: str = "scan"

    @property
    def sizeclass(self) -> int:
        return self.spanclass >> 1

    @property
    def noscan(self) -> bool:
        return bool(self.spanclass & 1)

    @property
    def span_bytes(self) -> int:
        return self.npages * PAGE_SIZE

    @property
    def end(self) -> int:
        return self.start + self.span_bytes

    @property
    def kind(self) -> str:
        """``manual`` (stacks), ``large`` (size class 0) or ``small``."""
        if self.state == SPAN_MANUAL:
            return "manual"
        return "large" if self.sizeclass == 0 else "small"

    @property
    def object_size(self) -> int:
        """Return the slot stride in bytes. Use the span size when ``elemsize`` is zero."""
        return self.elemsize if self.elemsize > 0 else self.span_bytes

    @property
    def object_count(self) -> int:
        if self.kind == "manual":
            return self.span_bytes // self.object_size
        return self.nelems

    def contains(self, va: int) -> bool:
        return self.start <= va < self.end

    def index_of(self, va: int) -> Optional[int]:
        """Return the slot index for *va*, or ``None`` outside the object slots."""
        if not self.contains(va):
            return None
        index = (va - self.start) // self.object_size
        return index if index < self.object_count else None

    def slot_state(self, index: int) -> str:
        """Classify a slot using the allocation cursor and captured bitmap.

        Return ``unknown`` for manual spans, invalid indices, or slots
        whose state needs a bitmap byte that is unavailable.
        """
        if self.kind == "manual" or not 0 <= index < self.object_count:
            return UNKNOWN
        if index < self.freeindex:
            return ALLOCATED
        bits = self.alloc_bits
        if bits is None or index // 8 >= len(bits):
            return UNKNOWN
        return ALLOCATED if bits[index // 8] >> (index % 8) & 1 else FREE

    def header_length(self, profile: Optional[RuntimeProfile]) -> int:
        """Return the size of the type header in bytes, or zero when it is absent."""
        has_header = (profile is not None and profile.malloc_headers
                      and self.kind == "small" and not self.noscan
                      and self.elemsize > MIN_SIZE_FOR_MALLOC_HEADER)
        return MALLOC_HEADER_SIZE if has_header else 0


def decode_mspan(raw: bytes, va: int, layout: MspanLayout,
                 little_endian: bool = True) -> Optional[GoSpan]:
    """Decode the span fields using *layout*. Return ``None`` if *raw* is too short."""
    if len(raw) < layout.read_length:
        return None
    order: Literal["little", "big"] = "little" if little_endian else "big"

    def get(f: Field) -> int:
        return int.from_bytes(raw[f.offset:f.offset + f.width], order)

    return GoSpan(
        va=va, start=get(layout.start_addr), npages=get(layout.npages),
        spanclass=get(layout.spanclass), state=get(layout.state),
        elemsize=get(layout.elemsize), nelems=get(layout.nelems),
        freeindex=get(layout.freeindex), alloc_count=get(layout.alloc_count),
        alloc_bits_va=get(layout.alloc_bits), limit=get(layout.limit))


# -- validation -------------------------------------------------------------------------

#: ``(start, end)`` of one writable arena mapping.
ArenaRange = Tuple[int, int]


def profile_violations(span: GoSpan, arenas: Sequence[ArenaRange],
                       profile: RuntimeProfile) -> Tuple[str, ...]:
    """:func:`span_violations` with *profile*'s geometry and size classes."""
    return span_violations(span, arenas, profile.geometry, profile.classes)


def span_violations(span: GoSpan, arenas: Sequence[ArenaRange],
                    geometry: SpanGeometry,
                    classes: Optional[SizeClasses] = None) -> Tuple[str, ...]:
    """Report failed checks for an in-use or manual span. An empty tuple means it passed."""
    classes = classes or DEFAULT_CLASSES
    broken = list(_placement_violations(span, arenas))
    if span.state not in (SPAN_IN_USE, SPAN_MANUAL):
        broken.append(BAD_STATE)
    elif span.state == SPAN_MANUAL:
        broken.extend(_manual_violations(span))
    elif span.sizeclass >= classes.count:
        broken.append(BAD_SIZECLASS)
    elif span.sizeclass == 0:
        broken.extend(_large_violations(span))
    else:
        broken.extend(_small_violations(span, geometry, classes))
    return tuple(broken)


def _placement_violations(span: GoSpan, arenas: Sequence[ArenaRange]) -> Tuple[str, ...]:
    broken = []
    if span.start % PAGE_SIZE:
        broken.append(UNALIGNED_START)
    if not 1 <= span.npages <= MAX_SPAN_PAGES:
        broken.append(NPAGES_RANGE)
    elif not any(lo <= span.start and span.end <= hi for lo, hi in arenas):
        broken.append(OUTSIDE_ARENA)
    return tuple(broken)


def _small_violations(span: GoSpan, geometry: SpanGeometry,
                      classes: SizeClasses) -> Tuple[str, ...]:
    elemsize = classes.to_size[span.sizeclass]
    if span.elemsize != elemsize:
        return (ELEMSIZE_MISMATCH,)
    broken = []
    if span.npages != classes.to_allocnpages[span.sizeclass]:
        broken.append(NPAGES_MISMATCH)
    nelems = geometry.nelems(elemsize, span.span_bytes, span.noscan)
    if span.nelems != nelems:
        broken.append(NELEMS_MISMATCH)
    limits = (span.start + nelems * elemsize,
              span.start + span.span_bytes // elemsize * elemsize)
    if span.limit not in limits:
        broken.append(LIMIT_MISMATCH)
    return tuple(broken) + _count_violations(span, nelems)


def _large_violations(span: GoSpan) -> Tuple[str, ...]:
    broken = []
    if span.elemsize != span.span_bytes:
        broken.append(ELEMSIZE_MISMATCH)
    if span.nelems != 1:
        broken.append(NELEMS_MISMATCH)
    if not span.end - PAGE_SIZE < span.limit <= span.end:
        broken.append(LIMIT_MISMATCH)
    return tuple(broken) + _count_violations(span, 1)


def _manual_violations(span: GoSpan) -> Tuple[str, ...]:
    broken = []
    if span.spanclass != 0:
        broken.append(BAD_SIZECLASS)
    if span.elemsize and (span.elemsize > span.span_bytes
                          or span.span_bytes % span.elemsize):
        broken.append(ELEMSIZE_MISMATCH)
    if span.nelems != 0:
        broken.append(NELEMS_MISMATCH)
    if span.limit != span.end:
        broken.append(LIMIT_MISMATCH)
    return tuple(broken)


def _count_violations(span: GoSpan, nelems: int) -> Tuple[str, ...]:
    if span.alloc_count > nelems or span.freeindex > nelems:
        return (COUNT_OVERFLOW,)
    return ()


# -- arena hints and buildinfo ----------------------------------------------------------


def is_arena_hint(va: int, arch: Optional[str] = None) -> bool:
    """True when *va* is one of the 64-bit Go runtime's arena hint addresses.

    The rules are the generated per-GOARCH ``mallocinit`` hints
    (``i<<40 | 0x00c0<<32`` on amd64, ``i<<40 | 0x0040<<32`` on arm64);
    *arch* restricts the check to one GOARCH, ``None`` accepts any. Go 1.26
    randomizes the heap base by default (``randomizedheapbase64``), so its
    arenas usually match no hint and are found by span validation instead.
    """
    hints = ARENA_HINTS.get(arch, ()) if arch else _ALL_HINTS
    return any(hint.matches(va) for hint in hints)


_ALL_HINTS = tuple(dict.fromkeys(h for hints in ARENA_HINTS.values() for h in hints))


def heap_arena_bytes(os_name: str) -> int:
    """``heapArenaBytes``: 4 MiB on 64-bit Windows, 64 MiB elsewhere."""
    return 4 << 20 if os_name == "windows" else 64 << 20


def _uvarint(blob: bytes, pos: int) -> Tuple[Optional[int], int]:
    value = shift = 0
    while pos < len(blob) and shift < 64:
        byte = blob[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if byte < 0x80:
            return value, pos
        shift += 7
    return None, pos


def parse_buildinfo(blob: bytes) -> Optional[str]:
    """Go version string of a ``.go.buildinfo`` header starting *blob*.

    Only the Go 1.18+ inline-string form is decoded; the older pointer
    form (and anything malformed) answers ``None``.
    """
    if not blob.startswith(BUILDINFO_MAGIC) or len(blob) <= _BUILDINFO_HEADER:
        return None
    if not blob[len(BUILDINFO_MAGIC) + 1] & _FLAG_INLINE_STRINGS:
        return None
    length, pos = _uvarint(blob, _BUILDINFO_HEADER)
    if length is None or not 0 < length <= 64 or pos + length > len(blob):
        return None
    text = blob[pos:pos + length]
    return text.decode("ascii") if text.isascii() and b"go" in text else None


def go_minor(version: Optional[str]) -> Optional[int]:
    """``22`` for ``"go1.22.2"`` (also ``devel go1.23-...``); else ``None``."""
    match = _GO_MINOR.search(version or "")
    return int(match.group(1)) if match else None


__all__ = [
    "PAGE_SIZE", "NUM_SIZE_CLASSES", "CLASS_TO_SIZE", "CLASS_TO_ALLOCNPAGES",
    "SPAN_DEAD", "SPAN_IN_USE", "SPAN_MANUAL", "MAX_SPAN_PAGES",
    "Field", "MspanLayout", "SpanGeometry", "RuntimeProfile", "PROFILES",
    "SizeClasses", "DEFAULT_CLASSES", "profile_violations", "MIN_SIZE_FOR_MALLOC_HEADER",
    "MALLOC_HEADER_SIZE", "INLINE_MARK_BITS_SIZE", "MAX_SMALL_SIZE",
    "LAYOUT_GO118", "LAYOUT_GO121", "LAYOUT_GO122", "MAX_READ_LENGTH",
    "GoSpan", "decode_mspan", "span_violations", "profile_for_minor",
    "is_arena_hint", "heap_arena_bytes", "parse_buildinfo", "go_minor",
    "BUILDINFO_MAGIC", "ALLOCATED", "FREE", "UNKNOWN",
    "OUTSIDE_ARENA", "UNALIGNED_START", "NPAGES_RANGE", "BAD_STATE",
    "BAD_SIZECLASS", "ELEMSIZE_MISMATCH", "NPAGES_MISMATCH", "NELEMS_MISMATCH",
    "LIMIT_MISMATCH", "COUNT_OVERFLOW",
]

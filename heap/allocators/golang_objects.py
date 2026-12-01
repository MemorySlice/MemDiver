"""Identify the ``_type`` and pointer words for heap slots in Go 1.22 and later.

Go 1.22 replaced the arena-wide heap bitmap with per-object metadata
(``allocheaders``), which this module reads:

* a small **scan** slot over 512 bytes starts with a malloc header, the
  ``*_type`` of its value (``TYPE_MALLOC_HEADER``);
* a **large** scan span stores the type in ``mspan.largeType``
  (``TYPE_LARGE``);
* a small scan slot up to 512 bytes has no type, only one pointer bit per
  word in the bitmap at the end of its span (``TYPE_HEAP_BITS``); green-tea
  spans keep their inline mark bits after that bitmap;
* a **noscan** slot holds no pointers and records nothing but its span
  class (``TYPE_NOSCAN``); a manual span is a goroutine stack or runtime
  buffer (``TYPE_STACK``).

Interface words name the slot they point at: an ``iface`` is ``(itab,
data)`` and an ``eface`` ``(type, data)``; the data word of a pointer-
typed value points at the pointee. :func:`interface_values` lists them.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Dict, Iterator, List, Optional, Tuple

import numpy as np

from memdiver.heap.allocators.golang_moduledata import GoTypes, Words
from memdiver.heap.allocators.golang_profiles import (
    INLINE_MARK_BITS_SIZE, MALLOC_HEADER_SIZE, MIN_SIZE_FOR_MALLOC_HEADER, SpanGeometry)
from memdiver.heap.allocators.golang_runtime import ALLOCATED, PAGE_SIZE, GoSpan

#: :attr:`SlotType.source` values.
TYPE_MALLOC_HEADER = "malloc_header"
TYPE_LARGE = "large_type"
TYPE_HEAP_BITS = "heap_bits"
TYPE_NOSCAN = "noscan"
TYPE_STACK = "stack"
TYPE_IFACE = "iface"
TYPE_EFACE = "eface"
TYPE_FIELD = "field"
TYPE_UNKNOWN = "unknown"

#: Largest object read in one piece when scanning for words.
MAX_OBJECT_READ = 1 << 24


@dataclass(frozen=True)
class SlotType:
    """The type knowledge of one heap slot.

    ``name`` is the runtime type string of the value (``aes.gcmAsm``),
    ``source`` how it is known; ``via`` names the interface or struct field
    that named it (inferred sources only). ``pointer_offsets`` are the
    slot-relative byte offsets of pointer words, ``()`` for a slot without
    pointers and ``None`` when unknown. ``base`` is where the value starts
    (8 past a malloc header).
    """

    source: str
    name: Optional[str] = None
    type_va: Optional[int] = None
    via: Optional[str] = None
    pointer_offsets: Optional[Tuple[int, ...]] = None
    base: int = 0

    @property
    def named(self) -> bool:
        return self.name is not None


@dataclass(frozen=True)
class InterfaceValue:
    """One ``(itab|type, data)`` word pair inside a heap slot."""

    holder: int              # VA of the itab/type word
    slot: int                # start of the slot holding it
    interface: Optional[str]  # ``cipher.AEAD`` (``None`` for an eface)
    dynamic: Optional[str]   # dynamic type string (``*aes.gcmAsm``)
    dynamic_va: int
    data: int                # the data word


#: The type knowledge of every slot of a kind that records no type.
_STACK_SLOT = SlotType(TYPE_STACK)
_NOSCAN_SLOT = SlotType(TYPE_NOSCAN, pointer_offsets=())


class ObjectTyper:
    """Types heap slots of one :class:`~.golang.GoHeap`.

    Each slot is typed once (:meth:`slot_type` is asked by the walk, the
    chunk attributes, the summary and the slot consensus) and each
    ``(type, base, size)`` pointer-offset expansion is built once."""

    def __init__(self, heap, words: Words, types: GoTypes, large_type_off: int):
        self.heap, self.words, self.types = heap, words, types
        self.large_type_off = large_type_off
        self.green_tea = heap.profile is not None and heap.profile.geometry is SpanGeometry.GREEN_TEA
        self._bits: Dict[int, Optional[np.ndarray]] = {}
        self._slots: Dict[Tuple[int, int], SlotType] = {}
        self._pointers: Dict[Tuple[int, int, int], Optional[Tuple[int, ...]]] = {}

    # -- one slot ------------------------------------------------------------------

    def slot_type(self, obj, head: Optional[bytes] = None) -> SlotType:
        """The allocator-recorded type of *obj* (a :class:`~.golang.GoObject`).

        *head* is optional: the slot's captured first bytes when the caller
        already read them, so a malloc header is not read a second time."""
        span = obj.span
        if span.kind == "manual":
            return _STACK_SLOT
        if span.noscan:
            return _NOSCAN_SLOT
        key = (span.va, obj.start)
        slot = self._slots.get(key)
        if slot is None:
            slot = self._slots[key] = self._scan_slot_type(obj, head)
        return slot

    def _scan_slot_type(self, obj, head: Optional[bytes]) -> SlotType:
        span = obj.span
        if span.kind == "large":
            return self._typed(TYPE_LARGE, self.words.u64(span.va + self.large_type_off),
                               0, span.limit - span.start)
        if span.elemsize > MIN_SIZE_FOR_MALLOC_HEADER:
            return self._typed(TYPE_MALLOC_HEADER, self._first_word(obj.start, head),
                               MALLOC_HEADER_SIZE, obj.size)
        return SlotType(TYPE_HEAP_BITS, pointer_offsets=self._heap_bits(obj))

    def _first_word(self, va: int, head: Optional[bytes]) -> Optional[int]:
        if head is not None and len(head) >= 8:
            return int(struct.unpack_from(self.words.order + "Q", head)[0])
        return self.words.u64(va)

    def _typed(self, source: str, type_va: Optional[int], base: int, size: int) -> SlotType:
        if type_va is None or not self.types.is_type(type_va):
            return SlotType(source, base=base)
        return SlotType(source, self.types.name(type_va), type_va,
                        pointer_offsets=self.value_pointers(type_va, base, size), base=base)

    def value_pointers(self, type_va: int, base: int, size: int) -> Optional[Tuple[int, ...]]:
        """Pointer offsets of values of *type_va* repeated from *base* up to *size*."""
        key = (type_va, base, size)
        if key not in self._pointers:
            self._pointers[key] = self._value_pointers(type_va, base, size)
        return self._pointers[key]

    def _value_pointers(self, type_va: int, base: int, size: int) -> Optional[Tuple[int, ...]]:
        head = self.types.header(type_va)
        mask = self.types.ptrmask(type_va)
        if head is None or mask is None or head.size == 0:
            return None
        out: List[int] = []
        for start in range(base, size, head.size):
            out.extend(start + off for off in mask if start + off + 8 <= size)
        return tuple(out)

    def _heap_bits(self, obj) -> Optional[Tuple[int, ...]]:
        bits = self.span_bits(obj.span)
        if bits is None:
            return None
        first = (obj.start - obj.span.start) // 8
        words = bits[first:first + obj.size // 8]
        return tuple(int(i) * 8 for i in np.flatnonzero(words))

    def span_bits(self, span: GoSpan) -> Optional[np.ndarray]:
        """One pointer bit per word of a small scan span (``None`` if not captured)."""
        if span.va not in self._bits:
            self._bits[span.va] = self._read_bits(span)
        return self._bits[span.va]

    def _read_bits(self, span: GoSpan) -> Optional[np.ndarray]:
        size = span.npages * PAGE_SIZE
        nbytes = size // 64
        start = span.start + size - nbytes
        if self.green_tea and span.elemsize >= 16:
            start -= INLINE_MARK_BITS_SIZE
        raw = self.words.read(start, nbytes)
        if raw is None:
            return None
        return np.unpackbits(np.frombuffer(raw, np.uint8), bitorder="little")

    # -- interface words -----------------------------------------------------------

    def iface_target(self, first_word: int) -> Optional[Tuple[str, int, Optional[str], str]]:
        """``(source, dynamic type, interface name, dynamic name)`` when *first_word*
        is an ``itab`` (``iface``) or a module ``_type`` (``eface``)."""
        dyn = self.types.itab_type(first_word)
        if dyn is not None:
            return (TYPE_IFACE, dyn, self.types.interface_of(first_word),
                    self.types.name(dyn) or "?")
        if self.types.is_type(first_word) and self.types.name(first_word):
            return TYPE_EFACE, first_word, None, self.types.name(first_word) or "?"
        return None

    def interface_values(self, live_only: bool = True) -> Iterator[InterfaceValue]:
        """Every non-empty-interface ``(itab, data)`` pair in the heap's scan slots.

        An eface's type word is too common (every boxed value) to list here;
        reachability uses both kinds to name the slots they point at."""
        for span in self.heap.spans:
            if span.kind == "manual" or span.noscan:
                continue
            for obj in self.heap.iter_objects(span):
                if live_only and obj.alloc_state != ALLOCATED:
                    continue
                yield from self._slot_interfaces(obj)

    def _slot_interfaces(self, obj) -> Iterator[InterfaceValue]:
        start, size = self.extent(obj)
        raw = self.words.read(start, min(size, MAX_OBJECT_READ))
        if raw is None:
            return
        offsets = self.slot_type(obj).pointer_offsets
        words = np.frombuffer(raw, dtype=self.words.order + "u8", count=len(raw) // 8)
        # The compiler marks only an interface's data word as a pointer (the
        # itab/type word points outside the heap), so look one word back.
        data_words = range(1, len(words)) if offsets is None else (o // 8 for o in offsets)
        for index in data_words:
            if not 0 < index < len(words) or not words[index - 1]:
                continue
            target = self.iface_target(int(words[index - 1]))
            if target is not None and target[0] == TYPE_IFACE:
                yield InterfaceValue(start + 8 * (index - 1), start, target[2], target[3],
                                     target[1], int(words[index]))

    def extent(self, obj) -> Tuple[int, int]:
        """``(start, size)`` of a slot, a large span's object up to its limit."""
        span = obj.span
        return (span.start, span.limit - span.start) if span.kind == "large" else (obj.start, obj.size)


__all__ = [
    "SlotType", "InterfaceValue", "ObjectTyper", "TYPE_MALLOC_HEADER", "TYPE_LARGE",
    "TYPE_HEAP_BITS", "TYPE_NOSCAN", "TYPE_STACK", "TYPE_IFACE", "TYPE_EFACE",
    "TYPE_FIELD", "TYPE_UNKNOWN", "MAX_OBJECT_READ",
]

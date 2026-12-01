"""Which Go heap slots are reachable from the module's globals, and how.

The roots are the pointer words of ``.data`` and ``.bss``, read from the
module's ``gcdatamask`` / ``gcbssmask`` (one bit per word, exactly what
the GC scans). A breadth-first walk follows each heap slot's pointer words
(malloc-header / ``largeType`` masks, span heap bits; no words for noscan;
every word when the mask is unknown). Goroutine stacks are *not* roots:
their frames need the pclntab stack maps, so a slot referenced only from a
stack is reported unreachable.

Every reached slot keeps the edge that reached it first (so the path back
to a root is a shortest one) and, when the edge names it, the inferred
type: an ``iface`` / ``eface`` word pair names its data word's target, a
typed parent's struct field names a pointer or slice target.
:meth:`GoReachability.anchor` turns that into a label: the nearest typed
slot on the path plus the hops down to the slot (``cryptocore.CryptoCore
->AEADCipher``, or ``bss+0x1a0->+0x18`` when nothing on the path is typed).
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from typing import Callable, Deque, Dict, Iterator, List, Optional, Tuple

import numpy as np

from memdiver.heap.allocators.golang_moduledata import GoModule, GoTypes
from memdiver.heap.allocators.golang_objects import (
    MAX_OBJECT_READ, TYPE_FIELD, ObjectTyper, SlotType)

#: Walk budget: slots visited and bytes read before the walk stops (and says so).
MAX_REACH_SLOTS = 1_000_000
MAX_REACH_BYTES = 1 << 30
_MAX_FIELD_DEPTH = 8
_POINTER_KINDS = frozenset({"pointer", "slice", "unsafe.Pointer", "map", "chan", "func", "string"})


@dataclass(frozen=True)
class Edge:
    """The pointer word that first reached a slot.

    ``parent`` is the parent slot's start, ``None`` for a global root (then
    ``section`` is ``data`` / ``bss`` and ``offset`` the word's offset in
    it); ``offset`` is otherwise the word's offset in the parent slot.
    ``into`` is how far into the target slot the pointer points; ``hop``
    names the word (struct field path, interface) when known.
    """

    parent: Optional[int]
    word_va: int
    offset: int
    into: int
    section: Optional[str] = None
    hop: Optional[str] = None


@dataclass
class GoReachability:
    """The result of :func:`walk_from_globals`."""

    edges: Dict[int, Edge] = field(default_factory=dict)
    inferred: Dict[int, SlotType] = field(default_factory=dict)
    own_names: Dict[int, str] = field(default_factory=dict)
    stats: Dict[str, int] = field(default_factory=dict)
    truncated: bool = False

    def reachable(self, start: int) -> bool:
        return start in self.edges

    def path(self, start: int) -> List[Edge]:
        """The edges from a root down to *start* (empty when unreachable)."""
        chain: List[Edge] = []
        node: Optional[int] = start
        while node is not None and node in self.edges and len(chain) <= len(self.edges):
            edge = self.edges[node]
            chain.append(edge)
            node = edge.parent
        return list(reversed(chain))

    def name_of(self, start: int) -> Optional[str]:
        own = self.own_names.get(start)
        if own:
            return own
        inferred = self.inferred.get(start)
        return inferred.name if inferred else None

    def anchor(self, start: int) -> Optional[str]:
        """Nearest typed slot on the path plus the hops down to *start*.

        A slot typed by its own allocator record is its own anchor; a slot
        only *named by the edge* that reached it is labelled from its
        parent side, so the label says where it hangs (``aes.gcmAsm->ks``)."""
        if start not in self.edges:
            return None
        hops: List[str] = []
        node: Optional[int] = start
        while node is not None:
            name = self.name_of(node) if node != start else self.own_names.get(node)
            if name:
                return name + "".join(reversed(hops))
            edge = self.edges[node]
            if edge.parent is None:
                return f"{edge.section}+{edge.offset:#x}" + "".join(reversed(hops))
            hops.append(f"->{edge.hop or f'+{edge.offset:#x}'}")
            node = edge.parent
        return None


def root_words(module: GoModule, read: Callable[[int, int], Optional[bytes]],
               dtype: np.dtype) -> Iterator[Tuple[str, int, int, int]]:
    """``(section, word VA, value, previous word)`` of every global pointer word."""
    for section, (nbits, mask_va) in (("data", module.data_mask), ("bss", module.bss_mask)):
        start = module.fields[section]
        mask = read(mask_va, (nbits + 7) // 8) if nbits else None
        body = read(start, nbits * 8) if nbits else None
        if mask is None or body is None:
            continue
        words = np.frombuffer(body, dtype=dtype)
        bits = np.unpackbits(np.frombuffer(mask, np.uint8), bitorder="little")[:nbits]
        for index in np.flatnonzero(bits):
            prev = int(words[index - 1]) if index else 0
            yield section, start + 8 * int(index), int(words[index]), prev


class _Walker:
    """One breadth-first walk over the heap slots of a :class:`~.golang.GoHeap`."""

    def __init__(self, heap, typer: ObjectTyper, module: GoModule,
                 max_slots: int, max_bytes: int):
        self.heap, self.typer, self.types = heap, typer, typer.types
        self.module, self.max_slots, self.max_bytes = module, max_slots, max_bytes
        self.result = GoReachability(stats={"roots": 0, "conservative": 0, "bytes_read": 0})
        self.queue: Deque[Tuple[int, object]] = deque()
        self.bounds = sorted((a.va, a.end) for a in heap.arenas)
        self.dtype = np.dtype(typer.words.order + "u8")
        merged = _merge_bounds(self.bounds)
        self._arena_lo = np.array([lo for lo, _hi in merged], dtype=np.uint64)
        self._arena_hi = np.array([hi for _lo, hi in merged], dtype=np.uint64)

    def run(self) -> GoReachability:
        for section, word_va, value, prev in root_words(self.module, self.typer.words.read, self.dtype):
            edge = Edge(None, word_va, word_va - self.module.fields[section], 0, section)
            named = None if self._in_arena(prev) else self._iface_type(prev)
            if self._reach(value, edge, named):
                self.result.stats["roots"] += 1
        while self.queue and not self.result.truncated:
            self._scan(*self.queue.popleft())
        self.result.stats["reachable_slots"] = len(self.result.edges)
        return self.result

    def _in_arena(self, value: int) -> bool:
        return any(lo <= value < hi for lo, hi in self.bounds)

    def _in_arena_mask(self, values: np.ndarray) -> np.ndarray:
        """:meth:`_in_arena` of every word of *values*, vectorised."""
        values = values.astype(np.uint64, copy=False)
        if len(self._arena_lo) == 1:  # the usual case: one contiguous arena range
            return (values >= self._arena_lo[0]) & (values < self._arena_hi[0])
        pos = np.searchsorted(self._arena_lo, values, side="right") - 1
        inside = pos >= 0
        inside[inside] = values[inside] < self._arena_hi[pos[inside]]
        return inside

    def _reach(self, value: int, edge: Edge, named: Optional[SlotType]) -> bool:
        if not value or not self._in_arena(value):
            return False
        obj = self.heap.object_at(value)
        if obj is None or obj.span.kind == "manual":
            return False
        start = self.typer.extent(obj)[0]
        if start in self.result.edges:
            return False
        if len(self.result.edges) >= self.max_slots:
            self.result.truncated = True
            return False
        self.result.edges[start] = Edge(edge.parent, edge.word_va, edge.offset,
                                        value - start, edge.section, edge.hop)
        if named is not None and value == start:
            self.result.inferred[start] = named
        self.queue.append((start, obj))
        return True

    def _scan(self, start: int, obj) -> None:
        _, size = self.typer.extent(obj)
        size = min(size, MAX_OBJECT_READ)
        stats = self.result.stats
        within = stats["bytes_read"] + size <= self.max_bytes
        # One read per slot: the body's first word is a small slot's malloc
        # header, so typing it needs no second read. A slot that holds no
        # pointer words keeps its bytes unread for the budget, as before.
        body = self.typer.words.read(start, size) if within and _may_hold_pointers(obj) else None
        own = self.typer.slot_type(obj, body)
        if own.name:
            self.result.own_names[start] = own.name
        if not within:
            self.result.truncated = True
            return
        raw = body if own.pointer_offsets != () else None
        if raw is None:
            return
        stats["bytes_read"] += size
        words = np.frombuffer(raw, dtype=self.dtype, count=len(raw) // 8)
        self._follow(start, words, self._pointer_indexes(own, len(words)), self._parent_type(start, own))

    def _pointer_indexes(self, own: SlotType, count: int) -> np.ndarray:
        if own.pointer_offsets is None:
            self.result.stats["conservative"] += 1
            return np.arange(count)
        return np.array([o // 8 for o in own.pointer_offsets if o // 8 < count], dtype=np.int64)

    def _parent_type(self, start: int, own: SlotType) -> Tuple[Optional[int], int]:
        if own.type_va is not None:
            return own.type_va, own.base
        inferred = self.result.inferred.get(start)
        return (inferred.type_va if inferred else None), 0

    def _follow(self, start: int, words: np.ndarray, indexes: np.ndarray,
                parent_type: Tuple[Optional[int], int]) -> None:
        if not len(indexes):
            return
        values = words[indexes]
        lo, hi = self.bounds[0][0], self.bounds[-1][1]
        follow = indexes[(values >= np.uint64(lo)) & (values < np.uint64(hi))]
        if not len(follow):
            return
        prevs = words[follow - 1]  # word 0 has no previous word (wraps; never used)
        # An itab is never in a heap arena (module data or persistentalloc), so a
        # previous word pointing into one is no interface word: skip its itab reads.
        no_iface = self._in_arena_mask(prevs).tolist()
        for index, value, prev, in_arena in zip(follow.tolist(), words[follow].tolist(),
                                                prevs.tolist(), no_iface):
            offset = 8 * index
            named = None if in_arena or not index else self._iface_type(prev)
            hop = named.via if named else None
            if named is None:
                named, hop = self._field_type(parent_type, offset)
            self._reach(value, Edge(start, start + offset, offset, 0, hop=hop), named)

    # -- naming targets ------------------------------------------------------------

    def _iface_type(self, first_word: int) -> Optional[SlotType]:
        """The type of the value an interface's data word points at."""
        if not first_word:
            return None
        target = self.typer.iface_target(first_word)
        if target is None:
            return None
        source, dyn, iface, dyn_name = target
        value_type = self.types.pointee(dyn)
        via = f"{iface or 'any'}({dyn_name})"
        return SlotType(source, self.types.name(value_type), value_type, via)

    def _field_type(self, parent: Tuple[Optional[int], int],
                    offset: int) -> Tuple[Optional[SlotType], Optional[str]]:
        type_va, base = parent
        head = self.types.header(type_va) if type_va else None
        if type_va is None or head is None or head.size == 0 or offset < base:
            return None, None
        found = field_path(self.types, type_va, (offset - base) % head.size)
        if found is None:
            return None, None
        names, field_type = found
        hop = ".".join(names)
        kind = self.types.kind(field_type)
        target = self.types.elem(field_type) if kind in ("pointer", "slice") else None
        if target is None:
            return None, hop
        name = self.types.name(target)
        if kind == "slice" and name:
            name = "[]" + name           # a slice's backing array of *target* values
        return SlotType(TYPE_FIELD, name, target, hop), hop


def _may_hold_pointers(obj) -> bool:
    """False for a slot :meth:`~.ObjectTyper.slot_type` knows has no pointer words
    without reading it (a goroutine stack is typed ``stack`` with unknown words)."""
    return not (obj.span.kind != "manual" and obj.span.noscan)


def _merge_bounds(bounds: List[Tuple[int, int]]) -> List[Tuple[int, int]]:
    """Sorted ``[lo, hi)`` ranges merged where they overlap or touch."""
    merged: List[Tuple[int, int]] = []
    for lo, hi in bounds:
        if merged and lo <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
        else:
            merged.append((lo, hi))
    return merged


def field_path(types: GoTypes, type_va: int, rel: int,
               depth: int = 0) -> Optional[Tuple[List[str], int]]:
    """``(field names, field type)`` of the pointer-shaped field at byte *rel*."""
    if depth > _MAX_FIELD_DEPTH:
        return None
    for name, off, ftype in types.fields(type_va):
        head = types.header(ftype)
        if head is None or not off <= rel < off + max(head.size, 1):
            continue
        kind = head.kind
        if kind == "struct":
            inner = field_path(types, ftype, rel - off, depth + 1)
            return None if inner is None else ([name] + inner[0], inner[1])
        if kind == "array":
            return _array_field(types, name, ftype, rel - off, depth)
        return ([name], ftype) if rel == off and kind in _POINTER_KINDS else None
    return None


def _array_field(types: GoTypes, name: str, array_type: int, rel: int,
                 depth: int) -> Optional[Tuple[List[str], int]]:
    elem = types.elem(array_type)
    head = types.header(elem) if elem else None
    if head is None or head.size == 0:
        return None
    rel %= head.size
    if head.kind == "struct":
        inner = field_path(types, elem, rel, depth + 1)
        return None if inner is None else ([name + "[]"] + inner[0], inner[1])
    return ([name + "[]"], elem) if rel == 0 and head.kind in _POINTER_KINDS else None


def walk_from_globals(heap, typer: ObjectTyper, module: GoModule,
                      max_slots: int = MAX_REACH_SLOTS,
                      max_bytes: int = MAX_REACH_BYTES) -> GoReachability:
    """Walk the heap from the module's global pointer words."""
    if not heap.arenas:
        return GoReachability(stats={"roots": 0, "reachable_slots": 0})
    return _Walker(heap, typer, module, max_slots, max_bytes).run()


__all__ = ["Edge", "GoReachability", "walk_from_globals", "root_words", "field_path",
           "MAX_REACH_SLOTS", "MAX_REACH_BYTES"]


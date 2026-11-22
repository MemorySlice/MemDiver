"""Pointer-propagated, allocator-aware alignment of sibling processes.

Sibling processes (N sessions of one server in one memory image) hold the same
objects at DIFFERENT heap addresses, so VA or module-relative consensus cannot
line them up. They do, however, reach those objects through the same pointer
chain from a slot the base alignment already pairs, e.g. for OpenSSH::

    mod:/usr/sbin/sshd:0xe1f90 -> +0x0 -> +0x158 -> +0x20 -> key

This module follows such chains in lockstep:

* **roots** are aligned 8-byte slots (:class:`SlotRun`, by default the writable
  module / ``.bss`` slots :func:`module_slot_runs` derives from
  :class:`~memdiver.core.module_relative.ModuleRelativeKeyer`) whose qword
  points, in EVERY member, into that member's private anonymous / heap memory;
* a target tuple is **paired** when each member's allocator resolves its target
  (:meth:`ObjectProvider.object_at`) to an object of the SAME size (within the
  provider's ``size_slack``, e.g. 16 B for ptmalloc2's unsplit remainders), entered at
  the SAME offset, and in use. Freed / cached targets are recorded as stale
  copies and not followed. Only when no member's allocator knows the target is
  a fixed :data:`DEFAULT_WINDOW`-byte window paired (``extent_source="window"``);
* paired objects are scanned for the next level of pointers, breadth first, to
  :data:`DEFAULT_MAX_DEPTH` levels and at most :data:`DEFAULT_MAX_PAIRS` pairs;
  each level is settled as a SET (level-synchronous), so the pairs do not
  depend on the order of the members or of the slots;
* a member address claimed by two different tuples is a **conflict**: both
  tuples are dropped (objects already expanded keep their descendants, each of
  which was validated on its own hop) and the address is poisoned;
  ``report["conflicts"]`` counts such member addresses.

The result rows are byte ranges with one VA per member -- the same shape the
Scudo chunk consensus produces -- and :func:`paired_slices` turns them into
:class:`~memdiver.core.region_align.AlignedSlice` for
:func:`memdiver.engine.object_consensus.build_object_vector`.
"""

from __future__ import annotations

import bisect
import time
from collections import Counter
from dataclasses import dataclass, field
from typing import (Any, Callable, Dict, Iterable, List, Optional,
                    Protocol, Sequence, Set, Tuple)

import numpy as np

from memdiver.core.image.adapters import VM_SHARED
from memdiver.core.module_relative import (MODULE_KEY_PREFIX, AlignmentVma,
                                           ModuleRelativeKeyer, alignment_vmas, parse_key)
from memdiver.core.region_align import AlignedSlice
from memdiver.heap.registry import object_provider_hook, windows_heap_kinds

__all__ = [
    "DEFAULT_MAX_DEPTH", "DEFAULT_MAX_PAIRS", "DEFAULT_WINDOW", "UNPARSED_HEAP_WINDOW",
    "WINDOWS_HEAP_KINDS",
    "EXTENT_ALLOCATOR", "EXTENT_WINDOW",
    "ObjectExtent", "ObjectProvider", "MemoryReader", "HeapLayoutObjects",
    "GoHeapObjects", "go_slot_state", "CPythonHeapObjects",
    "PrivateRanges", "Member", "member_from_source", "windows_heap_bounded_member",
    "pointer_window_of", "SlotRun",
    "module_slot_runs", "PairedObject", "PropagationResult", "propagate",
    "paired_slices",
]

POINTER_DTYPE = np.dtype("<u8")
WORD = POINTER_DTYPE.itemsize
PAGE = 0x1000
DEFAULT_MAX_DEPTH = 4
DEFAULT_MAX_PAIRS = 20_000
DEFAULT_WINDOW = 128
#: Pointer window of a member whose heap no parser bounds (a Windows minidump:
#: the NT heap encodes its chunk headers). OpenSSH's ``session_state`` holds
#: ``newkeys[]`` ~0x400 bytes in, beyond the 64-byte default; a wider window
#: admits more coincidental paths, which ``learn_common_paths`` (identical in
#: every learner) and the held-out proof then have to reject.
UNPARSED_HEAP_WINDOW = 0x800
#: Allocators (:class:`~memdiver.heap.model.AllocatorKind` values) whose parsed
#: layout bounds a Windows minidump member's objects instead of that window:
#: the ``os_family="windows"`` descriptors (``segment_heap``, ``nt_heap``).
WINDOWS_HEAP_KINDS = windows_heap_kinds()
EXTENT_ALLOCATOR = "allocator"
EXTENT_WINDOW = "window"
STATE_IN_USE = "in_use"
STATE_UNKNOWN = "unknown"
#: Allocator states of a freed object whose bytes may still hold residue.
STALE_STATES = frozenset({"free", "cached", "quarantined"})
MODULE_ROOT_PREFIX = MODULE_KEY_PREFIX
#: ``targets -> True`` when the base alignment already pairs that tuple.
AlignedPredicate = Callable[[Tuple[int, ...]], bool]


# -- per-member facts ---------------------------------------------------------------


@dataclass(frozen=True)
class ObjectExtent:
    """An allocator object: user-data ``[start, start+size)`` and its state."""

    start: int
    size: int
    state: str


class ObjectProvider(Protocol):
    def object_at(self, va: int) -> Optional[ObjectExtent]:
        """The object holding *va*; ``None`` = the allocator does not know *va*."""


class MemoryReader(Protocol):
    def read(self, va: int, n: int) -> Optional[bytes]:
        """Exactly *n* captured bytes at *va*, or ``None``."""


class HeapLayoutObjects:
    """:class:`ObjectProvider` over a parsed :class:`~memdiver.heap.model.HeapLayout`.

    A target inside a chunk's user data resolves to that user-data extent and
    the chunk's state; one in a header or the top chunk resolves to a
    non-followable ``"header"`` / ``"top"`` extent; one outside every chunk is
    unknown (``None``).
    """

    #: ptmalloc2 hands out a whole free chunk when splitting it would leave
    #: less than MINSIZE (32 B), so one request can land in chunks whose user
    #: sizes differ by 16 B (measured: OpenSSH ``struct newkeys`` is 112 B in
    #: one layout family and 128 B in the other). Sizes within this slack pair,
    #: at the smaller length.
    size_slack = 16

    def __init__(self, layout: Any) -> None:
        self._layout = layout

    def object_at(self, va: int) -> Optional[ObjectExtent]:
        chunk = self._layout.chunk_at(va)
        if chunk is None:
            return None
        if chunk.bin == "top":
            return ObjectExtent(chunk.va, chunk.size, "top")
        if not chunk.user_va <= va < chunk.user_va + chunk.user_len:
            return ObjectExtent(chunk.va, chunk.size, "header")
        return ObjectExtent(chunk.user_va, chunk.user_len, chunk.state.value)


def _is_private_target_vma(vma: AlignmentVma, keyer: ModuleRelativeKeyer) -> bool:
    """Private anonymous / heap memory that no module key already aligns."""
    if vma.file_backed or vma.vm_flags & VM_SHARED:
        return False
    if vma.name.startswith("[") and not vma.is_heap:
        return False  # [stack], [vdso], [vvar], ...
    if vma.protection and "w" not in vma.protection:
        return False
    key = keyer(vma.start)
    return not (key or "").startswith(MODULE_ROOT_PREFIX)  # a module's .bss


class PrivateRanges:
    """Sorted VA ranges a pointer may target to be followed."""

    def __init__(self, vmas: Sequence[AlignmentVma], keyer: ModuleRelativeKeyer) -> None:
        spans = sorted((v.start, v.end) for v in vmas if _is_private_target_vma(v, keyer))
        self._starts = np.array([s for s, _ in spans], dtype=np.uint64)
        self._ends = np.array([e for _, e in spans], dtype=np.uint64)
        self._start_list = [s for s, _ in spans]
        self._end_list = [e for _, e in spans]

    def mask(self, values: np.ndarray) -> np.ndarray:
        """Per value: does it point into a private range?"""
        if not len(self._starts):
            return np.zeros(len(values), dtype=bool)
        idx = np.searchsorted(self._starts, values, side="right").astype(np.int64) - 1
        ok = idx >= 0
        clipped = np.where(ok, idx, 0)
        return ok & (values < self._ends[clipped])

    def end_of(self, va: int) -> Optional[int]:
        """End of the private range holding *va*, ``None`` if outside all."""
        i = bisect.bisect_right(self._start_list, va) - 1
        if i < 0 or va >= self._end_list[i]:
            return None
        return self._end_list[i]


@dataclass
class Member:
    """One process of the alignment: memory, allocator, VMAs."""

    memory: MemoryReader
    objects: ObjectProvider
    vmas: Sequence[AlignmentVma]
    keyer: ModuleRelativeKeyer = field(init=False)
    private: PrivateRanges = field(init=False)
    #: Bytes before a target a pointer may enter when no allocator bounds the
    #: object (``None``: the caller's window). Set for a Windows minidump member
    #: whose NT / segment heap does not parse (:data:`UNPARSED_HEAP_WINDOW`).
    pointer_window: Optional[int] = None

    def __post_init__(self) -> None:
        self.keyer = ModuleRelativeKeyer(self.vmas)
        self.private = PrivateRanges(self.vmas, self.keyer)


class GoHeapObjects:
    """:class:`ObjectProvider` over a parsed Go heap (``heap.allocators.golang.GoHeap``).

    A target inside an object slot resolves to the slot's user extent
    (``elemsize``, past a malloc type header; a large span's object up to
    ``limit``) with the slot's allocation state: ``allocated`` is in use,
    ``free`` is a stale copy (compared, never followed), ``unknown`` (stack
    spans, uncaptured ``allocBits``) is not followable. A target outside every
    validated span is unknown to the allocator (``None``). ``heap`` stays
    reachable for span pairing (:mod:`memdiver.engine.go_span_pairing`).
    """

    #: Go size classes are exact: equal requests land in equal ``elemsize``.
    size_slack = 0

    def __init__(self, heap: Any) -> None:
        self.heap = heap

    def object_at(self, va: int) -> Optional[ObjectExtent]:
        obj = self.heap.object_at(va)
        if obj is None:
            return None
        start, size = self.heap.user_extent(obj)
        if not start <= va < start + size:
            return ObjectExtent(obj.start, obj.size, "header")
        return ObjectExtent(start, size, go_slot_state(obj.alloc_state))


class CPythonHeapObjects(HeapLayoutObjects):
    """:class:`ObjectProvider` over a ``cpython`` layout (``heap.allocators.cpython``).

    Python pointers address the ``PyObject``, not its block: a target inside a
    typed object (``extra["object_va"]`` / ``extra["object_size"]``, past the GC
    and managed pre-header) resolves to that OBJECT's extent with its block's
    state, so equal objects of one type pair at their exact size; a target in
    the pre-header is a non-followable ``"header"`` extent. Anything else --
    untyped pymalloc blocks, the malloc chunks of the composite layout -- falls
    back to :class:`HeapLayoutObjects`, whose 16-byte ``size_slack`` the malloc
    chunks still need.
    """

    def object_at(self, va: int) -> Optional[ObjectExtent]:
        chunk = self._layout.chunk_at(va)
        extra = chunk.extra if chunk is not None else {}
        start, size = extra.get("object_va"), extra.get("object_size")
        if chunk is None or start is None or size is None:
            return super().object_at(va)
        if start <= va < start + size:
            return ObjectExtent(start, size, chunk.state.value)
        if chunk.user_va <= va < start:
            return ObjectExtent(chunk.user_va, start - chunk.user_va, "header")
        return super().object_at(va)


def go_slot_state(alloc_state: str) -> str:
    """A Go slot's ``alloc_state`` in :class:`ObjectExtent` terms."""
    return _GO_SLOT_STATES.get(alloc_state, STATE_UNKNOWN)


_GO_SLOT_STATES = {"allocated": STATE_IN_USE, "free": "free"}


class _NoObjects:
    def object_at(self, va: int) -> Optional[ObjectExtent]:
        return None


def member_from_source(source: Any, allocator: str = "auto") -> Member:
    """A :class:`Member` of an open process view / extracted ``.msl``.

    Objects come from :func:`memdiver.heap.analyze.analyze_heap` and the layout's
    allocator (:func:`_objects_of`): ptmalloc2
    chunks on glibc processes, the validated ``mspan`` slots
    (:class:`GoHeapObjects`) on Go processes; a source whose allocator is
    unknown pairs by window only. ``"cpython"`` (auto-detected on a Python process) pairs
    Python objects at their exact extent (:class:`CPythonHeapObjects`). A Windows
    minidump ``.msl`` pairs by an :data:`UNPARSED_HEAP_WINDOW` window
    (:func:`_unparsed_heap_member`); the blocks of its parsed segment / NT heap bound
    it only in the synthesis precedence (:func:`windows_heap_bounded_member`): on the
    real Windows OpenSSH sessions every module-rooted path to the session keys crosses
    a heap-block boundary, so block bounds alone find no module path there.
    """
    from memdiver.core.module_relative import is_minidump_module_msl
    from memdiver.heap.analyze import analyze_heap_in_context
    from memdiver.heap.memory import VaMemory

    if allocator == "auto" and is_minidump_module_msl(source):
        return _unparsed_heap_member(source)
    layout, ctx = analyze_heap_in_context(source, allocator)
    return Member(memory=VaMemory(source), objects=_objects_of(source, layout, ctx),
                  vmas=alignment_vmas(source) or [])


def windows_heap_bounded_member(source: Any) -> Optional[Member]:
    """A Windows minidump ``.msl``'s member bounded by its parsed heap's blocks, else ``None``.

    The segment heap (with the NT heap's chunks composed in, tagged
    ``extra["allocator"]``) or the NT heap gives every block its user-data extent and
    state, read like any other layout (:class:`HeapLayoutObjects`): busy blocks pair at
    their size and are followed, freed blocks are stale copies, allocator metadata is a
    non-followable header; a target outside every parsed block is unknown to the
    allocator, as on glibc. ``None`` for any other source and for a minidump whose
    segment / NT heap parses no blocks (``windows_heap_bounded_member(s) or
    _unparsed_heap_member(s)`` is the window fallback). The synthesis precedence
    (``engine.pointer_paths.learn_windows_bounded_paths``) runs only when EVERY source has
    one, so a path it records as heap-bounded never crossed a window-guessed object.
    """
    from memdiver.core.module_relative import is_minidump_module_msl

    if not is_minidump_module_msl(source):
        return None
    found = _windows_heap_layout(source)
    if found is None:
        return None
    layout, ctx = found
    return _minidump_member(source, _objects_of(source, layout, ctx))


def _windows_heap_layout(source: Any) -> Optional[Tuple[Any, Any]]:
    """The source's auto-detected Windows heap ``(layout, ctx)``, ``None`` unless it has chunks.

    A Windows heap is any ``os_family="windows"`` allocator (asked of the registry
    on each call, so a plugin-registered one counts too).
    """
    from memdiver.heap.analyze import analyze_heap_in_context

    layout, ctx = analyze_heap_in_context(source, "auto")
    kind = getattr(layout.allocator, "value", layout.allocator)
    return (layout, ctx) if kind in windows_heap_kinds() and layout.chunks else None


def _unparsed_heap_member(source: Any) -> Member:
    """A Windows minidump member: window pairing only, :data:`UNPARSED_HEAP_WINDOW` wide.

    The default for a minidump (and the fallback when no NT / segment heap parses); the
    generic boundary-tag heuristic would read the XOR-encoded ``_HEAP_ENTRY``
    headers as size chains of unknown state, which marks every target not
    followable.
    """
    return _minidump_member(source, _NoObjects(), UNPARSED_HEAP_WINDOW)


def _minidump_member(source: Any, objects: ObjectProvider,
                     pointer_window: Optional[int] = None) -> Member:
    """A Windows minidump member over *objects* (the VAs and modules of the source)."""
    from memdiver.heap.memory import VaMemory

    return Member(memory=VaMemory(source), objects=objects, vmas=alignment_vmas(source) or [],
                  pointer_window=pointer_window)


def pointer_window_of(member: Any) -> int:
    """The bytes before a target a pointer may enter that *member* itself declares
    (:attr:`Member.pointer_window`; 0 when it declares none or is no :class:`Member`)."""
    return getattr(member, "pointer_window", None) or 0


def _objects_of(source: Any, layout: Any, ctx: Any = None) -> ObjectProvider:
    """The :class:`ObjectProvider` of *layout*: its allocator's, else its chunks'.

    The allocator's descriptor may register an ``object_provider`` hook
    (:class:`~memdiver.heap.registry.AllocatorDescriptor`; today golang ->
    :class:`GoHeapObjects`, cpython -> :class:`CPythonHeapObjects`). Without one,
    or when it returns ``None``, the chunks bound the objects
    (:class:`HeapLayoutObjects`) and a layout without chunks knows no object.
    *ctx* is the :class:`~memdiver.heap.registry.DetectContext` the layout was
    analysed in (its cached parses are reused); ``None`` opens a fresh one.
    """
    provider = _registered_objects(source, layout, ctx)
    if provider is not None:
        return provider
    return HeapLayoutObjects(layout) if layout.chunks else _NoObjects()


def _registered_objects(source: Any, layout: Any, ctx: Any) -> Optional[ObjectProvider]:
    hook = object_provider_hook(layout.allocator)
    if hook is None:
        return None
    from memdiver.heap.registry import DetectContext
    return hook(layout, ctx if ctx is not None else DetectContext(source))


# -- roots ----------------------------------------------------------------------------


@dataclass(frozen=True)
class SlotRun:
    """``length`` bytes of slots the base alignment pairs: member i at ``vas[i]``."""

    vas: Tuple[int, ...]
    length: int


def _split_key(key: str) -> Tuple[str, int]:
    """``"mod:/p:bss:+0x..10"`` -> ``("mod:/p:bss:+", 0x10)``."""
    parsed = parse_key(key)
    return parsed.prefix, parsed.offset


def _writable_root_spans(member: Member, prefix: str) -> List[Tuple[str, int, int, int]]:
    """``(key_prefix, off_lo, off_hi, origin)`` of the member's writable keyed VMAs."""
    spans = []
    for vma in member.vmas:
        key = member.keyer(vma.start)
        if not key or not key.startswith(prefix):
            continue
        if vma.protection and "w" not in vma.protection:
            continue
        kp, off = _split_key(key)
        spans.append((kp, off, off + vma.end - vma.start, vma.start - off))
    return spans


def module_slot_runs(members: Sequence[Member],
                     prefix: str = MODULE_ROOT_PREFIX) -> List[SlotRun]:
    """Slot runs every member maps under the same module-relative key range."""
    partial: List[Tuple[str, int, int, Tuple[int, ...]]] = [
        (kp, lo, hi, (origin,)) for kp, lo, hi, origin in _writable_root_spans(members[0], prefix)]
    for member in members[1:]:
        spans = _writable_root_spans(member, prefix)
        partial = [(kp, max(lo, olo), min(hi, ohi), origins + (origin,))
                   for kp, lo, hi, origins in partial
                   for okp, olo, ohi, origin in spans
                   if okp == kp and max(lo, olo) < min(hi, ohi)]
    return [SlotRun(tuple(o + lo for o in origins), hi - lo)
            for _, lo, hi, origins in sorted(partial)]


# -- results ----------------------------------------------------------------------------


@dataclass(frozen=True)
class PairedObject:
    """One object paired across the members.

    ``path`` = root key + the field offset of every pointer followed;
    ``entry_offset`` is where the last pointer entered the object (equal in
    every member by construction).
    """

    length: int
    member_vas: Tuple[int, ...]
    path: str
    depth: int
    extent_source: str
    state: str = STATE_IN_USE
    entry_offset: int = 0
    member_lengths: Tuple[int, ...] = ()

    def to_dict(self) -> Dict[str, Any]:
        return {"length": self.length, "member_vas": [hex(v) for v in self.member_vas],
                "path": self.path, "depth": self.depth, "extent_source": self.extent_source,
                "state": self.state, "entry_offset": self.entry_offset}


@dataclass
class PropagationResult:
    objects: List[PairedObject]
    stale_copies: List[PairedObject]
    report: Dict[str, Any]


# -- reading ------------------------------------------------------------------------------


def _read_words(memory: MemoryReader, va: int, n_words: int) -> Tuple[np.ndarray, np.ndarray]:
    """``(words, valid)`` of *n_words* qwords at *va*, read page by page."""
    words = np.zeros(n_words, dtype=np.uint64)
    valid = np.zeros(n_words, dtype=bool)
    pos, end = va, va + n_words * WORD
    while pos < end:
        stop = min(end, (pos // PAGE + 1) * PAGE)
        data = memory.read(pos, stop - pos)
        if data is not None:
            i, n = (pos - va) // WORD, (stop - pos) // WORD
            words[i:i + n] = np.frombuffer(data[:n * WORD], dtype=POINTER_DTYPE)
            valid[i:i + n] = True
        pos = stop
    return words, valid


def _captured_prefix(memory: MemoryReader, va: int, limit: int) -> int:
    """How many bytes from *va* (at most *limit*) are captured contiguously."""
    pos = va
    while pos < va + limit:
        stop = min(va + limit, (pos // PAGE + 1) * PAGE)
        if memory.read(pos, stop - pos) is None:
            break
        pos = stop
    return pos - va


# -- the propagation ----------------------------------------------------------------------


@dataclass
class _Node:
    """A paired object waiting to be scanned for pointers."""

    starts: Tuple[int, ...]
    length: int
    path: str
    depth: int


@dataclass(frozen=True)
class _Candidate:
    """A validated target tuple waiting for its level's alias / conflict check."""

    starts: Tuple[int, ...]
    extents: Tuple[ObjectExtent, ...]
    entry: int
    path: str
    depth: int

    def rank(self) -> Tuple[str, int, Tuple[int, ...]]:
        """Member-order independent preference among candidates."""
        return self.path, self.entry, tuple(sorted(self.starts))


class _Propagator:
    """Level-synchronous lockstep pointer following; one instance per run.

    Every target tuple found at one depth is settled together -- aliases,
    conflicts and the pair cap are decided over the level's SET of tuples
    before any of them is scanned -- so the result does not depend on the
    order members or slots were visited in: listing the members in another
    order permutes every tuple alike and yields the same pairs.
    """

    def __init__(self, members: Sequence[Member], max_depth: int,
                 max_pairs: int, window: int,
                 already_aligned: Optional[AlignedPredicate] = None) -> None:
        self.members = members
        self.already_aligned = already_aligned
        self.max_depth, self.max_pairs = max_depth, max_pairs
        # Members that declare a wider window (no allocator bounds their objects)
        # widen it for the whole group; the default stays the caller's window.
        self.window = max([window] + [pointer_window_of(m) for m in members])
        self.paired: Dict[Tuple[int, ...], PairedObject] = {}
        self.stale: Dict[Tuple[int, ...], PairedObject] = {}
        self.claims: List[Dict[int, Tuple[int, ...]]] = [{} for _ in members]
        self.poisoned: List[Set[int]] = [set() for _ in members]
        self.pending: List[_Candidate] = []
        self.counts: Counter = Counter()
        self.caps: Counter = Counter()
        self.size_slack = min(getattr(m.objects, "size_slack", 0) for m in members)

    # -- scanning a source of pointers --

    def scan(self, starts: Tuple[int, ...], length: int, path_of, depth: int) -> None:
        """Offer the targets of every slot that points privately in all members."""
        first = (-starts[0]) % WORD
        if any((s + first) % WORD for s in starts):
            self.counts["misaligned"] += 1
            return
        n = (length - first) // WORD
        if n <= 0:
            return
        hits = self._pointer_slots(starts, first, n)
        if depth >= self.max_depth:
            self.caps["depth_frontier"] += bool(hits)
            return
        if hits and len(self.paired) >= self.max_pairs:
            self.caps["pairs"] += 1
            return
        for field_off, targets in hits:
            self._offer(targets, path_of(field_off), depth + 1)

    def _pointer_slots(self, starts, first, n) -> List[Tuple[int, Tuple[int, ...]]]:
        ok = np.ones(n, dtype=bool)
        per_member = []
        for member, start in zip(self.members, starts):
            words, valid = _read_words(member.memory, start + first, n)
            ok &= valid & member.private.mask(words)
            per_member.append(words)
        idx = np.flatnonzero(ok)
        return [(first + int(i) * WORD, tuple(int(w[i]) for w in per_member)) for i in idx]

    # -- validating one target tuple --

    def _offer(self, targets: Tuple[int, ...], path: str, depth: int) -> None:
        if self.already_aligned is not None and self.already_aligned(targets):
            self.counts["already_aligned"] += 1
            return
        extents = self._extents(targets)
        if extents is None:
            return
        starts = tuple(e.start for e in extents)
        self.pending.append(_Candidate(starts, tuple(extents), targets[0] - starts[0],
                                       path, depth))

    def _extents(self, targets) -> Optional[List[ObjectExtent]]:
        found = [m.objects.object_at(t) for m, t in zip(self.members, targets)]
        if all(e is None for e in found):
            return self._window_extents(targets)
        if any(e is None for e in found):
            self.counts["mixed_extent"] += 1
            return None
        return self._validated([e for e in found if e is not None], targets)

    def _validated(self, found: List[ObjectExtent], targets) -> Optional[List[ObjectExtent]]:
        size = self._common_size(found)
        if size is None:
            self.counts["size_mismatch"] += 1
            return None
        entries = {t - e.start for e, t in zip(found, targets)}
        if len(entries) != 1 or entries.pop() >= size:
            self.counts["offset_mismatch"] += 1
            return None
        if any(e.state != STATE_IN_USE and e.state not in STALE_STATES for e in found):
            self.counts["invalid_target"] += 1
            return None
        if not all(self._captured(m, e.start, size) for m, e in zip(self.members, found)):
            self.counts["uncaptured"] += 1
            return None
        return found

    def _common_size(self, found: List[ObjectExtent]) -> Optional[int]:
        """The paired length: the smallest size, if all agree within the slack."""
        sizes = [e.size for e in found]
        if max(sizes) - min(sizes) > self.size_slack:
            return None
        if max(sizes) != min(sizes):
            self.counts["size_slack_pairs"] += 1
        return min(sizes)

    @staticmethod
    def _captured(member: Member, start: int, size: int) -> bool:
        return _captured_prefix(member.memory, start, size) == size

    def _window_extents(self, targets) -> Optional[List[ObjectExtent]]:
        length = self.window
        for member, t in zip(self.members, targets):
            end = member.private.end_of(t)
            limit = min(self.window, (end or t) - t)
            length = min(length, _captured_prefix(member.memory, t, limit))
        if length <= 0:
            self.counts["uncaptured"] += 1
            return None
        return [ObjectExtent(t, length, STATE_UNKNOWN) for t in targets]

    # -- settling one level --

    def settle(self) -> List[_Node]:
        """Decide the pending level as a set; return the nodes to scan next."""
        level = self._representatives(self.pending)
        self.pending = []
        clashing = self._clashes(level)
        self._drop(clashing)
        return self._admit([c for c in level if c.starts not in clashing])

    def _representatives(self, pending: Sequence[_Candidate]) -> List[_Candidate]:
        """One candidate per new tuple (the best-ranked path); repeats are aliases."""
        best: Dict[Tuple[int, ...], _Candidate] = {}
        for cand in pending:
            known = cand.starts in self.paired or cand.starts in self.stale
            other = best.get(cand.starts)
            if known or other is not None:
                self.counts["aliases"] += 1
            if not known and (other is None or cand.rank() < other.rank()):
                best[cand.starts] = cand
        return sorted(best.values(), key=_Candidate.rank)

    def _clashes(self, level: Sequence[_Candidate]) -> Set[Tuple[int, ...]]:
        """Tuples sharing a member address with another tuple (this level or
        earlier) or holding a poisoned one; each such address is one conflict."""
        owners: List[Dict[int, Set[Tuple[int, ...]]]] = [{} for _ in self.members]
        for cand in level:
            for i, va in enumerate(cand.starts):
                tuples = owners[i].setdefault(va, set())
                tuples.add(cand.starts)
                if va in self.claims[i]:
                    tuples.add(self.claims[i][va])
        clashing: Set[Tuple[int, ...]] = set()
        for i, by_va in enumerate(owners):
            for va, tuples in by_va.items():
                if len(tuples) > 1 or va in self.poisoned[i]:
                    self.counts["conflicts"] += 1
                    clashing |= tuples
        return clashing

    def _drop(self, clashing: Set[Tuple[int, ...]]) -> None:
        """Forget the clashing tuples (descendants already found stay) and
        poison their addresses."""
        for tup in clashing:
            self.paired.pop(tup, None)
            self.stale.pop(tup, None)
            for i, va in enumerate(tup):
                self.poisoned[i].add(va)

    def _admit(self, survivors: Sequence[_Candidate]) -> List[_Node]:
        nodes = []
        for cand in survivors:
            obj = _paired_object(cand)
            if obj.state in STALE_STATES:
                self._claim(cand.starts)
                self.stale[cand.starts] = obj
                continue
            if len(self.paired) >= self.max_pairs:
                self.caps["pairs"] += 1
                continue
            self._claim(cand.starts)
            self.paired[cand.starts] = obj
            nodes.append(_Node(cand.starts, obj.length, obj.path, obj.depth))
        return nodes

    def _claim(self, starts: Tuple[int, ...]) -> None:
        for i, va in enumerate(starts):
            self.claims[i][va] = starts

    # -- driver --

    def run(self, runs: Iterable[SlotRun]) -> None:
        for slot_run in runs:
            self.scan(slot_run.vas, slot_run.length, self._root_path(slot_run), 0)
        nodes = self.settle()
        while nodes:
            for node in nodes:
                self.scan(node.starts, node.length,
                          lambda off, p=node.path: f"{p} -> +{off:#x}", node.depth)
            nodes = self.settle()

    def _root_path(self, slot_run: SlotRun):
        keyer, base = self.members[0].keyer, slot_run.vas[0]
        lowest = min(slot_run.vas)  # a member-order independent fallback label

        def path_of(off: int) -> str:
            self.counts["roots"] += 1
            return keyer(base + off) or f"va:{lowest + off:#x}"
        return path_of


def _paired_object(cand: _Candidate) -> PairedObject:
    """The :class:`PairedObject` of a settled candidate; a stale state wins."""
    first = cand.extents[0]
    source = EXTENT_WINDOW if first.state == STATE_UNKNOWN else EXTENT_ALLOCATOR
    stale = sorted({e.state for e in cand.extents if e.state in STALE_STATES})
    lengths = tuple(e.size for e in cand.extents)
    return PairedObject(min(lengths), cand.starts, cand.path, cand.depth, source,
                        stale[0] if stale else first.state, cand.entry, lengths)


def _report(prop: _Propagator, seconds: float) -> Dict[str, Any]:
    objs = list(prop.paired.values())
    return {
        "roots": prop.counts["roots"],
        "pairs": len(objs),
        "bytes": sum(o.length for o in objs),
        "depth_hist": dict(sorted(Counter(o.depth for o in objs).items())),
        "extent_source": dict(Counter(o.extent_source for o in objs)),
        "conflicts": prop.counts["conflicts"],
        "stale_copies": len(prop.stale),
        "caps_hit": dict(prop.caps),
        "rejected": {k: v for k, v in prop.counts.items() if k not in ("roots", "conflicts")},
        "seconds": round(seconds, 3),
    }


def propagate(members: Sequence[Member], roots: Iterable[SlotRun], *,
              max_depth: int = DEFAULT_MAX_DEPTH, max_pairs: int = DEFAULT_MAX_PAIRS,
              window: int = DEFAULT_WINDOW,
              already_aligned: Optional[AlignedPredicate] = None) -> PropagationResult:
    """Follow pointers from the aligned *roots* in lockstep across *members*.

    *already_aligned* (optional) names target tuples the base alignment pairs
    already (e.g. the same VA in every forked member): they are neither paired
    nor followed here, since the base slab holds them and its slots are roots.
    Counted in ``report["rejected"]["already_aligned"]``.
    """
    t0 = time.perf_counter()
    prop = _Propagator(members, max_depth, max_pairs, window, already_aligned)
    prop.run(roots)
    return PropagationResult(list(prop.paired.values()), list(prop.stale.values()),
                             _report(prop, time.perf_counter() - t0))


def paired_slices(objects: Sequence[PairedObject],
                  members: Sequence[Member]) -> List[AlignedSlice]:
    """The paired objects' bytes as :class:`AlignedSlice` rows (unreadable ones skipped)."""
    out = []
    for obj in objects:
        data = [m.memory.read(va, obj.length) for m, va in zip(members, obj.member_vas)]
        if all(d is not None for d in data):
            out.append(AlignedSlice(key=obj.path, page_offset=0, page_size=obj.length,
                                    source_vaddrs=list(obj.member_vas), data=data))
    return out

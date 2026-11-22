"""Signature pairing of Go spans across sibling processes (R2's second pairing source).

Pointer propagation (:mod:`memdiver.engine.pointer_alignment`) pairs an object
only when the members reach it through the same pointer chain. Go processes
often hold their secrets where no chain leads: the gocryptfs master key sits in
a FREED slot of a 128-byte noscan span (stale residue), and no live pointer
points at a freed slot. This module pairs such objects by the span they live
in instead, generalising the Scudo "signature present once in every dump" rule
(:func:`memdiver.engine.scudo_chunk_consensus.align_chunks`):

* a span's **signature** is ``(spanclass, npages, pattern)``; the pattern lists,
  per object slot, whether the slot is live and, for a live slot, every word's
  shape: ``0`` (zero), a module-relative key such as ``mod:/usr/bin/x:0x..``
  (a pointer into a module, PIE-independent), ``1`` (any other non-zero word),
  or ``?`` for a slot that is not captured. Freed slots contribute only their
  position: their bytes are residue, which differs between members by design;
* a signature present **exactly once in every member** pairs its spans;
* a signature present in every member but more than once somewhere is split
  by the pointer-masked content of its live slots, as Scudo's content
  alignment does (:func:`memdiver.engine.scudo_chunk_consensus._content_align`);
  a content group present once in every member pairs, the rest is skipped and
  counted;
* spans still unpaired after both steps are paired by similarity under a
  slot shift (:mod:`memdiver.engine.go_span_shift`): a sibling that allocated
  a different number of objects first holds the same allocation sequence a few
  slots earlier or later; slot ``p + offset[m]`` of member ``m`` then forms
  row ``p``, path ``span:<spanclass>:<hash>#<p>@shift=<offset per member>``;
* every object slot of a paired span -- **free slots included** -- becomes one
  :class:`~memdiver.engine.pointer_alignment.PairedObject` at depth 0, path
  ``span:<spanclass>:<signature-hash>#<index>``, ``extent_source="go_span"``
  and the slot's state (``in_use`` / ``free`` / ``unknown``), so a key in a
  freed slot is explained as "key copy in a freed Go slot".

Objects the positional slab already pairs, and member addresses the pointer
propagation already claimed (containment evidence wins), are skipped and
counted. The result depends only on the members' contents, not on their order.
"""

from __future__ import annotations

import hashlib
import time
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

import numpy as np

from memdiver.engine.go_span_shift import (DEFAULT_SHIFT_WINDOW, ShiftGroup,
                                          shift_groups, slot_profile)
from memdiver.engine.pointer_alignment import (STALE_STATES, STATE_IN_USE,
                                               STATE_UNKNOWN, GoHeapObjects, Member,
                                               PairedObject, go_slot_state)

__all__ = ["EXTENT_GO_SPAN", "SPAN_PATH_PREFIX", "SpanPairing", "go_heap_of",
           "span_signature", "pair_go_spans"]

EXTENT_GO_SPAN = "go_span"
SPAN_PATH_PREFIX = "span"
WORD = 8
_HASH_BYTES = 6
_LIVE = "allocated"
_FREE_TOKEN = "-"  # nosec B105 -- slot-state glyph, not a credential
_UNCAPTURED_TOKEN = "?"  # nosec B105 -- slot-state glyph, not a credential
_ZERO, _OTHER = "0", "1"
_MODULE_PREFIX = "mod:"
_MIN_POINTER = 0x1000

#: A shift pair is dropped when at least this many pointer-propagated objects
#: contradict it and they outnumber the confirming ones (see ``_supported``).
MIN_POINTER_CONTRADICTIONS = 2

#: ``(label, one span per member, slot offset per member or None)``.
SpanTuple = Tuple[str, Tuple["_SpanView", ...], Optional[Tuple[int, ...]]]

#: ``member_vas -> True`` when the positional slab already pairs that tuple.
AlignedPredicate = Callable[[Tuple[int, ...]], bool]


def go_heap_of(member: Member) -> Optional[Any]:
    """The member's parsed Go heap, ``None`` unless its allocator is Go."""
    objects = member.objects
    return objects.heap if isinstance(objects, GoHeapObjects) else None


# -- reading a span ----------------------------------------------------------------


class _WordShapes:
    """Classifies a member's words: zero / module-relative pointer / other."""

    def __init__(self, member: Member) -> None:
        mods = sorted((v.start, v.end) for v in member.vmas if v.file_backed)
        maps = sorted((v.start, v.end) for v in member.vmas)
        self._keyer = member.keyer
        self._mod_lo, self._mod_hi = _ranges(mods)
        self._map_lo, self._map_hi = _ranges(maps)

    def tokens(self, data: bytes) -> str:
        """``|``-joined word shapes of *data* (module pointers by their key)."""
        words = np.frombuffer(data[:len(data) // WORD * WORD], dtype="<u8")
        shapes = np.where(words == 0, _ZERO, _OTHER).astype(object)
        for i, key in self.module_keys(words).items():
            shapes[i] = key
        return "|".join(shapes)

    def module_keys(self, words: np.ndarray) -> Dict[int, str]:
        """``word index -> module-relative key`` of every module pointer in *words*."""
        out = {}
        for i in np.flatnonzero(_inside(words, self._mod_lo, self._mod_hi)):
            key = self._keyer(int(words[i]))
            if key and key.startswith(_MODULE_PREFIX):
                out[int(i)] = key
        return out

    def masked(self, data: bytes) -> bytes:
        """*data* with every word that points into a mapping zeroed."""
        words = np.frombuffer(data[:len(data) // WORD * WORD], dtype="<u8").copy()
        words[_inside(words, self._map_lo, self._map_hi)] = 0
        return words.tobytes()


def _ranges(spans: Sequence[Tuple[int, int]]) -> Tuple[np.ndarray, np.ndarray]:
    return (np.array([s for s, _ in spans], dtype=np.uint64),
            np.array([e for _, e in spans], dtype=np.uint64))


def _inside(words: np.ndarray, lo: np.ndarray, hi: np.ndarray) -> np.ndarray:
    if not len(lo) or not len(words):
        return np.zeros(len(words), dtype=bool)
    idx = np.searchsorted(lo, words, side="right").astype(np.int64) - 1
    ok = (idx >= 0) & (words >= _MIN_POINTER)
    return ok & (words < hi[np.where(ok, idx, 0)])


@dataclass(frozen=True)
class _SpanView:
    """One member's span with its signature and live-slot content."""

    span: Any
    signature: str
    content: bytes


def _slot_bytes(heap: Any, span: Any, member: Member) -> Iterable[Tuple[Any, Optional[bytes]]]:
    """``(slot, user bytes)`` of every slot; ``None`` for a freed or uncaptured one."""
    for obj in heap.iter_objects(span):
        if obj.alloc_state != _LIVE:
            yield obj, None
            continue
        start, size = heap.user_extent(obj)
        yield obj, member.memory.read(start, size)


def span_signature(heap: Any, span: Any, member: Member,
                   shapes: Optional[_WordShapes] = None) -> Tuple[str, bytes]:
    """``(signature hash, pointer-masked live content)`` of *span* in *member*."""
    shapes = shapes or _WordShapes(member)
    pattern, content = [], bytearray()
    for obj, data in _slot_bytes(heap, span, member):
        if obj.alloc_state != _LIVE:
            pattern.append(_FREE_TOKEN)
        elif data is None:
            pattern.append(_UNCAPTURED_TOKEN)
        else:
            pattern.append(shapes.tokens(data))
            content += shapes.masked(data)
    text = f"{span.spanclass}/{span.npages}/" + "/".join(pattern)
    return _digest(text.encode()), bytes(content)


def _digest(data: bytes) -> str:
    return hashlib.blake2b(data, digest_size=_HASH_BYTES).hexdigest()


def _member_spans(heap: Any, member: Member) -> List[_SpanView]:
    shapes = _WordShapes(member)
    views = []
    for span in heap.spans:
        if span.kind == "manual":
            continue  # goroutine stacks: no object slots
        sig, content = span_signature(heap, span, member, shapes)
        views.append(_SpanView(span, sig, content))
    return views


# -- pairing -------------------------------------------------------------------------


@dataclass
class SpanPairing:
    """Paired span objects plus the counts of what was paired and skipped."""

    objects: List[PairedObject] = field(default_factory=list)
    report: Dict[str, Any] = field(default_factory=dict)


def _by_key(views: Sequence[_SpanView], key) -> Dict[Any, List[_SpanView]]:
    out: Dict[Any, List[_SpanView]] = {}
    for view in views:
        out.setdefault(key(view), []).append(view)
    return out


def _once_everywhere(groups: Sequence[Dict[Any, List[_SpanView]]]) -> List[Any]:
    """Keys present exactly once in every member, sorted."""
    keys = set.intersection(*(set(g) for g in groups)) if groups else set()
    return sorted(k for k in keys if all(len(g[k]) == 1 for g in groups))


def _pair_spans(per_member: Sequence[Sequence[_SpanView]], counts: Counter
                ) -> List[Tuple[str, Tuple[_SpanView, ...]]]:
    """``(label, one span per member)``: unique signatures, then content splits."""
    groups = [_by_key(views, lambda v: v.signature) for views in per_member]
    every = set.intersection(*(set(g) for g in groups))
    unique = _once_everywhere(groups)
    counts["missing_signatures"] = len(set.union(*(set(g) for g in groups)) - every)
    pairs = [(sig, tuple(g[sig][0] for g in groups)) for sig in unique]
    for sig in sorted(every - set(unique)):
        pairs += _content_split(sig, [g[sig] for g in groups], counts)
    counts["signature_pairs"] = len(unique)
    return pairs


def _content_split(sig: str, members: Sequence[List[_SpanView]], counts: Counter
                   ) -> List[Tuple[str, Tuple[_SpanView, ...]]]:
    """Split an ambiguous signature by pointer-masked live content."""
    groups = [_by_key(views, lambda v: v.content) for views in members]
    keys = _once_everywhere(groups)
    paired = len(keys) * len(members)
    total = sum(len(views) for views in members)
    counts["content_pairs"] += len(keys)
    counts["ambiguous_spans_skipped"] += total - paired
    counts["ambiguous_signatures"] += 1
    return [(_digest(sig.encode() + key), tuple(g[key][0] for g in groups))
            for key in keys]


# -- shift pairing of the rest ------------------------------------------------------


def _geometry(view: _SpanView) -> Tuple[int, int, int, int]:
    span = view.span
    return (span.spanclass, span.npages, span.object_count, span.object_size)


def _leftovers(per_member: Sequence[Sequence[_SpanView]],
               pairs: Sequence[Tuple[str, Tuple[_SpanView, ...]]]
               ) -> Dict[Tuple[int, int, int, int], List[List[_SpanView]]]:
    """Per span geometry, every member's spans no earlier step paired."""
    taken = [{id(views[i]) for _label, views in pairs} for i in range(len(per_member))]
    out: Dict[Tuple[int, int, int, int], List[List[_SpanView]]] = {}
    for i, views in enumerate(per_member):
        for view in views:
            if id(view) not in taken[i]:
                out.setdefault(_geometry(view), [[] for _ in per_member])[i].append(view)
    return out


def _shift_label(views: Sequence[_SpanView], offsets: Sequence[int]) -> str:
    """Member-order-independent label of a shift-paired span tuple."""
    parts = sorted(f"{v.signature}@{o}" for v, o in zip(views, offsets))
    return _digest("shift/".encode() + "/".join(parts).encode())


def _slot_of(heap: Any, va: int) -> Optional[Tuple[int, int]]:
    """``(span start, slot index)`` holding *va*, ``None`` outside every slot."""
    span = heap.span_at(va)
    index = span.index_of(va) if span is not None else None
    return None if index is None else (span.start, index)


class _PointerEvidence:
    """Where the pointer-propagated objects sit in the members' spans.

    An object reached through the same pointer chain in every member is
    independent evidence about a shift pair: it CONFIRMS the pair when it sits
    in the pair's span of every member at the slots the offsets predict, and
    CONTRADICTS it when it sits in the pair's span of some member but anywhere
    else -- another span, another slot -- in another.
    """

    def __init__(self, heaps: Sequence[Any], objects: Sequence[PairedObject]) -> None:
        self._where = [tuple(_slot_of(h, va) for h, va in zip(heaps, o.member_vas))
                       for o in objects]
        self._by_span: Dict[Tuple[int, int], List[int]] = {}
        for k, where in enumerate(self._where):
            for m, loc in enumerate(where):
                if loc is not None:
                    self._by_span.setdefault((m, loc[0]), []).append(k)

    def verdict(self, views: Sequence[_SpanView], offsets: Sequence[int]) -> Tuple[int, int]:
        """``(confirming, contradicting)`` pointer objects of a shift pair.

        Only objects in a slot the pair turns into a row count: a slot the
        shift pushes past a member's span end pairs nothing, so it can
        contradict nothing.
        """
        starts = [v.span.start for v in views]
        rows = min(v.span.object_count - off for v, off in zip(views, offsets))
        hits = [k for k in sorted({k for m, start in enumerate(starts)
                                   for k in self._by_span.get((m, start), ())})
                if self._touches_a_row(self._where[k], starts, offsets, rows)]
        confirm = sum(self._confirms(self._where[k], starts, offsets) for k in hits)
        return confirm, len(hits) - confirm

    @staticmethod
    def _confirms(where, starts: Sequence[int], offsets: Sequence[int]) -> bool:
        rows = {loc[1] - off if loc is not None and loc[0] == start else None
                for loc, start, off in zip(where, starts, offsets)}
        return None not in rows and len(rows) == 1

    @staticmethod
    def _touches_a_row(where, starts: Sequence[int], offsets: Sequence[int],
                       rows: int) -> bool:
        """Does the object sit, in some member, in a slot the pair turns into a row?"""
        return any(loc is not None and loc[0] == start and 0 <= loc[1] - off < rows
                   for loc, start, off in zip(where, starts, offsets))


def _shift_pairs(per_member: Sequence[Sequence[_SpanView]],
                 pairs: Sequence[Tuple[str, Tuple[_SpanView, ...]]],
                 heaps: Sequence[Any], members: Sequence[Member],
                 window: int, evidence: _PointerEvidence, counts: Counter
                 ) -> List[SpanTuple]:
    """Pair the leftover spans of each geometry by shift similarity.

    A pair the pointer evidence refutes (:func:`_supported`) is dropped and
    counted (``shift_rejected_by_pointer``).
    """
    if window <= 0:
        return []
    shapes = [_WordShapes(m) for m in members]
    out: List[SpanTuple] = []
    for _geom, groups in sorted(_leftovers(per_member, pairs).items()):
        if not all(groups):
            continue
        profiles = [[slot_profile(h, v.span, m, s) for v in views]
                    for h, m, s, views in zip(heaps, members, shapes, groups)]
        counts["shift_candidates"] += sum(len(views) for views in groups)
        out += [_shift_tuple(group, groups) for group in shift_groups(profiles, window)]
    kept = [t for t in out if _supported(evidence.verdict(t[1], t[2] or ()))]
    counts["shift_rejected_by_pointer"] = len(out) - len(kept)
    counts["shift_pairs"] = len(kept)
    return sorted(kept, key=lambda t: (t[0], sorted(v.span.start for v in t[1])))


def _supported(verdict: Tuple[int, int]) -> bool:
    """Not refuted: contradictions must outnumber confirmations AND reach
    :data:`MIN_POINTER_CONTRADICTIONS` (one is noise-level: the propagation
    itself has conflicts, and a span with a mixed history -- the v2c key span,
    whose sibling moved two live objects to another span -- legitimately
    disagrees on a live slot while its residue slots line up)."""
    confirm, contradict = verdict
    return not (contradict > confirm and contradict >= MIN_POINTER_CONTRADICTIONS)


def _shift_tuple(group: ShiftGroup, groups: Sequence[Sequence[_SpanView]]) -> SpanTuple:
    views = tuple(views[k] for views, k in zip(groups, group.spans))
    return _shift_label(views, group.offsets), views, group.offsets


# -- emitting objects ----------------------------------------------------------------


def _slot_state(objs: Sequence[Any]) -> str:
    """A stale state wins (the row explains a freed copy), then ``in_use``."""
    states = {go_slot_state(o.alloc_state) for o in objs}
    stale = sorted(states & STALE_STATES)
    if stale:
        return stale[0]
    return STATE_IN_USE if states == {STATE_IN_USE} else STATE_UNKNOWN


class _Emitter:
    """Turns paired spans into :class:`PairedObject` rows, skipping duplicates."""

    def __init__(self, heaps: Sequence[Any], already_aligned: Optional[AlignedPredicate],
                 claimed: Sequence[Set[int]], counts: Counter) -> None:
        self.heaps, self.already_aligned = heaps, already_aligned
        self.claimed, self.counts = claimed, counts

    def objects(self, label: str, views: Sequence[_SpanView],
                offsets: Optional[Sequence[int]] = None) -> List[PairedObject]:
        """One object per slot row; *offsets* (shift pairs) shift each member's slots."""
        prefix = f"{SPAN_PATH_PREFIX}:{views[0].span.spanclass}:{label}#"
        suffix = "" if offsets is None else "@shift=" + ",".join(str(o) for o in offsets)
        out = []
        for index, objs in enumerate(self._slot_rows(views, offsets)):
            obj = self._object(f"{prefix}{index}{suffix}", objs)
            if obj is not None:
                out.append(obj)
        return out

    def _slot_rows(self, views: Sequence[_SpanView],
                   offsets: Optional[Sequence[int]]) -> Iterable[Tuple[Any, ...]]:
        """Per row ``p``: slot ``p + offsets[m]`` of every member ``m``."""
        slots = [list(heap.iter_objects(v.span)) for heap, v in zip(self.heaps, views)]
        if offsets is None:
            return zip(*slots)
        rows = min(len(s) - o for s, o in zip(slots, offsets))
        return (tuple(s[p + o] for s, o in zip(slots, offsets)) for p in range(max(0, rows)))

    def _object(self, path: str, objs: Sequence[Any]) -> Optional[PairedObject]:
        extents = [heap.user_extent(o) for heap, o in zip(self.heaps, objs)]
        starts = tuple(start for start, _size in extents)
        if self.already_aligned is not None and self.already_aligned(starts):
            self.counts["already_aligned"] += 1
            return None
        if any(va in claimed for va, claimed in zip(starts, self.claimed)):
            self.counts["claimed_by_pointer"] += 1
            return None
        return PairedObject(min(size for _start, size in extents), starts, path, 0,
                            EXTENT_GO_SPAN, _slot_state(objs),
                            member_lengths=tuple(size for _start, size in extents))


def _claimed(objects: Iterable[PairedObject], n: int) -> List[Set[int]]:
    """Per member, every object start the pointer propagation already paired."""
    out: List[Set[int]] = [set() for _ in range(n)]
    for obj in objects:
        for i, va in enumerate(obj.member_vas):
            out[i].add(va)
    return out


def pair_go_spans(members: Sequence[Member], *,
                  already_aligned: Optional[AlignedPredicate] = None,
                  claimed_by: Iterable[PairedObject] = (),
                  shift_window: int = DEFAULT_SHIFT_WINDOW) -> SpanPairing:
    """Pair the Go spans of *members* by signature; one row per object slot.

    Returns an empty :class:`SpanPairing` (``report["enabled"] = False``)
    unless every member has a parsed Go heap. *claimed_by* are the pointer
    propagation's objects: a slot starting at one of their member addresses
    is skipped, and a shift pair they refute (at least
    :data:`MIN_POINTER_CONTRADICTIONS` contradictions, outnumbering the
    confirmations) is dropped. *shift_window* bounds the slot shift of the similarity stage
    (:mod:`memdiver.engine.go_span_shift`; ``0`` turns it off).
    ``report["objects"]`` counts the emitted slots.
    """
    t0 = time.perf_counter()
    heaps = [go_heap_of(m) for m in members]
    if len(members) < 2 or any(h is None for h in heaps):
        return SpanPairing(report={"enabled": False})
    counts: Counter = Counter()
    claimed_by = list(claimed_by)
    per_member = [_member_spans(h, m) for h, m in zip(heaps, members)]
    emitter = _Emitter(heaps, already_aligned, _claimed(claimed_by, len(members)), counts)
    exact = _pair_spans(per_member, counts)
    tuples: List[SpanTuple] = [(label, views, None) for label, views in exact]
    tuples += _shift_pairs(per_member, exact, heaps, members, shift_window,
                           _PointerEvidence(heaps, claimed_by), counts)
    objects = [obj for label, views, offsets in tuples
               for obj in emitter.objects(label, views, offsets)]
    return SpanPairing(objects, _report(per_member, objects, counts,
                                        time.perf_counter() - t0))


def _report(per_member: Sequence[Sequence[_SpanView]], objects: Sequence[PairedObject],
            counts: Counter, seconds: float) -> Dict[str, Any]:
    states = Counter(o.state for o in objects)
    return {"enabled": True, "spans": [len(v) for v in per_member],
            "paired_spans": (counts["signature_pairs"] + counts["content_pairs"]
                             + counts["shift_pairs"]),
            "signature_pairs": counts["signature_pairs"],
            "content_pairs": counts["content_pairs"],
            "ambiguous_signatures": counts["ambiguous_signatures"],
            "ambiguous_spans_skipped": counts["ambiguous_spans_skipped"],
            "missing_signatures": counts["missing_signatures"],
            "shift_pairs": counts["shift_pairs"],
            "shift_candidates": counts["shift_candidates"],
            "shift_rejected_by_pointer": counts["shift_rejected_by_pointer"],
            "objects": len(objects), "object_states": dict(sorted(states.items())),
            "already_aligned": counts["already_aligned"],
            "claimed_by_pointer": counts["claimed_by_pointer"],
            "seconds": round(seconds, 3)}

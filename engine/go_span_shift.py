"""Shift-tolerant pairing of the Go spans an exact signature leaves unpaired.

:mod:`memdiver.engine.go_span_pairing` pairs a span only when its signature
(spanclass, npages, per-slot live pattern) is identical in every member. Two
sibling processes that allocated a different number of objects before the
interesting ones break that: on the v2c gocryptfs image the master-key span
of one daemon has 1 live slot and the key two slots earlier than in the
other two daemons (slots 3/8 vs 5/10), so its signature exists nowhere else.

This module pairs such spans by **similarity under a slot shift**: slot ``t``
of span ``a`` is compared with slot ``t + s`` of span ``b`` for every
``s`` in ``[-window, window]``, and the pair is scored
(:func:`shift_score`) by

* the live-slot pattern: ``+1`` for a slot live in both, ``-1`` for a slot
  live in one and free in the other (an uncaptured slot scores nothing);
* module-pointer keys: ``+1`` per word holding the same module-relative
  pointer (PIE-independent) in both, ``-1`` per word holding different ones;
* slot content: ``+1`` per equal non-zero pointer-masked word, live **or
  free** -- a freed slot's residue is what a sibling that ran the same code
  path left behind at the same allocation position.

A pair is accepted only when it is the **mutual** best of its two spans, its
score is at least :data:`MIN_SHIFT_SCORE` and it beats the runner-up -- any
other ``(span, shift)`` of either side -- by at least
:data:`MIN_SHIFT_MARGIN` (a tie is never accepted, so no tie-break order can
leak into the result). With N members a span tuple is accepted only when
every member pair accepted it with consistent shifts (a clique), which makes
the result independent of the member order.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from itertools import combinations
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

import numpy as np

__all__ = ["DEFAULT_SHIFT_WINDOW", "MIN_SHIFT_SCORE", "MIN_SHIFT_MARGIN",
           "SlotProfile", "ShiftGroup", "slot_profile", "shift_score",
           "shift_groups"]

#: Slot shifts tried in each direction (``0`` disables shift pairing).
DEFAULT_SHIFT_WINDOW = 4
#: A pair scoring below this is noise (two near-empty spans).
MIN_SHIFT_SCORE = 8
#: The best ``(span, shift)`` must beat every other candidate of BOTH spans
#: by at least this much.
MIN_SHIFT_MARGIN = 4

WORD = 8
_LIVE, _FREE, _UNKNOWN = 1, 0, -1
_STATE_OF = {"allocated": _LIVE, "free": _FREE}


@dataclass(frozen=True)
class SlotProfile:
    """One span's slots as arrays: state, pointer-masked words, module keys."""

    states: np.ndarray   # (slots,) int8: 1 live, 0 free, -1 unknown
    words: np.ndarray    # (slots, words) uint64, 0 = zero / pointer / uncaptured
    modules: np.ndarray  # (slots, words) uint64 key hash, 0 = no module pointer

    def __len__(self) -> int:
        return len(self.states)


def _key_hash(key: str) -> int:
    return int.from_bytes(hashlib.blake2b(key.encode(), digest_size=8).digest(),
                          "little") or 1


def _module_ids(shapes: Any, words: np.ndarray) -> np.ndarray:
    """Per-word module-key hash of *words* (0 = not a module pointer)."""
    ids = np.zeros(len(words), dtype=np.uint64)
    for i, key in shapes.module_keys(words).items():
        ids[i] = _key_hash(key)
    return ids


def _slot_data(heap: Any, span: Any, member: Any,
               size: int) -> Tuple[List[Any], List[Optional[bytes]]]:
    """Every slot and its *size* bytes (``None`` uncaptured); one read for a whole span."""
    objs = list(heap.iter_objects(span))
    whole = member.memory.read(span.start, len(objs) * size)
    if whole is not None:
        return objs, [whole[i * size:(i + 1) * size] for i in range(len(objs))]
    return objs, [member.memory.read(o.start, size) for o in objs]


def slot_profile(heap: Any, span: Any, member: Any, shapes: Any) -> SlotProfile:
    """The :class:`SlotProfile` of *span* (whole slots, free ones included).

    *shapes* is the member's ``go_span_pairing._WordShapes`` (pointer masking
    and module-relative keys). Module keys count on live slots only.
    """
    words = span.object_size // WORD
    objs, data = _slot_data(heap, span, member, words * WORD)
    states = np.array([_STATE_OF.get(o.alloc_state, _UNKNOWN) if d is not None else _UNKNOWN
                       for o, d in zip(objs, data)], dtype=np.int8)
    joined = b"".join(d if d is not None else bytes(words * WORD) for d in data)
    shape = (len(objs), words)
    content = np.frombuffer(shapes.masked(joined), dtype="<u8").reshape(shape)
    modules = _module_ids(shapes, np.frombuffer(joined, dtype="<u8")).reshape(shape)
    modules[states != _LIVE] = 0
    return SlotProfile(states, content, modules)


# -- scoring --------------------------------------------------------------------------


def _overlap(a: SlotProfile, b: SlotProfile, shift: int) -> Tuple[slice, slice]:
    """Slots ``t`` of *a* and ``t + shift`` of *b* that both exist."""
    lo = max(0, -shift)
    hi = min(len(a), len(b) - shift)
    hi = max(lo, hi)
    return slice(lo, hi), slice(lo + shift, hi + shift)


def _state_score(sa: np.ndarray, sb: np.ndarray) -> int:
    known = (sa != _UNKNOWN) & (sb != _UNKNOWN)
    both_live = known & (sa == _LIVE) & (sb == _LIVE)
    differ = known & (sa != sb)
    return int(both_live.sum()) - int(differ.sum())


def _word_score(wa: np.ndarray, wb: np.ndarray, *, penalise: bool) -> int:
    both = (wa != 0) & (wb != 0)
    agree = int((both & (wa == wb)).sum())
    return agree - int((both & (wa != wb)).sum()) if penalise else agree


def shift_score(a: SlotProfile, b: SlotProfile, shift: int) -> int:
    """Similarity of *a* and *b* when slot ``t`` of *a* meets slot ``t + shift`` of *b*."""
    ia, ib = _overlap(a, b, shift)
    if ia.stop <= ia.start:
        return 0
    return (_state_score(a.states[ia], b.states[ib])
            + _word_score(a.modules[ia], b.modules[ib], penalise=True)
            + _word_score(a.words[ia], b.words[ib], penalise=False))


# -- pairing --------------------------------------------------------------------------


@dataclass(frozen=True)
class _Match:
    target: int
    shift: int
    score: int
    margin: int


def _score_tensor(left: Sequence[SlotProfile], right: Sequence[SlotProfile],
                  window: int) -> np.ndarray:
    """``[a, b, s + window]`` = :func:`shift_score` of left *a* vs right *b* at shift *s*."""
    shifts = range(-window, window + 1)
    return np.array([[[shift_score(a, b, s) for s in shifts] for b in right]
                     for a in left], dtype=np.int64).reshape(len(left), len(right),
                                                             len(shifts))


def _best_of(scores: np.ndarray, window: int) -> _Match:
    """Best ``(target, shift)`` of a ``[target, shift]`` score matrix and its margin
    over the runner-up (any other target or shift; a lone candidate's runner-up is 0)."""
    flat = scores.ravel()
    best = int(np.argmax(flat))
    runner_up = int(np.partition(flat, -2)[-2]) if flat.size > 1 else 0
    target, shift = divmod(best, scores.shape[1])
    score = int(flat[best])
    return _Match(target, shift - window, score, score - max(0, runner_up))


def _accepted(match: _Match) -> bool:
    return match.score >= MIN_SHIFT_SCORE and match.margin >= MIN_SHIFT_MARGIN


def _mutual_edges(left: Sequence[SlotProfile], right: Sequence[SlotProfile],
                  window: int) -> Dict[int, Tuple[int, int, int]]:
    """``left index -> (right index, shift, score)`` for every accepted mutual best.

    Left slot ``t`` meets right slot ``t + shift``. Both directions read the
    same score tensor, so swapping the two members only mirrors the result.
    """
    tensor = _score_tensor(left, right, window)
    edges = {}
    for i in range(len(left)):
        fwd = _best_of(tensor[i], window)
        if not _accepted(fwd):
            continue
        back = _best_of(tensor[:, fwd.target, :], window)
        if _accepted(back) and back.target == i and back.shift == fwd.shift:
            edges[i] = (fwd.target, fwd.shift, fwd.score)
    return edges


@dataclass(frozen=True)
class ShiftGroup:
    """One span per member (indices into the candidates) and its slot offsets.

    Slot ``p + offsets[m]`` of member ``m`` holds canonical position ``p``;
    ``min(offsets) == 0``.
    """

    spans: Tuple[int, ...]
    offsets: Tuple[int, ...]
    score: int


def _cliques(edges: Dict[Tuple[int, int], Dict[int, Tuple[int, int, int]]],
             n: int) -> Iterable[ShiftGroup]:
    """Span tuples every member pair accepted, with consistent shifts."""
    for first, (second, shift01, score) in sorted(edges[(0, 1)].items()):
        spans, offsets, scores = [first, second], [0, shift01], [score]
        for m in range(2, n):
            hit = edges[(0, m)].get(first)
            if hit is None:
                break
            spans.append(hit[0])
            offsets.append(hit[1])
            scores.append(hit[2])
        else:
            if _consistent(edges, spans, offsets):
                low = min(offsets)
                yield ShiftGroup(tuple(spans), tuple(o - low for o in offsets), min(scores))


def _consistent(edges, spans: Sequence[int], offsets: Sequence[int]) -> bool:
    for i, j in combinations(range(len(spans)), 2):
        hit = edges[(i, j)].get(spans[i])
        if hit is None or hit[0] != spans[j] or hit[1] != offsets[j] - offsets[i]:
            return False
    return True


def shift_groups(per_member: Sequence[Sequence[SlotProfile]],
                 window: int = DEFAULT_SHIFT_WINDOW) -> List[ShiftGroup]:
    """Pair the candidate spans of every member by shift similarity.

    *per_member* holds, per member, the candidate spans of ONE comparable
    class (same spanclass / npages / slot geometry). Returns the accepted
    cliques, sorted by the first member's span index.
    """
    n = len(per_member)
    if n < 2 or window < 0 or any(not c for c in per_member):
        return []
    edges = {(i, j): _mutual_edges(per_member[i], per_member[j], window)
             for i, j in combinations(range(n), 2)}
    return list(_cliques(edges, n))

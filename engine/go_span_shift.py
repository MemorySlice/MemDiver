"""Compare unmatched Go spans at different slot offsets.

Score each overlap by slot-state agreement, matching module pointers,
and equal nonzero words after masking pointers. Include free-slot
contents in the word comparison. Require a mutual best score, a
minimum score, and a margin over other matches. With more than two
members, require consistent shifts across every member pair.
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
    """Store each slot's allocation state, masked words, and module-key hashes."""

    states: np.ndarray   # (slots,) int8: 1 live, 0 free, -1 unknown
    words: np.ndarray    # (slots, words) uint64, 0 = zero / pointer / uncaptured
    modules: np.ndarray  # (slots, words) uint64 key hash, 0 = no module pointer

    def __len__(self) -> int:
        return len(self.states)


def _key_hash(key: str) -> int:
    return int.from_bytes(hashlib.blake2b(key.encode(), digest_size=8).digest(),
                          "little") or 1


def _module_ids(shapes: Any, words: np.ndarray) -> np.ndarray:
    """Hash each module pointer's module-relative key.

    A zero entry means the word supplied no module key.
    """
    ids = np.zeros(len(words), dtype=np.uint64)
    for i, key in shapes.module_keys(words).items():
        ids[i] = _key_hash(key)
    return ids


def _slot_data(heap: Any, span: Any, member: Any,
               size: int) -> Tuple[List[Any], List[Optional[bytes]]]:
    """Return its slots and data, with a separate read when a whole-span read fails."""
    objs = list(heap.iter_objects(span))
    whole = member.memory.read(span.start, len(objs) * size)
    if whole is not None:
        return objs, [whole[i * size:(i + 1) * size] for i in range(len(objs))]
    return objs, [member.memory.read(o.start, size) for o in objs]


def slot_profile(heap: Any, span: Any, member: Any, shapes: Any) -> SlotProfile:
    """Build comparison arrays from the slots of an entire span.

    Read free slots as well as live slots. Record unreadable slots
    with unknown state. *shapes* supplies the member's pointer mask
    and module-relative keys. Keep module keys only for live slots.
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
    """Return slices of both profiles that overlap at the given shift."""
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
    """Score the overlapping slot pairs at the supplied shift.

    Compare slot ``t`` of *a* with slot ``t + shift`` of *b*.
    A shift with no overlap scores zero.
    """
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
    """Score every pair of profiles at each shift in the window."""
    shifts = range(-window, window + 1)
    return np.array([[[shift_score(a, b, s) for s in shifts] for b in right]
                     for a in left], dtype=np.int64).reshape(len(left), len(right),
                                                             len(shifts))


def _best_of(scores: np.ndarray, window: int) -> _Match:
    """Select the top target and shift and report its lead.

    Compare against the runner-up score or zero, whichever is greater.
    """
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
    """Return pairs that meet the minimum score and lead in both directions.

    Map each accepted left index to its right index, shift, and score.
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
    """Yield groups accepted by every member pair with consistent shifts."""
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

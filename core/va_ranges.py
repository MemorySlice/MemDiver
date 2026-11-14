"""A merged set of half-open virtual-address ranges with bisect lookups.

Used to keep the positional consensus off the bytes an object-level pairing
already explains (:mod:`memdiver.engine.consensus_propagation`): the set is
built once from the paired objects' member extents and queried per page.
"""

from __future__ import annotations

import bisect
from typing import Iterable, List, Tuple

__all__ = ["VaRangeSet"]


class VaRangeSet:
    """Sorted, merged ``[start, end)`` ranges (overlapping / touching ones join)."""

    def __init__(self, ranges: Iterable[Tuple[int, int]] = ()) -> None:
        merged: List[List[int]] = []
        for start, end in sorted((int(s), int(e)) for s, e in ranges if e > s):
            if merged and start <= merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], end)
            else:
                merged.append([start, end])
        self._starts = [s for s, _e in merged]
        self._ends = [e for _s, e in merged]

    def __bool__(self) -> bool:
        return bool(self._starts)

    def __len__(self) -> int:
        return len(self._starts)

    def __iter__(self):
        return iter(zip(self._starts, self._ends))

    @property
    def total_bytes(self) -> int:
        return sum(e - s for s, e in zip(self._starts, self._ends))

    def cut(self, va: int, end: int) -> Tuple[int, bool]:
        """``(piece_end, inside)`` of the first piece of ``[va, end)``.

        The piece ``[va, piece_end)`` lies wholly inside the set (``inside``)
        or wholly outside it; ``piece_end <= end``.
        """
        i = bisect.bisect_right(self._starts, va) - 1
        if i >= 0 and va < self._ends[i]:
            return min(end, self._ends[i]), True
        nxt = i + 1
        if nxt < len(self._starts) and self._starts[nxt] < end:
            return self._starts[nxt], False
        return end, False

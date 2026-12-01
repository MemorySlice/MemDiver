"""Go heap pages outside any parsed span, and span tables the vote missed.

Two gaps of the span parse, both seen on real dumps:

* **A heapArena whose ``spans`` table got too few votes.** The vote needs
  ``MIN_TABLE_VOTES`` scanned ``mspan`` records, and the scan only reads
  anonymous mappings -- a record the capture tool attributes to a module
  (an anonymous mapping merged next to libc's ``.bss``) is never scanned.
  :func:`tables_via_arena_map` recovers such tables from the runtime's own
  index, ``mheap_.arenas``: the L2 array holds one ``*heapArena`` per arena
  index, so the word holding a located arena's ``heapArena`` address
  sits ``8 * (index difference)`` bytes away from the missing arena's.
  A recovered table is kept only when its entries resolve to valid spans.

* **Resident arena pages with no span.** The runtime never clears
  ``heapArena.spans`` when a span is freed: the entries keep pointing at
  the old ``mspan`` (state ``mSpanDead``) or, after the record is reused,
  at a span elsewhere. Since every page of an in-use span points at that
  span, such a page is in no in-use span: it is a free page-heap page
  whose bytes are the freed span's stale payload. :func:`classify_pages`
  labels every resident page without a parsed span with that evidence.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

import numpy as np

from memdiver.heap.allocators.golang_layouts_data import LAYOUTS
from memdiver.heap.allocators.golang_runtime import (
    PAGE_SIZE, SPAN_DEAD, GoSpan, RuntimeProfile, go_minor)

#: Why a resident arena page has no parsed span (:attr:`GoPageRun.reason`).
FREED_SPAN = "freed_span"          # entry -> a dead mspan that covered this page
STALE_ENTRY = "stale_entry"        # entry -> an mspan reused for other pages
NO_SPAN_ENTRY = "no_span_entry"    # entry is nil: the page never held a span
NO_SPAN_TABLE = "no_span_table"    # the arena's spans table was not located
ENTRY_NOT_CAPTURED = "entry_not_captured"
RECORD_NOT_CAPTURED = "record_not_captured"
INVALID_SPAN = "invalid_span"      # entry -> a live-looking record that failed validation

#: Reasons that prove the page is free in the page heap (no in-use span).
FREE_REASONS = frozenset({FREED_SPAN, STALE_ENTRY, NO_SPAN_ENTRY})

#: ``(mspan record or None, valid)`` of the record at a VA.
RecordLookup = Callable[[int], Tuple[Optional[GoSpan], bool]]


@dataclass(frozen=True)
class GoPageRun:
    """``npages`` contiguous resident arena pages with no parsed span."""

    va: int
    npages: int
    reason: str

    @property
    def size(self) -> int:
        return self.npages * PAGE_SIZE

    @property
    def end(self) -> int:
        return self.va + self.size

    @property
    def free(self) -> bool:
        """True when the table proves the pages are in no in-use span."""
        return self.reason in FREE_REASONS


# -- heapArena.spans offset --------------------------------------------------------------


def spans_field_offset(profile: Optional[RuntimeProfile],
                       go_version: Optional[str]) -> Optional[int]:
    """``heapArena.spans`` offset of the release (``None`` if ambiguous)."""
    minor = go_minor(go_version)
    offsets = {_spans_offset(r) for r in LAYOUTS.values()
               if (minor is not None and go_minor(r["go_version"]) == minor)
               or (minor is None and profile is not None
                   and r["go_version"] in profile.versions)}
    return offsets.pop() if len(offsets) == 1 else None


def _spans_offset(record: Mapping) -> int:
    fields = record["structs"]["runtime.heapArena"]["fields"]
    return next(f[1] for f in fields if f[0] == "spans")


# -- tables via mheap_.arenas ---------------------------------------------------------------


def tables_via_arena_map(pieces: Iterable[Tuple[int, bytes]], read_word: Callable[[int], Optional[int]],
                         known: Mapping[int, Tuple[int, int]], missing: Iterable[int],
                         spans_offset: int, little: bool) -> Dict[int, int]:
    """``arena key -> spans table VA`` candidates for the *missing* keys.

    *pieces* are the scanned ``(va, bytes)`` runs, *known* the located
    tables (``key -> (table VA, votes)``). Every aligned word equal to a
    known arena's ``heapArena`` address is a candidate L2 slot; the word
    ``8 * (missing - known)`` bytes away is read as the missing arena's
    ``heapArena`` address. Candidates are unvalidated.
    """
    missing = sorted(set(missing) - set(known))
    if not missing or not known:
        return {}
    order = "<Q" if little else ">Q"
    wanted = {table - spans_offset: key for key, (table, _votes) in known.items()}
    needles = {struct.pack(order, arena): key for arena, key in wanted.items()}
    dtype = np.dtype("<u8" if little else ">u8")
    targets = [(np.frombuffer(needle, dtype)[0], key) for needle, key in needles.items()]
    values = np.array([value for value, _key in targets], dtype=dtype)
    out: Dict[int, int] = {}
    for va, data in pieces:
        hits = _aligned_word_hits(va, data, values, dtype)
        # Needle-major, then address order: the first slot to derive a key wins.
        for value, key in targets:
            for slot in hits[1][hits[0] == value]:
                _derive(int(slot), key, missing, read_word, spans_offset, out)
        if len(out) == len(missing):
            break  # every missing key is derived; later slots cannot change it
    return out


def _aligned_word_hits(va: int, data: bytes, values: np.ndarray,
                       dtype: np.dtype) -> Tuple[np.ndarray, np.ndarray]:
    """``(word values, slot VAs)`` of every 8-aligned word of *data* in *values*.

    One vectorised pass over the piece for all needles (``bytes.find`` per
    needle rescans the whole piece once per known arena)."""
    skip = -va % 8
    count = max(0, (len(data) - skip) // 8)
    words = np.frombuffer(data, dtype=dtype, count=count, offset=skip) if count else \
        np.empty(0, dtype=dtype)
    index = np.flatnonzero(np.isin(words, values))
    return words[index], va + skip + 8 * index.astype(np.int64)


def _derive(slot: int, key: int, missing: Sequence[int],
            read_word: Callable[[int], Optional[int]], spans_offset: int,
            out: Dict[int, int]) -> None:
    for other in missing:
        if other in out:
            continue
        arena = read_word(slot + 8 * (other - key))
        if arena and arena % 8 == 0:
            out[other] = arena + spans_offset


# -- span-less pages ----------------------------------------------------------------------


def page_reason(page: int, tabled: bool, entry: Optional[int],
                lookup: RecordLookup) -> str:
    """Why resident *page* has no parsed span (see the module docstring)."""
    if not tabled:
        return NO_SPAN_TABLE
    if entry is None:
        return ENTRY_NOT_CAPTURED
    if entry == 0:
        return NO_SPAN_ENTRY
    record, _valid = lookup(entry)
    if record is None:
        return RECORD_NOT_CAPTURED
    if not record.contains(page):
        return STALE_ENTRY
    # A live-state record covering the page that is not a parsed span either
    # failed validation or lies outside the kept arenas: not provably free.
    return FREED_SPAN if record.state == SPAN_DEAD else INVALID_SPAN


def classify_pages(resident: Set[int], covered: Callable[[int], bool],
                   tabled: Callable[[int], bool], entries: Mapping[int, int],
                   lookup: RecordLookup) -> Tuple[GoPageRun, ...]:
    """Merged runs of resident pages without a parsed span, with their reason."""
    runs: List[List] = []
    for page in sorted(resident):
        if covered(page):
            continue
        reason = page_reason(page, tabled(page), entries.get(page), lookup)
        last = runs[-1] if runs else None
        if last and last[0] + last[1] * PAGE_SIZE == page and last[2] == reason:
            last[1] += 1
        else:
            runs.append([page, 1, reason])
    return tuple(GoPageRun(va, n, reason) for va, n, reason in runs)


def page_counts(runs: Sequence[GoPageRun]) -> Dict[str, int]:
    """``reason -> page count``."""
    counts: Dict[str, int] = {}
    for run in runs:
        counts[run.reason] = counts.get(run.reason, 0) + run.npages
    return counts


__all__ = [
    "GoPageRun", "FREED_SPAN", "STALE_ENTRY", "NO_SPAN_ENTRY", "NO_SPAN_TABLE",
    "ENTRY_NOT_CAPTURED", "RECORD_NOT_CAPTURED", "INVALID_SPAN", "FREE_REASONS",
    "spans_field_offset", "tables_via_arena_map", "page_reason", "classify_pages",
    "page_counts",
]

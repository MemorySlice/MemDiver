"""Find Go runtime spans and object slots in captured process memory.

The runtime stores allocation metadata in ``mspan`` records outside the
heap arenas. This parser supports 64-bit runtime layouts. It can use
captured build information, but it does not require symbols.

First, identify candidate arenas and scan the captured anonymous writable
mappings for span records. Validate each record against the mappings and
runtime profiles. The profile with the most valid records wins. The build
version's default profile breaks a tie.

Next, use the validated records to locate the runtime's
``heapArena.spans`` tables. Decode and validate the entries from those
tables. Use scan-only records to fill gaps where valid table entries are
unavailable. Keep an unhinted arena only if it has enough valid spans.

:class:`GoHeap` uses the allocation cursor and bitmap to classify slots.
A capture with only arena bytes can return an empty heap with diagnostics
because it lacks the span metadata.
"""

from __future__ import annotations

import bisect
import math
from collections import Counter
from dataclasses import dataclass, field, replace
from typing import (Any, Callable, Dict, Iterable, Iterator, List, Optional,
                    Sequence, Set, Tuple)

import numpy as np

from memdiver.heap.allocators.golang_pages import (
    FREE_REASONS, GoPageRun, classify_pages, page_counts, spans_field_offset,
    tables_via_arena_map)
from memdiver.heap.allocators.golang_runtime import (
    ALLOCATED, BUILDINFO_MAGIC, FREE, MAX_READ_LENGTH, MAX_SPAN_PAGES, PAGE_SIZE,
    PROFILES, SPAN_IN_USE, SPAN_MANUAL, GoSpan, RuntimeProfile, decode_mspan,
    go_minor, heap_arena_bytes, is_arena_hint, parse_buildinfo,
    profile_for_minor, profile_violations)
from memdiver.heap.allocators.golang_semantics import (
    GoSemantics, SlotTally, build_go_semantics)
from memdiver.heap.memory import VaMemory
from memdiver.heap.model import (AllocatorKind, ChunkState, Evidence, HeapArena,
                                 HeapChunk, HeapLayout, HeapRegion)
from memdiver.heap.platform import MappedRegion, TargetPlatform
from memdiver.heap.registry import (DetectContext, DetectFn, DetectScore,
                                    ParseFn, ParseOptions)

GO_ALLOCATOR_KIND = AllocatorKind.GOLANG

UNHINTED_ARENA_MIN_SPANS = 2
MIN_TABLE_VOTES = 3
_START_ADDR_OFFSET = 24          # mspan.startAddr in every supported layout
_CAPTURE_PAGE = 4096             # granularity of a partially captured read
_BUILDINFO_WINDOW = 128
_WHOLE_VIEW = 1 << 62

NO_ARENA_DIAGNOSTIC = ("no Go heap arena: no anonymous rw- mapping at a Go "
                       "arena hint")
UNSUPPORTED_POINTER_DIAGNOSTIC = "only 64-bit Go runtimes are supported"

_CHUNK_STATES = {ALLOCATED: ChunkState.IN_USE, FREE: ChunkState.FREE}

#: ``(va, length)`` of one captured run.
_Run = Tuple[int, int]


# -- captured memory -------------------------------------------------------------


def captured_runs(memory: VaMemory) -> List[_Run]:
    """Return virtual-address runs for the captured bytes in ascending address order."""
    if memory.base_va is not None:
        return [(memory.base_va, int(getattr(memory.source, "size", 0)))]
    pieces = memory.view_window_segments(0, _WHOLE_VIEW, "vas")
    return _merge_runs(sorted((va, length) for _off, va, length in pieces))


def _merge_runs(runs: Sequence[_Run]) -> List[_Run]:
    merged: List[List[int]] = []
    for va, length in runs:
        if merged and merged[-1][0] + merged[-1][1] == va:
            merged[-1][1] += length
        elif length > 0:
            merged.append([va, length])
    return [(va, length) for va, length in merged]


class _Captured:
    """A :class:`VaMemory` plus its captured-run list, read in bulk."""

    def __init__(self, memory: VaMemory):
        self.memory = memory
        self.runs = captured_runs(memory)
        self.little = memory.platform.endianness == "little"
        self._dtype = np.dtype("<u8" if self.little else ">u8")

    def region_pieces(self, regions: Iterable[MappedRegion]) -> Iterator[Tuple[int, bytes]]:
        """Yield the virtual address and bytes of each readable run inside *regions*."""
        for start, length in self.clipped(regions):
            data = self.memory.read(start, length)
            if data is not None:
                yield start, data

    def words(self, data: bytes) -> np.ndarray:
        return np.frombuffer(data, dtype=self._dtype, count=len(data) // 8)

    def read(self, va: int, length: int) -> Optional[bytes]:
        return self.memory.read(va, length)

    def clipped(self, regions: Iterable[MappedRegion]) -> Iterator[_Run]:
        """Yield the intersections of captured runs and *regions* without reading bytes."""
        for region in regions:
            for va, length in self.runs:
                start, stop = max(va, region.va), min(va + length, region.end)
                if stop > start:
                    yield start, stop - start

    def resident_pages(self, regions: Iterable[MappedRegion]) -> Set[int]:
        """Return the starts of Go pages that intersect captured bytes in *regions*."""
        pages: Set[int] = set()
        for start, length in self.clipped(regions):
            pages.update(range(start - start % PAGE_SIZE, start + length, PAGE_SIZE))
        return pages


# -- regions ------------------------------------------------------------------------


def _is_anonymous_rw(region: MappedRegion) -> bool:
    return (region.module_path is None and not region.name.startswith("/")
            and "w" in region.perms)


@dataclass(frozen=True)
class _Regions:
    """Store candidate arenas and the mappings to scan for runtime metadata."""

    hinted: Tuple[MappedRegion, ...]      # arena mappings at a Go arena hint
    unhinted: Tuple[MappedRegion, ...]    # other 64 MiB-aligned anonymous rw-
    scan: Tuple[MappedRegion, ...]        # where mspans are searched
    arena_bytes: int

    @property
    def capable(self) -> Tuple[MappedRegion, ...]:
        return self.hinted + self.unhinted


def _classify(regions: Sequence[MappedRegion], arena_bytes: int) -> _Regions:
    anonymous = sorted((r for r in regions if _is_anonymous_rw(r) and r.size > 0),
                       key=lambda r: r.va)
    hinted = tuple(r for r in anonymous if is_arena_hint(r.va))
    unhinted = tuple(r for r in anonymous
                     if r.va % arena_bytes == 0 and r not in hinted)
    scan = tuple(r for r in anonymous if r.captured and r not in hinted)
    return _Regions(hinted, unhinted, scan, arena_bytes)


def _ranges(regions: Iterable[MappedRegion]) -> List[Tuple[int, int]]:
    return [(r.va, r.end) for r in regions]


# -- Go version -----------------------------------------------------------------------


def _buildinfo_search_order(regions: Sequence[MappedRegion]) -> List[MappedRegion]:
    """Non-executable module mappings, writable ones (``.go.buildinfo``) first."""
    modules = [r for r in regions if r.module_path and r.captured and "x" not in r.perms]
    return sorted(modules, key=lambda r: ("w" not in r.perms, r.va))


def find_go_version(memory: VaMemory, regions: Sequence[MappedRegion]) -> Optional[str]:
    """Return the first readable Go build version from captured module mappings."""
    return _find_version(_Captured(memory), regions)


def _find_version(cap: _Captured, regions: Sequence[MappedRegion]) -> Optional[str]:
    for va, data in cap.region_pieces(_buildinfo_search_order(regions)):
        pos = data.find(BUILDINFO_MAGIC)
        while pos >= 0:
            blob = data[pos:pos + _BUILDINFO_WINDOW]
            if len(blob) < _BUILDINFO_WINDOW:
                blob = cap.read(va + pos, _BUILDINFO_WINDOW) or blob
            version = parse_buildinfo(blob)
            if version:
                return version
            pos = data.find(BUILDINFO_MAGIC, pos + 1)
    return None


# -- mspan scan ----------------------------------------------------------------------


def _candidate_indices(words: np.ndarray, ranges: Sequence[Tuple[int, int]]) -> np.ndarray:
    """Word indices holding a page-aligned arena address followed by an npages."""
    if len(words) < 2 or not ranges:
        return np.zeros(0, dtype=np.int64)
    start, npages = words[:-1], words[1:]
    in_arena = np.zeros(len(start), dtype=bool)
    for lo, hi in ranges:
        in_arena |= (start >= np.uint64(lo)) & (start < np.uint64(hi))
    shaped = (start % np.uint64(PAGE_SIZE) == 0) & (npages >= 1) \
        & (npages <= np.uint64(MAX_SPAN_PAGES))
    return np.flatnonzero(in_arena & shaped)


def _candidate_records(cap: _Captured, scan: Sequence[MappedRegion],
                       ranges: Sequence[Tuple[int, int]]) -> Dict[int, bytes]:
    """``record VA -> raw bytes`` of every span-start-shaped record."""
    records: Dict[int, bytes] = {}
    for va, data in cap.region_pieces(scan):
        for index in _candidate_indices(cap.words(data), ranges):
            offset = int(index) * 8 - _START_ADDR_OFFSET
            raw = data[offset:offset + MAX_READ_LENGTH] if offset >= 0 else b""
            if len(raw) < MAX_READ_LENGTH:
                raw = cap.read(va + offset, MAX_READ_LENGTH) or b""
            records[va + offset] = raw
    return records


def _validated(records: Dict[int, bytes], profile: RuntimeProfile,
               ranges: Sequence[Tuple[int, int]], little: bool) -> List[GoSpan]:
    spans = []
    for va, raw in records.items():
        span = decode_mspan(raw, va, profile.layout, little)
        if span is not None and not profile_violations(span, ranges, profile):
            spans.append(span)
    return spans


def _choose_profile(records: Dict[int, bytes], ranges: Sequence[Tuple[int, int]],
                    preferred: Optional[RuntimeProfile],
                    little: bool) -> Tuple[Optional[RuntimeProfile], List[GoSpan]]:
    """The profile validating the most records (*preferred* wins a tie)."""
    best: Tuple[Tuple[int, bool, int], Optional[RuntimeProfile], List[GoSpan]] = (
        (0, False, 0), preferred, [])
    for rank, profile in enumerate(PROFILES):
        spans = _validated(records, profile, ranges, little)
        key = (len(spans), profile is preferred, -rank)
        if key > best[0]:
            best = (key, profile, spans)
    _key, profile, spans = best
    return (profile, spans) if spans else (preferred, [])


# -- heapArena.spans tables ---------------------------------------------------------


@dataclass
class _TableIndex:
    """Store the located span tables, validated spans, and readable page entries."""

    bases: Dict[int, Tuple[int, int]] = field(default_factory=dict)  # key -> (va, votes)
    spans: List[GoSpan] = field(default_factory=list)
    indexed_pages: Set[int] = field(default_factory=set)  # pages with a readable entry
    live_pages: Set[int] = field(default_factory=set)     # entry -> live mspan holding it
    in_use_starts: Set[int] = field(default_factory=set)  # pageInUse bits
    entries: Dict[int, int] = field(default_factory=dict)  # page -> mspan VA (0 = nil)
    records: Optional["_RecordCache"] = None
    recovered: Set[int] = field(default_factory=set)     # keys found via mheap_.arenas


def _page_index(va: int) -> int:
    return va // PAGE_SIZE


def _vote_tables(cap: _Captured, scan: Sequence[MappedRegion], spans: Sequence[GoSpan],
                 arena_bytes: int) -> Dict[int, Tuple[int, int]]:
    """``arena key -> (table VA, votes)`` for every table with enough votes."""
    by_va = {span.va: span for span in spans}
    values = np.array(sorted(by_va), dtype=np.uint64)
    pages_per_arena = arena_bytes // PAGE_SIZE
    votes: Counter = Counter()
    for va, data in cap.region_pieces(scan):
        words = cap.words(data)
        for index in np.flatnonzero(np.isin(words, values)):
            if index and words[index - 1] == words[index]:
                continue  # not the first page of the run
            span = by_va[int(words[index])]
            slot = _page_index(span.start) % pages_per_arena
            votes[(span.start // arena_bytes, va + 8 * int(index) - 8 * slot)] += 1
    return _best_bases(votes)


def _best_bases(votes: Counter) -> Dict[int, Tuple[int, int]]:
    best: Dict[int, Tuple[int, int]] = {}
    for (key, base), count in votes.most_common():
        if key not in best and count >= MIN_TABLE_VOTES:
            best[key] = (base, count)
    return best


def _read_paged(cap: _Captured, va: int, length: int) -> Iterator[Tuple[int, bytes]]:
    """Read the whole range if available. Otherwise yield readable 4 KiB pieces."""
    whole = cap.read(va, length)
    if whole is not None:
        yield va, whole
        return
    for start in range(va, va + length, _CAPTURE_PAGE):
        data = cap.read(start, min(_CAPTURE_PAGE, va + length - start))
        if data is not None:
            yield start, data


def _table_entries(cap: _Captured, key: int, base: int,
                   arena_bytes: int) -> Iterator[Tuple[int, int]]:
    """``(page VA, mspan VA or 0)`` of every captured entry of one table."""
    pages_per_arena = arena_bytes // PAGE_SIZE
    for va, data in _read_paged(cap, base, pages_per_arena * 8):
        first = (va - base) // 8
        for offset, value in enumerate(cap.words(data)):
            yield key * arena_bytes + (first + offset) * PAGE_SIZE, int(value)


def _in_use_starts(cap: _Captured, key: int, base: int, arena_bytes: int) -> Set[int]:
    """Span starts flagged in ``heapArena.pageInUse`` (right after ``spans``)."""
    pages_per_arena = arena_bytes // PAGE_SIZE
    bitmap_va = base + pages_per_arena * 8
    starts = set()
    for va, data in _read_paged(cap, bitmap_va, pages_per_arena // 8):
        for bit in np.flatnonzero(np.unpackbits(np.frombuffer(data, np.uint8),
                                                bitorder="little")):
            page = (va - bitmap_va) * 8 + int(bit)
            starts.add(key * arena_bytes + page * PAGE_SIZE)
    return starts


class _RecordCache:
    """``mspan`` records by VA, each read, decoded and validated once."""

    def __init__(self, cap: _Captured, profile: RuntimeProfile,
                 ranges: Sequence[Tuple[int, int]]):
        self._cap, self._profile, self._ranges = cap, profile, ranges
        self._records: Dict[int, Tuple[Optional[GoSpan], bool]] = {}

    def get(self, va: int) -> Tuple[Optional[GoSpan], bool]:
        """``(record or None, valid)`` for the record at *va*."""
        if va not in self._records:
            self._records[va] = self._load(va)
        return self._records[va]

    def _load(self, va: int) -> Tuple[Optional[GoSpan], bool]:
        raw = self._cap.read(va, self._profile.layout.read_length) if va else None
        span = None if raw is None else decode_mspan(
            raw, va, self._profile.layout, self._cap.little)
        valid = span is not None and not profile_violations(
            span, self._ranges, self._profile)
        return span, valid


def _index_tables(cap: _Captured, bases: Dict[int, Tuple[int, int]],
                  profile: RuntimeProfile, ranges: Sequence[Tuple[int, int]],
                  arena_bytes: int) -> _TableIndex:
    index = _TableIndex(records=_RecordCache(cap, profile, ranges))
    _add_tables(cap, index, bases, arena_bytes)
    return index


def _add_tables(cap: _Captured, index: _TableIndex, bases: Dict[int, Tuple[int, int]],
                arena_bytes: int) -> None:
    """Index the tables at *bases* into *index*, after the ones it already holds.

    Spans keep first-seen order and a later table's entry for an accepted
    span re-accepts the same record, so adding tables equals indexing the
    union from scratch -- without re-reading the tables already indexed."""
    records = index.records
    if records is None:
        raise ValueError("a span-table index needs its record cache")
    accepted: Dict[int, GoSpan] = {span.va: span for span in index.spans}
    for key, (base, _votes) in bases.items():
        index.bases[key] = (base, _votes)
        index.in_use_starts |= _in_use_starts(cap, key, base, arena_bytes)
        for page, mspan_va in _table_entries(cap, key, base, arena_bytes):
            index.indexed_pages.add(page)
            index.entries[page] = mspan_va
            span, valid = records.get(mspan_va)
            if span is None or not span.contains(page):
                continue
            if span.state in (SPAN_IN_USE, SPAN_MANUAL):
                index.live_pages.add(page)
            if valid:
                accepted[span.va] = replace(span, source="table")
    index.spans = list(accepted.values())


def _valid_entries(cap: _Captured, key: int, base: int, records: "_RecordCache",
                   arena_bytes: int) -> int:
    """How many entries of the table at *base* resolve to a valid span holding their page."""
    count = 0
    for page, mspan_va in _table_entries(cap, key, base, arena_bytes):
        span, valid = records.get(mspan_va) if mspan_va else (None, False)
        count += bool(valid and span is not None and span.contains(page))
    return count


def _arena_keys(regions: Iterable[MappedRegion], arena_bytes: int) -> Set[int]:
    """Every heapArena index a capable arena mapping overlaps."""
    return {key for r in regions for key in range(r.va // arena_bytes,
                                                  (r.end - 1) // arena_bytes + 1)}


def _recovered_bases(cap: _Captured, regions: _Regions, tables: _TableIndex,
                     spans_offset: Optional[int],
                     arena_bytes: int) -> Dict[int, Tuple[int, int]]:
    """Validated ``key -> (table VA, valid entries)`` found via ``mheap_.arenas``."""
    missing = _arena_keys(regions.capable, arena_bytes) - set(tables.bases)
    if spans_offset is None or not missing or tables.records is None:
        return {}
    found = tables_via_arena_map(cap.region_pieces(regions.scan),
                                 lambda va: _word(cap, va), tables.bases, missing,
                                 spans_offset, cap.little)
    out = {}
    for key, base in found.items():
        count = _valid_entries(cap, key, base, tables.records, arena_bytes)
        if count:
            out[key] = (base, count)
    return out


def _word(cap: _Captured, va: int) -> Optional[int]:
    raw = cap.read(va, 8)
    return None if raw is None else int(cap.words(raw)[0])


# -- assembling the span list -------------------------------------------------------


def _merge_spans(table: Sequence[GoSpan], scanned: Sequence[GoSpan]) -> Tuple[List[GoSpan], int]:
    """Keep table spans and add nonoverlapping scan spans. Count rejected overlaps."""
    merged = sorted(table, key=lambda s: s.start)
    known = {span.va for span in merged}
    conflicts = 0
    for span in sorted(scanned, key=lambda s: s.start):
        if span.va in known:
            continue
        if any(o.start < span.end and span.start < o.end for o in merged):
            conflicts += 1
            continue
        merged.append(span)
    return sorted(merged, key=lambda s: s.start), conflicts


def _attach_alloc_bits(cap: _Captured, span: GoSpan) -> GoSpan:
    if span.kind == "manual" or not span.alloc_bits_va or not span.nelems:
        return span
    return replace(span, alloc_bits=cap.read(span.alloc_bits_va, (span.nelems + 7) // 8))


def _arenas_with_spans(regions: _Regions, spans: Sequence[GoSpan]) -> Tuple[MappedRegion, ...]:
    """Hinted arenas, plus unhinted ones holding enough validated spans."""
    def count(region: MappedRegion) -> int:
        return sum(region.va <= s.start < region.end for s in spans)
    return regions.hinted + tuple(r for r in regions.unhinted
                                  if count(r) >= UNHINTED_ARENA_MIN_SPANS)


def _in_arenas(spans: Sequence[GoSpan], arenas: Sequence[MappedRegion]) -> List[GoSpan]:
    return [s for s in spans if any(a.va <= s.start < a.end for a in arenas)]


# -- coverage ------------------------------------------------------------------------


def _coverage(cap: _Captured, heap: "GoHeap", tables: _TableIndex,
              candidates: int, scan_count: int, conflicts: int) -> Dict[str, Any]:
    resident = cap.resident_pages(heap.arenas)
    covered = {page for page in resident if heap.span_at(page) is not None}
    in_use = (tables.live_pages & resident) | covered
    starts = {s.start for s in heap.spans if s.state == SPAN_IN_USE}
    return {
        "candidates": candidates, "spans": len(heap.spans),
        "spans_from_table": sum(s.source == "table" for s in heap.spans),
        "spans_scan_only": sum(s.source == "scan" for s in heap.spans),
        "spans_validated_by_scan": scan_count, "scan_conflicts": conflicts,
        "spans_by_kind": dict(Counter(s.kind for s in heap.spans)),
        "resident_arena_pages": len(resident),
        "resident_in_use_pages": len(in_use),
        "resident_in_use_pages_covered": len(covered),
        "in_use_coverage": round(len(covered) / len(in_use), 4) if in_use else None,
        "resident_pages_without_table_entry": len(resident - tables.indexed_pages),
        "page_in_use_bits": len(tables.in_use_starts),
        "page_in_use_bits_matched": len(tables.in_use_starts & starts),
        "span_tables_via_arena_map": len(tables.recovered),
        "resident_pages_without_span": sum(r.npages for r in heap.spanless_pages),
        "spanless_pages_by_reason": page_counts(heap.spanless_pages),
    }


# -- the heap --------------------------------------------------------------------------


@dataclass(frozen=True)
class GoObject:
    """One object slot: ``[start, start + size)`` of *span*, slot *index*."""

    start: int
    size: int
    span: GoSpan
    index: int
    alloc_state: str

    def offset_of(self, va: int) -> int:
        """Return the byte displacement from the start of the slot."""
        return va - self.start


@dataclass
class GoHeap:
    """The validated spans of one Go process and lookups over them.

    ``span_tables`` maps a heapArena index (``va // heapArenaBytes``) to
    the VA of its ``spans`` table and the votes that located it.
    """

    spans: Tuple[GoSpan, ...] = ()
    arenas: Tuple[MappedRegion, ...] = ()
    go_version: Optional[str] = None
    profile: Optional[RuntimeProfile] = None
    span_tables: Dict[int, Tuple[int, int]] = field(default_factory=dict)
    diagnostics: Tuple[str, ...] = ()
    coverage: Dict[str, Any] = field(default_factory=dict)
    platform: Optional[TargetPlatform] = None
    #: Resident arena pages in no parsed span, merged into runs with the
    #: table evidence of why (:mod:`~.golang_pages`): free page-heap pages
    #: (``run.free``) or pages whose state the capture cannot prove.
    spanless_pages: Tuple[GoPageRun, ...] = ()

    def __post_init__(self) -> None:
        self.spans = tuple(sorted(self.spans, key=lambda s: s.start))
        self._starts = [s.start for s in self.spans]

    def span_at(self, va: int) -> Optional[GoSpan]:
        """Return the span that contains *va*, or ``None``."""
        idx = bisect.bisect_right(self._starts, va) - 1
        if idx >= 0 and self.spans[idx].contains(va):
            return self.spans[idx]
        return None

    def object_at(self, va: int) -> Optional[GoObject]:
        """The object slot holding *va* (free slots too), else ``None``."""
        span = self.span_at(va)
        index = span.index_of(va) if span is not None else None
        return None if index is None else self._object(span, index)

    def iter_objects(self, span: GoSpan) -> Iterator[GoObject]:
        """Yield every slot in address order, including slots with unknown state."""
        for index in range(span.object_count):
            yield self._object(span, index)

    def _object(self, span: GoSpan, index: int) -> GoObject:
        return GoObject(span.start + index * span.object_size, span.object_size,
                        span, index, span.slot_state(index))

    def user_extent(self, obj: GoObject) -> Tuple[int, int]:
        """``(user_va, user_len)`` of *obj*: past a malloc type header, and a
        large span's object up to ``limit``."""
        span = obj.span
        header = span.header_length(self.profile)
        size = span.limit - span.start if span.kind == "large" else obj.size
        return obj.start + header, size - header

    def to_heap_layout(self, max_chunks: int = 200_000,
                       selects: Optional[Callable[[MappedRegion], bool]] = None,
                       semantics: Optional[GoSemantics] = None) -> HeapLayout:
        """Return one chunk per selected slot (plus one per span-less page run),
        up to *max_chunks*. With *semantics* (:func:`go_semantics_in_context`)
        each slot's ``extra`` also carries its Go type and reachability."""
        return _LayoutBuilder(self, max_chunks, selects, semantics).build()


# -- HeapLayout mapping ---------------------------------------------------------------


class _LayoutBuilder:
    """Turns a :class:`GoHeap` into the allocator-neutral :class:`HeapLayout`."""

    def __init__(self, heap: GoHeap, max_chunks: int,
                 selects: Optional[Callable[[MappedRegion], bool]],
                 semantics: Optional[GoSemantics] = None):
        self.heap, self.max_chunks, self.semantics = heap, max_chunks, semantics
        self.arenas = [a for a in heap.arenas if selects is None or selects(a)]
        self.keys = sorted({self._key(s.start) for s in heap.spans} | set(heap.span_tables))
        # Arenas holding only span-less pages are appended, so existing ids never shift.
        self.keys += sorted({self._key(r.va) for r in heap.spanless_pages} - set(self.keys))
        self.truncated = False
        # The summary counts every slot of heap.spans; when the chunks walk the
        # same spans in the same order, they count it as they go and the
        # summary only types what they did not reach (``resume``).
        self.spans = _in_arenas(heap.spans, self.arenas)
        self.tally = SlotTally() if semantics is not None and \
            len(self.spans) == len(heap.spans) else None
        self.resume = (len(heap.spans), 0)

    def _key(self, va: int) -> int:
        return va // heap_arena_bytes(self.heap.platform.os if self.heap.platform else "")

    def build(self) -> HeapLayout:
        chunks = self._chunks()
        diagnostics = self.heap.diagnostics + (
            (f"stopped after {self.max_chunks} chunks",) if self.truncated else ())
        return HeapLayout(
            allocator=GO_ALLOCATOR_KIND, version_hint=self._version_hint(),
            platform=self.heap.platform,
            regions=tuple(HeapRegion(a.va, a.size, a.name, "go_arena") for a in self.arenas),
            chunks=tuple(chunks), evidence=self._evidence(),
            confidence=self._confidence(), diagnostics=diagnostics,
            coverage=self._coverage(), arenas=self._heap_arenas())

    def _chunks(self) -> List[HeapChunk]:
        chunks: List[HeapChunk] = []
        for position, span in enumerate(self.spans):
            for obj in self.heap.iter_objects(span):
                if len(chunks) >= self.max_chunks:
                    self.truncated = True
                    self.resume = (position, obj.index)
                    return chunks
                chunks.append(self._chunk(obj))
        for run in self.heap.spanless_pages:
            if any(a.va <= run.va < a.end for a in self.arenas):
                if len(chunks) >= self.max_chunks:
                    self.truncated = True
                    return chunks
                chunks.append(self._page_chunk(run))
        return chunks

    def _page_chunk(self, run: GoPageRun) -> HeapChunk:
        """A span-less page run: free page-heap pages are FREE (stale payload of a
        freed span, ``FREE_DATA``); unprovable pages UNKNOWN (kept as user data)."""
        state = ChunkState.FREE if run.free else ChunkState.UNKNOWN
        return HeapChunk(
            va=run.va, size=run.size, state=state, header_len=0, user_va=run.va,
            user_len=run.size, bin=SPANLESS_BIN, arena_id=self.keys.index(self._key(run.va)),
            extra={"span_kind": "none", "page_state": run.reason, "npages": run.npages,
                   "alloc_state": FREE if run.free else "unknown"})

    def _chunk(self, obj: GoObject) -> HeapChunk:
        span = obj.span
        user_va, user_len = self.heap.user_extent(obj)
        return HeapChunk(
            va=obj.start, size=obj.size,
            state=_CHUNK_STATES.get(obj.alloc_state, ChunkState.UNKNOWN),
            header_len=user_va - obj.start, user_va=user_va, user_len=user_len,
            flags=span.spanclass, bin=_bin_name(span), extra=self._extra(obj),
            arena_id=self.keys.index(self._key(span.start)))

    def _extra(self, obj: GoObject) -> Dict[str, Any]:
        extra = _chunk_extra(obj)
        if self.semantics is not None:
            extra.update(self.semantics.chunk_extra(obj, self.tally))
        return extra

    def _coverage(self) -> Dict[str, Any]:
        coverage = dict(self.heap.coverage)
        if self.semantics is not None:
            coverage["go_runtime"] = self.semantics.summary(self.heap, self.tally, self.resume)
        return coverage

    def _heap_arenas(self) -> Tuple[HeapArena, ...]:
        arenas = []
        for arena_id, key in enumerate(self.keys):
            table = self.heap.span_tables.get(key)
            extra = {"arena_index": key, "spans_table_va": table[0] if table else None,
                     "table_votes": table[1] if table else 0}
            arenas.append(HeapArena(arena_id, "go_heap_arena", extra=extra))
        return tuple(arenas)

    def _version_hint(self) -> Optional[str]:
        profile = self.heap.profile.name if self.heap.profile else None
        return self.heap.go_version or profile

    def _confidence(self) -> float:
        if not self.heap.spans:
            return 0.0
        return 0.95 if self.heap.span_tables else 0.75

    def _evidence(self) -> Tuple[Evidence, ...]:
        found = []
        if self.heap.go_version:
            found.append(Evidence("content", f"Go buildinfo: {self.heap.go_version}", 0.5))
        if self.heap.spans and self.heap.profile:
            found.append(Evidence("content", f"{len(self.heap.spans)} validated mspan "
                                  f"records ({self.heap.profile.name} layout)", 0.9))
        return tuple(found)


#: :attr:`HeapChunk.bin` of a span-less page run (see :mod:`~.golang_pages`).
SPANLESS_BIN = "spanless_pages"


def _bin_name(span: GoSpan) -> str:
    return span.kind if span.kind != "small" else f"class_{span.sizeclass}"


def _chunk_extra(obj: GoObject) -> Dict[str, Any]:
    span = obj.span
    return {"span_start": span.start, "mspan_va": span.va, "spanclass": span.spanclass,
            "noscan": span.noscan, "index": obj.index, "alloc_state": obj.alloc_state,
            "span_kind": span.kind, "span_source": span.source}


# -- the parse -----------------------------------------------------------------------


def parse_go_heap(memory: VaMemory, regions: Sequence[MappedRegion]) -> GoHeap:
    """Find and validate Go ``mspan`` records in the captured memory.

    Pass the process mapping list as *regions*. The result includes
    diagnostics when the capture has insufficient runtime metadata.
    """
    platform = memory.platform
    if platform.pointer_size != 8:
        return GoHeap(diagnostics=(UNSUPPORTED_POINTER_DIAGNOSTIC,), platform=platform)
    found = _classify(regions, heap_arena_bytes(platform.os))
    if not found.hinted and not found.unhinted:
        return GoHeap(diagnostics=(NO_ARENA_DIAGNOSTIC,), platform=platform)
    return _Parse(_Captured(memory), found, regions).run()


class _Parse:
    """Validate runtime spans and calculate coverage for one capture."""

    def __init__(self, cap: _Captured, regions: _Regions,
                 all_regions: Sequence[MappedRegion]):
        self.cap, self.regions = cap, regions
        self.version = _find_version(cap, all_regions)
        self.preferred = profile_for_minor(go_minor(self.version))
        self.diagnostics: List[str] = []
        self._recovered: Set[int] = set()

    def run(self) -> GoHeap:
        ranges = _ranges(self.regions.capable)
        records = _candidate_records(self.cap, self.regions.scan, ranges)
        profile, scanned = _choose_profile(records, ranges, self.preferred, self.cap.little)
        if not scanned or profile is None:
            return self._empty(len(records))
        self._note_profile(profile)
        tables = self._tables(scanned, profile, ranges)
        spans, conflicts = _merge_spans(tables.spans, scanned)
        arenas = _arenas_with_spans(self.regions, spans)
        spans = [_attach_alloc_bits(self.cap, s) for s in _in_arenas(spans, arenas)]
        heap = GoHeap(tuple(spans), arenas, self.version, profile,
                      dict(tables.bases), platform=self.cap.memory.platform)
        heap.spanless_pages = self._spanless(heap, tables)
        heap.coverage = _coverage(self.cap, heap, tables, len(records),
                                  len(scanned), conflicts)
        self._recovered = tables.recovered
        heap.diagnostics = tuple(self.diagnostics + self._table_notes(heap, conflicts))
        return heap

    def _tables(self, scanned: List[GoSpan], profile: RuntimeProfile,
                ranges: Sequence[Tuple[int, int]]) -> _TableIndex:
        arena_bytes = self.regions.arena_bytes
        bases = _vote_tables(self.cap, self.regions.scan, scanned, arena_bytes)
        tables = _index_tables(self.cap, bases, profile, ranges, arena_bytes)
        extra = _recovered_bases(self.cap, self.regions, tables,
                                 spans_field_offset(profile, self.version), arena_bytes)
        if not extra:
            return tables
        _add_tables(self.cap, tables, extra, arena_bytes)
        tables.recovered = set(extra)
        return tables

    def _spanless(self, heap: GoHeap, tables: _TableIndex) -> Tuple[GoPageRun, ...]:
        arena_bytes = self.regions.arena_bytes
        records = tables.records
        return classify_pages(
            self.cap.resident_pages(heap.arenas),
            covered=lambda page: heap.span_at(page) is not None,
            tabled=lambda page: page // arena_bytes in heap.span_tables,
            entries=tables.entries,
            lookup=records.get if records is not None else lambda _va: (None, False))

    def _empty(self, candidates: int) -> GoHeap:
        scanned = sum(length for _va, length in self.cap.clipped(self.regions.scan))
        note = (f"no Go spans found: no valid mspan record among {candidates} "
                f"candidates in {scanned} captured bytes of non-arena anonymous "
                "memory (an arena-only slice holds no runtime metadata)")
        return GoHeap(arenas=self.regions.hinted, go_version=self.version,
                      profile=self.preferred, diagnostics=(note,),
                      coverage={"candidates": candidates, "spans": 0},
                      platform=self.cap.memory.platform)

    def _note_profile(self, profile: RuntimeProfile) -> None:
        if self.version is None:
            self.diagnostics.append(f"Go version unknown (no .go.buildinfo captured); "
                                    f"{profile.name} layout chosen by validation")
        elif profile is not self.preferred:
            self.diagnostics.append(f"{profile.name} layout validated more records than "
                                    f"the {self.version} default")

    def _table_notes(self, heap: GoHeap, conflicts: int) -> List[str]:
        notes = []
        keys = {s.start // self.regions.arena_bytes for s in heap.spans}
        for key in sorted(keys - set(heap.span_tables)):
            notes.append(f"heapArena {key:#x}: spans table not located; "
                         "its spans come from the memory scan only")
        if conflicts:
            notes.append(f"{conflicts} scanned mspan records overlap indexed spans; dropped")
        for key in sorted(set(heap.span_tables) & self._recovered):
            notes.append(f"heapArena {key:#x}: spans table found via mheap_.arenas "
                         "(too few scanned records to vote)")
        return notes


def parse_golang(memory: VaMemory, ctx: DetectContext,
                 options: ParseOptions) -> HeapLayout:
    """Build the requested layout from spans parsed across the capture."""
    heap = _cached_heap(memory, ctx)
    selects = options.selects if options.regions is not None else None
    return heap.to_heap_layout(options.max_chunks, selects, go_semantics_in_context(ctx))


_HEAP_CACHE_KEY = "_golang_heap"
#: A validated mspan table is structural proof of a Go heap (a cgo binary
#: also maps glibc, whose name signals would otherwise outscore the hint).
VALIDATED_SPANS_WEIGHT = 1.0


def _cached_heap(memory: VaMemory, ctx: DetectContext) -> GoHeap:
    """The parse of *ctx*, shared between the probe and the parser."""
    heap = ctx.__dict__.get(_HEAP_CACHE_KEY)
    if heap is None:
        heap = parse_go_heap(memory, ctx.regions)
        ctx.__dict__[_HEAP_CACHE_KEY] = heap
    return heap


def go_heap_in_context(ctx: DetectContext) -> GoHeap:
    """Return the cached :class:`GoHeap` shared with allocator detection."""
    return _cached_heap(ctx.memory, ctx)


_SEMANTICS_CACHE_KEY = "_golang_semantics"


def go_semantics_in_context(ctx: DetectContext) -> GoSemantics:
    """The cached :class:`~.golang_semantics.GoSemantics` of *ctx*'s Go heap:
    module metadata, slot types and reachability (built once, on first use)."""
    semantics = ctx.__dict__.get(_SEMANTICS_CACHE_KEY)
    if semantics is None:
        semantics = build_go_semantics(ctx.memory, ctx.regions, _cached_heap(ctx.memory, ctx))
        ctx.__dict__[_SEMANTICS_CACHE_KEY] = semantics
    return semantics


def _validated_evidence(ctx: DetectContext) -> List[Evidence]:
    heap = _cached_heap(ctx.memory, ctx)
    if not heap.spans or heap.profile is None:
        return []
    return [Evidence("content", f"{len(heap.spans)} validated mspan records "
                     f"({heap.profile.name} layout)", VALIDATED_SPANS_WEIGHT)]


def has_go_arena_hint(ctx: DetectContext) -> bool:
    """Is there an anonymous rw- mapping at a Go arena hint? Cheap: reads no bytes.

    The first test of :func:`probe_golang`; a pipeline-method probe uses it on
    the dumps it does not parse (:mod:`memdiver.app.pipeline_method`).
    """
    return any(_is_anonymous_rw(r) and is_arena_hint(r.va) for r in ctx.regions)


def probe_golang(ctx: DetectContext) -> DetectScore:
    """Content probe: a Go arena-hint mapping, a ``.go.buildinfo`` header,
    and validated ``mspan`` records.

    Without an arena-hint mapping the probe scores 0 and reads nothing, so
    a non-Go process never pays for the module-memory search or the parse.
    """
    hint = next((r for r in ctx.regions if _is_anonymous_rw(r) and is_arena_hint(r.va)), None)
    if hint is None:
        return DetectScore(0.0, [])
    evidence = [Evidence("content", f"anonymous rw- mapping at Go arena hint {hint.va:#x}", 0.3)]
    version = find_go_version(ctx.memory, ctx.regions)
    if version:
        evidence.append(Evidence("content", f"Go buildinfo: {version}", 0.6))
    evidence += _validated_evidence(ctx)
    score = 1.0 - math.prod(1.0 - e.weight for e in evidence)
    return DetectScore(round(score, 3), evidence)


__all__ = [
    "DESCRIPTOR_OVERRIDES", "GO_ALLOCATOR_KIND", "GoHeap", "GoObject", "GoSpan", "captured_runs",
    "OBJECT_PROVIDERS", "find_go_version", "go_heap_in_context", "go_object_provider",
    "go_semantics_in_context", "GoSemantics", "has_go_arena_hint",
    "parse_go_heap", "parse_golang", "probe_golang",
    "NO_ARENA_DIAGNOSTIC", "UNSUPPORTED_POINTER_DIAGNOSTIC",
    "UNHINTED_ARENA_MIN_SPANS", "MIN_TABLE_VOTES", "GoPageRun", "SPANLESS_BIN",
]


DESCRIPTOR_OVERRIDES: Dict[AllocatorKind, Tuple[DetectFn, ParseFn]] = {
    GO_ALLOCATOR_KIND: (probe_golang, parse_golang),
}


def go_object_provider(layout: HeapLayout, ctx: DetectContext) -> Optional[Any]:
    """Use the Go parser’s validated slots for object alignment.

    The ``object_provider`` hook (:class:`~memdiver.heap.registry.AllocatorDescriptor`):
    a :class:`~memdiver.engine.pointer_alignment.GoHeapObjects` over the heap parsed
    in *ctx* (cached, not parsed again); ``None`` (the layout's chunks) without
    validated spans.
    """
    from memdiver.engine.pointer_alignment import GoHeapObjects  # engine builds on heap
    heap = go_heap_in_context(ctx)
    return GoHeapObjects(heap) if heap.spans else None


OBJECT_PROVIDERS = {GO_ALLOCATOR_KIND: go_object_provider}

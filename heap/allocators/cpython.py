"""CPython heap: pymalloc pools and blocks, typed Python objects, freed-object residue.

The layout core (pool headers, free lists, ``PyObject`` typing, ``bytes``/``int``
decoders, version table) is the stdlib-only
:mod:`memdiver.vol3plugins.linux.secrets.cpython_heap`, shared with the Volatility 3
plugins; this module maps it onto the allocator-neutral :class:`HeapLayout`.

AUTO-DETECTED. A CPython process is also a glibc (or musl) process. :func:`probe_cpython`
scores 0 for a process without a mapped interpreter (no pool scan) and 0 for a Python
process without validated pymalloc pools, so both still detect as their malloc
allocator (``ptmalloc2`` on glibc). A Python process with a confirmed pymalloc arena
scores 1.0 -- the same as glibc -- and the higher registry priority makes ``cpython``
the verdict. ``allocator="cpython"`` (CLI ``--allocator cpython``, REST
``?allocator=cpython``, MCP ``allocator="cpython"``) still forces it. (Until
2026-11-20 the descriptor was opt-in and never ranked under ``"auto"``.)

COMPOSITE LAYOUT. pymalloc serves requests of at most 512 bytes; larger ones (and the
interpreter's own C allocations) are glibc chunks. The ``cpython`` layout holds both:

* every validated pool as an ``ALLOCATOR_META`` header chunk (``bin =
  "pymalloc_pool_header"``), one chunk per carved block (``bin = "pymalloc_<size>"``,
  ``in_use`` / ``free`` / ``unknown``; a free block's first word is ``FREE_LINK``) and
  one ``free`` chunk for the never-used tail (``bin = "pymalloc_virgin"``);
* the chunks of the process's malloc allocator -- the best auto-detected non-CPython
  candidate (ptmalloc2 on glibc) -- except those overlapping a pymalloc pool; their
  ``extra["allocator"]`` names it.

Every block or malloc chunk holding a validated ``PyObject`` carries
``extra["type"]`` (``tp_name``), ``object_va`` / ``object_offset`` (past the GC and
managed pre-header) and, when measurable, ``object_size``; ``bytes`` objects also
``bytes_len``. Freed blocks carry ``extra["residue"] = True``: only their first word
was overwritten, ``ob_type`` and the payload stay until the block is reused.

``coverage["cpython"]`` is the census (version and its source, arenas, pools per
block size, block states, top types live / freed, and how much of the captured
anonymous memory the pools and malloc chunks explain).
"""

from __future__ import annotations

import bisect
import math
import os
from dataclasses import dataclass, replace
from typing import Any, Dict, Iterator, List, Mapping, Optional, Sequence, Tuple

from memdiver.heap.allocators.golang import captured_runs
from memdiver.heap.memory import VaMemory
from memdiver.heap.model import (AllocatorKind, CensusBlock, CensusTable, ChunkState,
                                 Evidence, FreeList, HeapArena, HeapChunk, HeapLayout,
                                 HeapRegion, HeapRole, census_fraction)
from memdiver.heap.platform import MappedRegion, TargetPlatform
from memdiver.heap.registry import (DetectContext, DetectFn, DetectScore,
                                    ParseFn, ParseOptions, get_allocator)
from memdiver.vol3plugins.linux.secrets import cpython_heap as core

CPYTHON_ALLOCATOR_KIND = AllocatorKind.CPYTHON
PYMALLOC = "pymalloc"
ARENA_KIND = "pymalloc_arena"
POOL_HEADER_BIN = "pymalloc_pool_header"
VIRGIN_BIN = "pymalloc_virgin"
FREE_LIST_KIND = "pymalloc_pool"

NO_POOLS_DIAGNOSTIC = ("no pymalloc pool: no self-consistent pool header in the "
                       "captured anonymous rw- memory")
UNSUPPORTED_DIAGNOSTIC = "only 64-bit little-endian CPython heaps are supported"

#: Bytes read per piece of a captured run; a multiple of every pool size, so a
#: pool (aligned to its size) never straddles two pieces.
_READ_PIECE = 64 << 20
#: Bytes read from a malloc chunk to type the object it may hold.
_OBJECT_PROBE = 64
#: Largest malloc-held ``bytes``/``int`` object re-read to measure it.
_MAX_MEASURED_OBJECT = 1 << 20
_HEAP_CACHE_KEY = "_cpython_heap"
#: A confirmed arena of validated pool headers is structural proof of pymalloc
#: (as validated mspans are of a Go heap): it ties glibc's 1.0, and the higher
#: priority wins.
VALIDATED_POOLS_WEIGHT = 1.0

_BLOCK_STATES = {core.BLOCK_LIVE: ChunkState.IN_USE, core.BLOCK_FREE: ChunkState.FREE,
                 core.BLOCK_UNKNOWN: ChunkState.UNKNOWN}
_CORE_STATES = {ChunkState.IN_USE: core.BLOCK_LIVE, ChunkState.FREE: core.BLOCK_FREE,
                ChunkState.CACHED: core.BLOCK_FREE,
                ChunkState.QUARANTINED: core.BLOCK_FREE}

#: ``(va, length)`` of one captured run.
_Run = Tuple[int, int]


# -- interpreter and version ------------------------------------------------------


def interpreter_regions(regions: Sequence[MappedRegion]) -> List[MappedRegion]:
    """Mappings of a CPython interpreter image (``python3.X``, ``libpython3.X.so*``)."""
    return [r for r in regions if r.module_path
            and core.version_from_module_names([os.path.basename(r.module_path)])]


def find_python_version(memory: VaMemory, regions: Sequence[MappedRegion]
                        ) -> Tuple[Optional[Tuple[int, ...]], Optional[str]]:
    """``(version, source)``: ``Py_Version`` of a mapped interpreter, else its file name."""
    images = interpreter_regions(regions)
    paths = list(dict.fromkeys(r.module_path for r in images if r.module_path))
    for path in paths:
        base = min(r.va for r in images if r.module_path == path)
        exact = core.read_py_version(memory.read, base)
        if exact is not None:
            return exact, "Py_Version"
    named = core.version_from_module_names(os.path.basename(p) for p in paths)
    return (named, "module name") if named else (None, None)


# -- captured anonymous memory ----------------------------------------------------


def scan_regions(regions: Sequence[MappedRegion],
                 options: Optional[ParseOptions] = None) -> List[MappedRegion]:
    """Writable anonymous mappings (``[heap]`` included) a pymalloc arena may live in."""
    return [r for r in regions if _is_anonymous_rw(r)
            and (options is None or options.selects(r))]


def _is_anonymous_rw(region: MappedRegion) -> bool:
    if region.module_path or "/" in region.name or region.name.startswith("[stack"):
        return False
    return "w" in region.perms or not region.perms


def _whole_capture(memory: VaMemory) -> List[MappedRegion]:
    """A map-less (flat) dump: every captured run counts as anonymous rw- memory."""
    return [MappedRegion(va, length, "rw-", "", None, True)
            for va, length in captured_runs(memory)]


def _clipped(runs: Sequence[_Run], starts: Sequence[int], lo: int, hi: int) -> Iterator[_Run]:
    index = max(bisect.bisect_right(starts, lo) - 1, 0)
    for va, length in runs[index:]:
        if va >= hi:
            break
        start, end = max(va, lo), min(va + length, hi)
        if end > start:
            yield start, end - start


def _pieces(va: int, length: int) -> Iterator[_Run]:
    end = va + length
    while va < end:
        stop = min(end, (va // _READ_PIECE + 1) * _READ_PIECE)
        yield va, stop - va
        va = stop


def captured_segments(memory: VaMemory, regions: Sequence[MappedRegion]
                      ) -> Iterator[Tuple[int, bytes]]:
    """``(va, bytes)`` of every captured stretch inside *regions*, in bounded pieces."""
    runs = captured_runs(memory)
    starts = [va for va, _ in runs]
    for region in regions:
        for va, length in _clipped(runs, starts, region.va, region.end):
            for start, size in _pieces(va, length):
                data = memory.read(start, size)
                if data is not None:
                    yield start, data


def _captured_in(memory: VaMemory, regions: Sequence[MappedRegion]) -> Tuple[_Run, ...]:
    """VA-sorted captured runs inside *regions*."""
    runs = captured_runs(memory)
    starts = [va for va, _ in runs]
    return tuple(sorted(run for r in regions for run in _clipped(runs, starts, r.va, r.end)))


def covered_bytes(runs: Sequence[_Run], spans: Sequence[Tuple[int, int]]) -> int:
    """Bytes of the sorted *runs* ``(va, length)`` inside the union of *spans* ``(lo, hi)``."""
    total, index = 0, 0
    merged = _union(spans)
    for va, length in runs:
        end = va + length
        while index < len(merged) and merged[index][1] <= va:
            index += 1
        probe = index
        while probe < len(merged) and merged[probe][0] < end:
            total += min(end, merged[probe][1]) - max(va, merged[probe][0])
            probe += 1
    return total


def _union(spans: Sequence[Tuple[int, int]]) -> List[Tuple[int, int]]:
    merged: List[List[int]] = []
    for lo, hi in sorted(spans):
        if merged and lo <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], hi)
        elif hi > lo:
            merged.append([lo, hi])
    return [(lo, hi) for lo, hi in merged]


# -- the parse -------------------------------------------------------------------------


@dataclass
class CPythonHeap:
    """The pymalloc heap of one process, its type resolver and its version."""

    pymalloc: core.PymallocHeap
    resolver: core.TypeResolver
    version: Optional[Tuple[int, ...]] = None
    version_source: Optional[str] = None
    platform: Optional[TargetPlatform] = None
    anonymous_bytes: int = 0
    diagnostics: Tuple[str, ...] = ()
    #: Captured runs of the scanned anonymous memory (``anonymous_bytes`` in total).
    anonymous_runs: Tuple[_Run, ...] = ()

    @property
    def layout(self) -> core.PyLayout:
        return self.pymalloc.layout

    def object_at(self, va: int) -> Optional[core.TypedBlock]:
        """The pymalloc block holding *va* with its typed object, else ``None``."""
        pool = self.pymalloc.pool_at(va)
        block = pool.block_at(va) if pool is not None else None
        if pool is None or block is None:
            return None
        obj = None
        if block.state != core.BLOCK_VIRGIN:
            obj = core.object_in_block(block.va, pool.block_bytes(block), block.state,
                                       self.resolver, self.layout)
        return core.TypedBlock(pool, block, obj)


def _empty_heap(memory: VaMemory, note: str) -> CPythonHeap:
    return CPythonHeap(core.PymallocHeap([]), core.TypeResolver(memory.read),
                       platform=memory.platform, diagnostics=(note,))


def parse_cpython_heap(memory: VaMemory, regions: Sequence[MappedRegion],
                       options: Optional[ParseOptions] = None) -> CPythonHeap:
    """Find, validate and group every pymalloc pool of the process in *memory*."""
    platform = memory.platform
    if platform.pointer_size != 8 or platform.endianness != "little":
        return _empty_heap(memory, UNSUPPORTED_DIAGNOSTIC)
    version, source = find_python_version(memory, regions)
    scanned = scan_regions(regions, options) if regions else _whole_capture(memory)
    pymalloc = core.scan_pymalloc(captured_segments(memory, scanned), version)
    runs = _captured_in(memory, scanned)
    heap = CPythonHeap(pymalloc, core.TypeResolver(memory.read), version, source,
                       platform, sum(length for _va, length in runs), anonymous_runs=runs)
    heap.diagnostics = tuple(_heap_notes(heap))
    return heap


def _heap_notes(heap: CPythonHeap) -> List[str]:
    pymalloc = heap.pymalloc
    if not pymalloc.pools:
        return [NO_POOLS_DIAGNOSTIC]
    notes = []
    if heap.version is None:
        notes.append("CPython version unknown (no interpreter image or Py_Version "
                     f"captured); the {core.PY_DEFAULT_VERSION[0]}."
                     f"{core.PY_DEFAULT_VERSION[1]} object layout is assumed")
    broken = sum(1 for p in pymalloc.pools if p.freelist_note is not None)
    if broken:
        notes.append(f"{broken} pools: free list not walked to the end; "
                     "their unwalked blocks are 'unknown'")
    lone = sum(1 for a in pymalloc.arenas if not a.confirmed)
    if lone:
        notes.append(f"{lone} arenas hold a single unlinked pool (unconfirmed)")
    return notes


def cpython_heap_in_context(ctx: DetectContext) -> CPythonHeap:
    """The :class:`CPythonHeap` of *ctx*, parsed once and shared with detection."""
    heap = ctx.__dict__.get(_HEAP_CACHE_KEY)
    if heap is None:
        heap = parse_cpython_heap(ctx.memory, ctx.regions)
        ctx.__dict__[_HEAP_CACHE_KEY] = heap
    return heap


# -- objects -> chunk extras -----------------------------------------------------------


def object_fields(obj: Optional[core.PyObjectInfo], data: bytes,
                  layout: core.PyLayout) -> Dict[str, Any]:
    """``extra`` entries of a typed object (``{}`` when *obj* is ``None``)."""
    if obj is None:
        return {}
    fields: Dict[str, Any] = {"type": obj.type.name, "object_va": obj.va,
                              "object_offset": obj.preheader}
    if obj.refcnt is not None:
        fields["refcnt"] = obj.refcnt
    extent = core.object_extent(obj, data, layout)
    if extent is not None and obj.preheader + extent <= len(data):
        fields["object_size"] = extent
        if obj.type.name == "bytes":
            fields["bytes_len"] = extent - core.PYBYTES_BASIC_SIZE
    return fields


def _block_chunk(typed: core.TypedBlock, arena_id: int,
                 layout: core.PyLayout) -> HeapChunk:
    block, header = typed.block, typed.pool.header
    state = _BLOCK_STATES[block.state]
    extra: Dict[str, Any] = {"allocator": PYMALLOC, "pool_va": block.pool_va,
                             "szidx": header.szidx, "index": block.index}
    extra.update(object_fields(typed.obj, typed.pool.block_bytes(block), layout))
    if state is ChunkState.FREE:
        extra["residue"] = True
    roles = ((0, 8, HeapRole.FREE_LINK),) if state is ChunkState.FREE else None
    return HeapChunk(va=block.va, size=block.size, state=state, header_len=0,
                     user_va=block.va, user_len=block.size, flags=header.szidx,
                     bin=f"{PYMALLOC}_{block.size}", extra=extra, roles=roles,
                     arena_id=arena_id)


def _pool_header_chunk(pool: core.PymallocPool, arena_id: int) -> HeapChunk:
    header = pool.header
    extra = {"meta": True, "allocator": PYMALLOC, "szidx": header.szidx,
             "block_size": header.block_size, "count": header.count,
             "nextoffset": header.nextoffset, "arenaindex": header.arenaindex,
             "consistent": pool.count_consistent}
    return HeapChunk(va=pool.va, size=core.PYMALLOC_POOL_OVERHEAD, state=ChunkState.IN_USE,
                     header_len=core.PYMALLOC_POOL_OVERHEAD,
                     user_va=pool.va + core.PYMALLOC_POOL_OVERHEAD, user_len=0,
                     flags=header.szidx, bin=POOL_HEADER_BIN, extra=extra, arena_id=arena_id)


def _virgin_chunk(pool: core.PymallocPool, arena_id: int) -> Optional[HeapChunk]:
    header = pool.header
    virgin = header.total_blocks - header.carved_blocks
    if virgin <= 0:
        return None
    start = pool.va + core.PYMALLOC_POOL_OVERHEAD + header.carved_blocks * header.block_size
    return HeapChunk(va=start, size=pool.end - start, state=ChunkState.FREE, header_len=0,
                     user_va=start, user_len=virgin * header.block_size, flags=header.szidx,
                     bin=VIRGIN_BIN, arena_id=arena_id,
                     extra={"allocator": PYMALLOC, "pool_va": pool.va,
                            "virgin_blocks": virgin})


def _pool_free_list(pool: core.PymallocPool, arena_id: int) -> FreeList:
    note = pool.freelist_note or ""
    return FreeList(kind=FREE_LIST_KIND, index=pool.header.szidx, head_va=pool.va + 8,
                    chunk_vas=tuple(pool.va + off for off in pool.free_offsets),
                    cycle="cycles" in note, arena_id=arena_id)


# -- HeapLayout mapping ----------------------------------------------------------------


class _LayoutBuilder:
    """Turns a :class:`CPythonHeap` plus the malloc layout into one :class:`HeapLayout`."""

    def __init__(self, heap: CPythonHeap, ctx: DetectContext, options: ParseOptions):
        self.heap, self.ctx, self.options = heap, ctx, options
        self.notes: List[str] = list(heap.diagnostics)
        self.truncated = False

    def build(self) -> HeapLayout:
        malloc = self._malloc_layout()
        first_id = 1 + max((a.arena_id for a in malloc.arenas), default=-1) if malloc else 0
        py_chunks, free_lists = self._pymalloc_chunks(first_id)
        malloc_chunks = self._malloc_chunks(malloc, len(py_chunks))
        if self.truncated:
            self.notes.append(f"stopped after {self.options.max_chunks} chunks")
        return HeapLayout(
            allocator=CPYTHON_ALLOCATOR_KIND, version_hint=self._version_hint(),
            platform=self.heap.platform or (malloc.platform if malloc else None),
            regions=(malloc.regions if malloc else ()) + self._regions(first_id),
            chunks=tuple(py_chunks + malloc_chunks),
            free_lists=(malloc.free_lists if malloc else ()) + tuple(free_lists),
            evidence=self._evidence(), confidence=self._confidence(),
            diagnostics=tuple(self.notes),
            coverage=self._coverage(malloc, malloc_chunks),
            arenas=(malloc.arenas if malloc else ()) + self._arenas(first_id))

    # -- pymalloc ----------------------------------------------------------------------

    def _pymalloc_chunks(self, first_id: int) -> Tuple[List[HeapChunk], List[FreeList]]:
        chunks: List[HeapChunk] = []
        free_lists: List[FreeList] = []
        limit = self.options.max_chunks
        for arena_id, pool in self._pools(first_id):
            if len(chunks) >= limit:
                self.truncated = True
                break
            chunks += self._pool_chunks(pool, arena_id, self.heap.layout)
            if pool.free_offsets:
                free_lists.append(_pool_free_list(pool, arena_id))
        if len(chunks) > limit:
            self.truncated = True
            del chunks[limit:]
        return chunks, free_lists

    def _pools(self, first_id: int) -> Iterator[Tuple[int, core.PymallocPool]]:
        for arena_id, arena in enumerate(self.heap.pymalloc.arenas, start=first_id):
            for pool in arena.pools:
                yield arena_id, pool

    def _pool_chunks(self, pool: core.PymallocPool, arena_id: int,
                     layout: core.PyLayout) -> List[HeapChunk]:
        chunks = [_pool_header_chunk(pool, arena_id)]
        for block in pool.blocks(include_virgin=False):
            obj = core.object_in_block(block.va, pool.block_bytes(block), block.state,
                                       self.heap.resolver, layout)
            chunks.append(_block_chunk(core.TypedBlock(pool, block, obj), arena_id, layout))
        virgin = _virgin_chunk(pool, arena_id)
        return chunks + ([virgin] if virgin is not None else [])

    def _regions(self, first_id: int) -> Tuple[HeapRegion, ...]:
        names = {r.va: r.name for r in self.ctx.regions}
        starts = sorted(names)
        regions = []
        for arena_id, arena in enumerate(self.heap.pymalloc.arenas, start=first_id):
            index = bisect.bisect_right(starts, arena.lo) - 1
            name = names[starts[index]] if index >= 0 else ""
            regions.append(HeapRegion(arena.lo, arena.hi - arena.lo, name, ARENA_KIND, arena_id))
        return tuple(regions)

    def _arenas(self, first_id: int) -> Tuple[HeapArena, ...]:
        return tuple(
            HeapArena(arena_id, ARENA_KIND, region_vas=(arena.lo,),
                      extra={"arenaindex": arena.arenaindex, "pools": len(arena.pools),
                             "confirmed": arena.confirmed, "lo": arena.lo, "hi": arena.hi})
            for arena_id, arena in enumerate(self.heap.pymalloc.arenas, start=first_id))

    # -- malloc --------------------------------------------------------------------------

    def _malloc_layout(self) -> Optional[HeapLayout]:
        kind = _malloc_kind(self.ctx)
        desc = get_allocator(kind) if kind is not None else None
        if kind is None or desc is None or desc.parse is None:
            self.notes.append("no malloc allocator detected beside pymalloc")
            return None
        try:
            return desc.parse(self.ctx.memory, self.ctx, self.options)
        except Exception as exc:  # noqa: BLE001 — pymalloc stands on its own
            self.notes.append(f"{kind.value} (malloc) parser raised {exc!r}")
            return None

    def _malloc_chunks(self, malloc: Optional[HeapLayout], used: int) -> List[HeapChunk]:
        if malloc is None:
            return []
        self.notes += [f"{malloc.allocator.value}: {note}" for note in malloc.diagnostics]
        pools = [(p.va, p.end) for p in self.heap.pymalloc.pools]
        kept = [c for c in malloc.chunks if not _overlaps(pools, c.va, c.end)]
        if len(kept) < len(malloc.chunks):
            self.notes.append(f"{len(malloc.chunks) - len(kept)} {malloc.allocator.value} "
                              "chunks overlap pymalloc pools; dropped")
        room = max(self.options.max_chunks - used, 0)
        if len(kept) > room:
            self.truncated = True
        return [self._typed_malloc_chunk(c, malloc.allocator) for c in kept[:room]]

    def _typed_malloc_chunk(self, chunk: HeapChunk, kind: AllocatorKind) -> HeapChunk:
        extra = dict(chunk.extra)
        extra["allocator"] = kind.value
        if chunk.user_len >= 16 and chunk.bin != "top" and not chunk.extra.get("meta"):
            extra.update(self._malloc_object(chunk))
        return replace(chunk, extra=extra)

    def _malloc_object(self, chunk: HeapChunk) -> Dict[str, Any]:
        read = self.ctx.memory.read
        state = _CORE_STATES.get(chunk.state, core.BLOCK_UNKNOWN)
        data = read(chunk.user_va, min(chunk.user_len, _OBJECT_PROBE))
        obj = core.object_in_block(chunk.user_va, data, state, self.heap.resolver,
                                   self.heap.layout) if data else None
        if obj is not None and obj.type.name in ("bytes", "int"):
            data = read(chunk.user_va, min(chunk.user_len, _MAX_MEASURED_OBJECT)) or data
        return object_fields(obj, data or b"", self.heap.layout)

    # -- summary -------------------------------------------------------------------------

    def _version_hint(self) -> Optional[str]:
        version = self.heap.version
        return "CPython " + ".".join(str(v) for v in version) if version else None

    def _confidence(self) -> float:
        arenas = self.heap.pymalloc.arenas
        if not arenas:
            return 0.0
        return 0.95 if any(a.confirmed for a in arenas) else 0.6

    def _evidence(self) -> Tuple[Evidence, ...]:
        return tuple(_content_evidence(self.heap))

    def _coverage(self, malloc: Optional[HeapLayout],
                  malloc_chunks: List[HeapChunk]) -> Dict[str, Any]:
        coverage: Dict[str, Any] = {"cpython": cpython_census(self.heap, malloc_chunks)}
        if malloc is not None:
            coverage["malloc"] = {"allocator": malloc.allocator.value, **malloc.coverage}
        return coverage


def _malloc_kind(ctx: DetectContext) -> Optional[AllocatorKind]:
    """The best auto-detected allocator other than CPython and the generic walker."""
    from memdiver.heap.detect import rank_candidates

    skip = (CPYTHON_ALLOCATOR_KIND, AllocatorKind.GENERIC)
    best = next((c.kind for c in rank_candidates(ctx) if c.score > 0 and c.kind not in skip),
                None)
    return best


def _overlaps(spans: Sequence[Tuple[int, int]], lo: int, hi: int) -> bool:
    index = bisect.bisect_right(spans, (hi,)) - 1
    while index >= 0 and spans[index][1] > lo:
        if spans[index][0] < hi:
            return True
        index -= 1
    return False


def cpython_census(heap: CPythonHeap, malloc_chunks: Sequence[HeapChunk] = ()) -> Dict[str, Any]:
    """``coverage["cpython"]``: the core census plus version and explained bytes."""
    stats: Dict[str, Any] = dict(core.census(heap.pymalloc, heap.resolver))
    stats["version_source"] = heap.version_source
    stats["anonymous_bytes"] = heap.anonymous_bytes
    stats["malloc_chunk_bytes"] = sum(c.size for c in malloc_chunks)
    spans = [(p.va, p.end) for p in heap.pymalloc.pools] + [(c.va, c.end) for c in malloc_chunks]
    explained = covered_bytes(heap.anonymous_runs, spans)
    stats["explained_bytes"] = explained
    stats["explained_fraction"] = (round(explained / heap.anonymous_bytes, 4)
                                   if heap.anonymous_bytes else None)
    stats["malloc_typed_objects"] = sum(1 for c in malloc_chunks if "type" in c.extra)
    return stats


#: Rows of each "top types" table in the census block.
CENSUS_TOP_TYPES = 8
_TOP_TYPE_TABLES = (("live", "Top live types"), ("free", "Top freed types (residue)"))


def census_block(coverage: Mapping[str, Any]) -> Optional[CensusBlock]:
    """The ``coverage["cpython"]`` census as a report block (``None`` without one)."""
    census = coverage.get("cpython")
    if not isinstance(census, dict):
        return None
    blocks = census.get("blocks", {})
    version = ".".join(str(v) for v in census.get("version") or []) or "unknown"
    facts = (
        ("Version", f"{version} ({census.get('version_source') or 'not found'})"),
        ("Arenas", f"{census.get('arenas')}  pools: {census.get('pools')} "
                   f"({census.get('pool_bytes')} bytes)"),
        ("Blocks", f"live {blocks.get('live', 0)}  freed {blocks.get('free', 0)}  "
                   f"virgin {blocks.get('virgin', 0)}  unknown {blocks.get('unknown', 0)}"),
        ("Explained", f"{census_fraction(census.get('explained_fraction'))} of "
                      f"{census.get('anonymous_bytes')} captured anonymous bytes"))
    tables = tuple(
        CensusTable(("TYPE", "COUNT", "BYTES"), tuple(
            (r["type"], r["count"], r["bytes"])
            for r in census.get("top_types", {}).get(state, [])[:CENSUS_TOP_TYPES]),
            title=label)
        for state, label in _TOP_TYPE_TABLES)
    return CensusBlock("CPython (pymalloc)", facts, tables)


# -- registry entry points -------------------------------------------------------------


def parse_cpython(memory: VaMemory, ctx: DetectContext,
                  options: ParseOptions) -> HeapLayout:
    """:data:`~memdiver.heap.registry.ParseFn` entry point (pymalloc + malloc layout)."""
    if options.regions is None:
        heap = cpython_heap_in_context(ctx)
    else:
        heap = parse_cpython_heap(memory, ctx.regions, options)
    return _LayoutBuilder(heap, ctx, options).build()


def _content_evidence(heap: CPythonHeap) -> List[Evidence]:
    found = []
    if heap.version is not None:
        version = ".".join(str(v) for v in heap.version)
        found.append(Evidence("content", f"CPython {version} ({heap.version_source})", 0.3))
    pymalloc = heap.pymalloc
    if pymalloc.pools:
        confirmed = any(a.confirmed for a in pymalloc.arenas)
        weight = VALIDATED_POOLS_WEIGHT if confirmed else 0.5
        found.append(Evidence("content", f"{len(pymalloc.pools)} validated pymalloc pools "
                              f"in {len(pymalloc.arenas)} arenas", weight))
    return found


def probe_cpython(ctx: DetectContext) -> DetectScore:
    """Content probe: a mapped CPython interpreter and validated pymalloc pools.

    Without an interpreter image (``python3.X`` / ``libpython3.X``) the probe scores 0
    and reads nothing, so a non-Python process never pays for the pool scan. An
    interpreter without a validated pymalloc pool also scores 0 (its evidence kept):
    the process falls back to its malloc allocator instead of a pool-less layout.
    """
    images = interpreter_regions(ctx.regions)
    if not images:
        return DetectScore(0.0, [])
    name = os.path.basename(images[0].module_path or "")
    evidence = [Evidence("module", f"CPython interpreter mapped: {name}", 0.3)]
    heap = cpython_heap_in_context(ctx)
    evidence += _content_evidence(heap)
    if not heap.pymalloc.pools:
        evidence.append(Evidence("content", NO_POOLS_DIAGNOSTIC, 0.0))
        return DetectScore(0.0, evidence)
    score = 1.0 - math.prod(1.0 - e.weight for e in evidence)
    return DetectScore(round(score, 3), evidence)


__all__ = [
    "CENSUS_BLOCKS", "CENSUS_TOP_TYPES", "CPYTHON_ALLOCATOR_KIND", "CPythonHeap",
    "DESCRIPTOR_OVERRIDES", "NO_POOLS_DIAGNOSTIC", "OBJECT_PROVIDERS",
    "UNSUPPORTED_DIAGNOSTIC", "captured_segments", "census_block", "covered_bytes",
    "cpython_census", "cpython_object_provider",
    "cpython_heap_in_context", "find_python_version", "interpreter_regions",
    "object_fields", "parse_cpython", "parse_cpython_heap", "probe_cpython", "scan_regions",
]


DESCRIPTOR_OVERRIDES: Dict[AllocatorKind, Tuple[DetectFn, ParseFn]] = {
    CPYTHON_ALLOCATOR_KIND: (probe_cpython, parse_cpython),
}


def cpython_object_provider(layout: HeapLayout, ctx: DetectContext) -> Optional[Any]:
    """Pointer-alignment objects of a CPython layout: each typed ``PyObject``'s extent.

    The ``object_provider`` hook: a
    :class:`~memdiver.engine.pointer_alignment.CPythonHeapObjects` over *layout*
    (``None``, the generic chunk view, when it has no chunks).
    """
    from memdiver.engine.pointer_alignment import CPythonHeapObjects  # engine builds on heap
    return CPythonHeapObjects(layout) if layout.chunks else None


OBJECT_PROVIDERS = {CPYTHON_ALLOCATOR_KIND: cpython_object_provider}
CENSUS_BLOCKS = {CPYTHON_ALLOCATOR_KIND: (census_block,)}

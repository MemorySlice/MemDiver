"""CPython object layout and the pymalloc (obmalloc) small-object allocator, symbol-free.

The ONE implementation behind MemDiver's ``cpython`` heap allocator
(``memdiver.heap.allocators.cpython``) and any Volatility 3 plugin that looks at Python
heaps. Stdlib only, Python 3.8-safe, paste-safe (see this package's ``__init__``).

WHAT PYMALLOC IS. CPython serves every request of at most
:data:`PYMALLOC_SMALL_REQUEST_THRESHOLD` (512) bytes from its own allocator
(``Objects/obmalloc.c``, layout in ``Include/internal/pycore_obmalloc.h``); larger
requests go to ``PyMem_RawMalloc`` (glibc ``malloc`` on Linux). Small requests land in
**blocks** of one size class (multiples of :data:`PYMALLOC_ALIGNMENT`, 16 bytes on 64-bit),
carved from **pools** (4 KiB or 16 KiB, aligned to their size), carved from **arenas**
(256 KiB or 1 MiB anonymous ``mmap``\\ s -- not malloc chunks, so a glibc heap walk never
sees them). Every pool starts with a 48-byte ``struct pool_header``::

    +0  ref.count      uint32 (+4 padding)   allocated blocks in the pool
    +8  freeblock      block*                head of the pool's free list
    +16 nextpool       pool*                 size-class ring / arena free-pool list
    +24 prevpool       pool*
    +32 arenaindex     uint32                index of the owning arena_object
    +36 szidx          uint32                size class: block size = (szidx + 1) * 16
    +40 nextoffset     uint32                offset of the first never-used block
    +44 maxnextoffset  uint32                pool_size - block size

DETECTION (:func:`find_pools`) needs no symbols: every 4 KiB-aligned address of the scanned
(anonymous, writable) memory is parsed as a pool header and kept only when the header is
self-consistent (:func:`pool_header_problem`): ``szidx < 32``; ``maxnextoffset + size`` is a
pool size the address is aligned to; ``nextoffset`` sits on a block boundary between the
second block and the pool end; ``ref.count`` does not exceed the blocks carved so far; and
``freeblock`` is ``NULL`` or a carved block. Pools are grouped into arenas by ``arenaindex``
within one arena span (:func:`group_arenas`); an arena with a single pool and no
``nextpool``/``prevpool`` link to a sibling pool is reported as unconfirmed.

BLOCKS (:meth:`PymallocPool.blocks`). Blocks below ``nextoffset`` were handed out at least
once: those on the pool free list (walked from ``freeblock``; each free block's first word
links to the next) are FREE, the rest LIVE; blocks at or beyond ``nextoffset`` are VIRGIN in
this incarnation of the pool. A freed block keeps everything except its first word, which
the free-list link overwrites (``ob_refcnt`` of a plain object, ``_gc_next`` of a GC one):
``ob_type`` and the payload survive until the block is reused -- freed ``bytes`` objects
holding secrets stay readable (*residue*).

OBJECTS (:func:`object_in_block`). A block holds a ``PyObject`` at offset 0, 16 (a 16-byte
``PyGC_Head`` precedes GC objects) or 32 (3.11+: two managed dict/weakref words precede
that). ``ob_type`` must point to a ready type object (:class:`TypeResolver`: printable
``tp_name``, sane ``tp_basicsize``/``tp_itemsize``, ``Py_TPFLAGS_READY``, a metatype chain
ending at ``type``), and the type's own GC / managed flags must predict the same offset.

DECODERS. :func:`decode_bytes` (``PyBytesObject``: size at +16, cached hash at +24, the
NUL-terminated payload at +32) and :func:`decode_int` (``PyLongObject``: ``ob_size`` before
3.12, ``lv_tag = ndigits << 3 | sign`` from 3.12; 30-bit digits at +24) read live and freed
objects alike.

VERSIONS (:data:`PY_LAYOUTS`, 64-bit): 3.8/3.9 use 256 KiB arenas and 4 KiB pools; 3.10+
(radix tree, the default) 1 MiB arenas and 16 KiB pools (1 MiB / 4 KiB when built without
the radix tree -- detection reads the pool size from each header, so all three work).
The version comes from the mapped interpreter's file name (``python3.12``,
``libpython3.11.so.1.0``) or, when its pages are captured, the ``Py_Version`` dynamic symbol
(3.11+, :func:`read_py_version`).

LIMITS. 64-bit little-endian only; free-threaded (``3.13t``) builds use mimalloc and are
not covered; a pool whose header page was not captured is invisible; heap-type names that
are not printable ASCII are not resolved. Nothing here prints or logs object payloads.
"""

import bisect
import re
import struct
from collections import Counter
from typing import (Callable, Dict, Iterable, Iterator, List, NamedTuple, Optional,
                    Sequence, Set, Tuple)

#: ``read(va, n) -> bytes | None`` -- exactly *n* captured bytes at *va*, or ``None``.
ReadFn = Callable[[int, int], Optional[bytes]]

PYMALLOC_POINTER_SIZE = 8
PYMALLOC_ALIGNMENT = 16
PYMALLOC_SMALL_REQUEST_THRESHOLD = 512
PYMALLOC_NB_SMALL_SIZE_CLASSES = PYMALLOC_SMALL_REQUEST_THRESHOLD // PYMALLOC_ALIGNMENT
#: ``sizeof(struct pool_header)`` rounded up to the alignment (64-bit).
PYMALLOC_POOL_OVERHEAD = 48
PYMALLOC_POOL_SIZES = (4096, 16384)
PYMALLOC_ARENA_SIZES = (256 * 1024, 1024 * 1024)
#: Pool headers are looked for at every multiple of the smallest pool size.
PYMALLOC_SCAN_STEP = 4096

BLOCK_LIVE = "live"
BLOCK_FREE = "free"
BLOCK_VIRGIN = "virgin"
BLOCK_UNKNOWN = "unknown"

LONG_LAYOUT_OB_SIZE = "ob_size"
LONG_LAYOUT_LV_TAG = "lv_tag"
PYLONG_SHIFT = 30
PYLONG_DIGIT_SIZE = 4
PYLONG_DIGITS_OFFSET = 24
PYBYTES_SVAL_OFFSET = 32
#: ``offsetof(PyBytesObject, ob_sval) + 1`` -- a bytes object of length n needs 33 + n.
PYBYTES_BASIC_SIZE = 33
PY_GC_HEAD_SIZE = 16
PY_MANAGED_PREHEADER_SIZE = 16

TPFLAGS_MANAGED_WEAKREF = 1 << 3
TPFLAGS_MANAGED_DICT = 1 << 4
TPFLAGS_READY = 1 << 12
TPFLAGS_HAVE_GC = 1 << 14
TPFLAGS_TYPE_SUBCLASS = 1 << 31
#: ``offsetof(PyTypeObject, tp_flags)`` on 64-bit, unchanged since Python 3.0.
PYTYPE_FLAGS_OFFSET = 168
PYTYPE_READ_SIZE = PYTYPE_FLAGS_OFFSET + 8


class PyLayout(NamedTuple):
    """Version-dependent facts of one CPython minor (64-bit, default build)."""

    version: Tuple[int, int]
    arena_size: int
    pool_size: int
    long_layout: str
    #: 3.12+: a refcount at or above this marks an immortal object.
    immortal_refcnt: Optional[int]
    #: 3.11+: managed dict (and 3.12+ weakref) words may precede the GC head.
    managed_preheader: bool


def _pyh_layout(minor: int) -> PyLayout:
    radix = minor >= 10
    return PyLayout(
        version=(3, minor),
        arena_size=PYMALLOC_ARENA_SIZES[1] if radix else PYMALLOC_ARENA_SIZES[0],
        pool_size=PYMALLOC_POOL_SIZES[1] if radix else PYMALLOC_POOL_SIZES[0],
        long_layout=LONG_LAYOUT_LV_TAG if minor >= 12 else LONG_LAYOUT_OB_SIZE,
        immortal_refcnt=(0xFFFFFFFF >> 2) if minor >= 12 else None,
        managed_preheader=minor >= 11,
    )


#: Supported minors (64-bit). Unknown versions fall back to :data:`PY_DEFAULT_VERSION`.
PY_LAYOUTS: Dict[Tuple[int, int], PyLayout] = {
    (3, minor): _pyh_layout(minor) for minor in range(8, 14)}
PY_DEFAULT_VERSION = (3, 12)


def layout_for(version: Optional[Sequence[int]]) -> PyLayout:
    """The :class:`PyLayout` of *version* (``(major, minor[, micro])``).

    Newer minors map to the newest known layout, older ones (and ``None``) to the default.
    """
    if not version or len(version) < 2 or int(version[0]) != 3:
        return PY_LAYOUTS[PY_DEFAULT_VERSION]
    minor = int(version[1])
    newest = max(PY_LAYOUTS)
    if minor > newest[1]:
        return PY_LAYOUTS[newest]
    return PY_LAYOUTS.get((3, minor), PY_LAYOUTS[PY_DEFAULT_VERSION])


# --------------------------------------------------------------------------- pool headers

_pyh_HEADER = struct.Struct("<IIQQQIIII")
_pyh_U64 = struct.Struct("<Q")
_pyh_I64 = struct.Struct("<q")


class PoolHeader(NamedTuple):
    """One parsed ``struct pool_header`` at ``va``."""

    va: int
    count: int  # type: ignore[assignment]  # pool_header.ref.count (shadows tuple.count)
    freeblock: int
    nextpool: int
    prevpool: int
    arenaindex: int
    szidx: int
    nextoffset: int
    maxnextoffset: int

    @property
    def block_size(self) -> int:
        return (self.szidx + 1) * PYMALLOC_ALIGNMENT

    @property
    def pool_size(self) -> int:
        return self.maxnextoffset + self.block_size

    @property
    def total_blocks(self) -> int:
        return (self.pool_size - PYMALLOC_POOL_OVERHEAD) // self.block_size

    @property
    def carved_blocks(self) -> int:
        """Blocks below ``nextoffset``: handed out at least once in this incarnation."""
        carved = (self.nextoffset - PYMALLOC_POOL_OVERHEAD) // self.block_size
        return min(carved, self.total_blocks)


def parse_pool_header(data: bytes, offset: int, va: int) -> Optional[PoolHeader]:
    """The header at ``data[offset:]`` (address *va*), or ``None`` when too short."""
    if offset < 0 or offset + _pyh_HEADER.size > len(data):
        return None
    count, _pad, free, nxt, prv, arena, szidx, nextoff, maxnext = \
        _pyh_HEADER.unpack_from(data, offset)
    return PoolHeader(va, count, free, nxt, prv, arena, szidx, nextoff, maxnext)


def pool_header_problem(header: PoolHeader,
                        pool_sizes: Sequence[int] = PYMALLOC_POOL_SIZES) -> Optional[str]:
    """Why *header* is not a live pymalloc pool header (``None`` = consistent)."""
    if header.szidx >= PYMALLOC_NB_SMALL_SIZE_CLASSES:
        return "szidx out of range"
    size, pool_size = header.block_size, header.pool_size
    if pool_size not in pool_sizes or header.va % pool_size:
        return "maxnextoffset does not match an aligned pool size"
    first_free = PYMALLOC_POOL_OVERHEAD + 2 * size
    if not first_free <= header.nextoffset <= pool_size:
        return "nextoffset outside the pool"
    if (header.nextoffset - PYMALLOC_POOL_OVERHEAD) % size:
        return "nextoffset not on a block boundary"
    if header.count > header.carved_blocks:
        return "ref.count exceeds the carved blocks"
    return _pyh_freeblock_problem(header)


def _pyh_freeblock_problem(header: PoolHeader) -> Optional[str]:
    if header.freeblock == 0:
        return None
    offset = header.freeblock - header.va
    if not PYMALLOC_POOL_OVERHEAD <= offset < header.nextoffset:
        return "freeblock outside the carved blocks"
    if (offset - PYMALLOC_POOL_OVERHEAD) % header.block_size:
        return "freeblock not on a block boundary"
    return None


# --------------------------------------------------------------------------- pools and blocks


class PymallocBlock(NamedTuple):
    """One block of a pool: address, size, index in the pool and allocation state."""

    va: int
    size: int
    index: int  # type: ignore[assignment]  # block index in the pool (shadows tuple.index)
    state: str
    pool_va: int


class PymallocPool:
    """A validated pool: its header, its captured bytes and its walked free list.

    ``data`` holds the pool's bytes from the header on (shorter than the pool when the
    capture ends early). ``free_offsets`` are the free-list blocks' offsets in walk order;
    ``freelist_note`` says why the walk stopped early (``None`` = it reached ``NULL``).
    """

    def __init__(self, header: PoolHeader, data: bytes):
        self.header = header
        self.data = data
        self.free_offsets, self.freelist_note = _pyh_walk_freelist(header, data)
        self._free_set = frozenset(self.free_offsets)

    @property
    def va(self) -> int:
        return self.header.va

    @property
    def size(self) -> int:
        return self.header.pool_size

    @property
    def end(self) -> int:
        return self.header.va + self.header.pool_size

    @property
    def complete(self) -> bool:
        """The whole pool was captured."""
        return len(self.data) >= self.size

    @property
    def live_count(self) -> int:
        return self.header.carved_blocks - len(self.free_offsets)

    @property
    def count_consistent(self) -> bool:
        """``ref.count`` equals the carved blocks minus the walked free list."""
        return self.freelist_note is None and self.live_count == self.header.count

    def block_state(self, offset: int) -> str:
        header = self.header
        if offset >= header.nextoffset:
            return BLOCK_VIRGIN
        if offset in self._free_set:
            return BLOCK_FREE
        return BLOCK_UNKNOWN if self.freelist_note is not None else BLOCK_LIVE

    def blocks(self, include_virgin: bool = True) -> Iterator[PymallocBlock]:
        """Every block in address order (VIRGIN ones only when *include_virgin*)."""
        header = self.header
        size = header.block_size
        for index in range(header.total_blocks):
            offset = PYMALLOC_POOL_OVERHEAD + index * size
            state = self.block_state(offset)
            if state == BLOCK_VIRGIN and not include_virgin:
                break
            yield PymallocBlock(header.va + offset, size, index, state, header.va)

    def block_at(self, va: int) -> Optional[PymallocBlock]:
        """The block holding *va* (``None`` in the header or the slack after the last)."""
        offset = va - self.header.va - PYMALLOC_POOL_OVERHEAD
        size = self.header.block_size
        if offset < 0 or va >= self.end:
            return None
        index = offset // size
        if index >= self.header.total_blocks:
            return None
        start = PYMALLOC_POOL_OVERHEAD + index * size
        return PymallocBlock(self.header.va + start, size, index, self.block_state(start),
                             self.header.va)

    def block_bytes(self, block: PymallocBlock) -> bytes:
        """The captured bytes of *block* (may be short at the capture's end)."""
        offset = block.va - self.header.va
        return self.data[offset:offset + block.size]


def _pyh_walk_freelist(header: PoolHeader, data: bytes) -> Tuple[Tuple[int, ...], Optional[str]]:
    offsets: List[int] = []
    seen = set()
    pointer = header.freeblock
    while pointer:
        offset = pointer - header.va
        if not PYMALLOC_POOL_OVERHEAD <= offset < header.nextoffset \
                or (offset - PYMALLOC_POOL_OVERHEAD) % header.block_size:
            return tuple(offsets), "free list leaves the carved blocks at step %d" % len(offsets)
        if offset in seen:
            return tuple(offsets), "free list cycles at step %d" % len(offsets)
        if offset + 8 > len(data):
            return tuple(offsets), "free list runs into uncaptured bytes"
        seen.add(offset)
        offsets.append(offset)
        pointer = _pyh_U64.unpack_from(data, offset)[0]
    return tuple(offsets), None


def iter_pool_headers(va: int, data: bytes,
                      pool_sizes: Sequence[int] = PYMALLOC_POOL_SIZES) -> Iterator[PoolHeader]:
    """Every self-consistent pool header in one captured stretch ``(va, data)``."""
    step = min(pool_sizes)
    first = (-va) % step
    for offset in range(first, len(data) - _pyh_HEADER.size + 1, step):
        header = parse_pool_header(data, offset, va + offset)
        if header is not None and pool_header_problem(header, pool_sizes) is None:
            yield header


def find_pools(segments: Iterable[Tuple[int, bytes]],
               pool_sizes: Sequence[int] = PYMALLOC_POOL_SIZES) -> List[PymallocPool]:
    """Every validated pool in *segments* (``(va, bytes)`` stretches), sorted by VA.

    A pool whose header is captured but whose tail is not keeps the captured part.
    """
    pools = {}
    for va, data in segments:
        for header in iter_pool_headers(va, data, pool_sizes):
            offset = header.va - va
            pools[header.va] = PymallocPool(header, bytes(data[offset:offset + header.pool_size]))
    return [pools[key] for key in sorted(pools)]


# --------------------------------------------------------------------------- arenas


class PymallocArena(NamedTuple):
    """Pools sharing one ``arenaindex`` within one arena span.

    ``lo``/``hi`` bound the validated pools (the arena's mmap base is not recorded in the
    pools; it lies at most one pool below ``lo``). ``confirmed`` = more than one pool, or a
    ``nextpool``/``prevpool`` link from or to another validated pool.
    """

    arenaindex: int
    lo: int
    hi: int
    pools: Tuple[PymallocPool, ...]
    confirmed: bool


def group_arenas(pools: Sequence[PymallocPool],
                 arena_size: int = PYMALLOC_ARENA_SIZES[1]) -> List[PymallocArena]:
    """Group *pools* into arenas (``arenaindex`` + one *arena_size* span), sorted by VA."""
    linked = _pyh_linked_pools(pools)
    by_index: Dict[int, List[PymallocPool]] = {}
    for pool in pools:
        by_index.setdefault(pool.header.arenaindex, []).append(pool)
    arenas = []
    for index, members in by_index.items():
        for cluster in _pyh_span_clusters(sorted(members, key=lambda p: p.va), arena_size):
            confirmed = len(cluster) > 1 or any(p.va in linked for p in cluster)
            arenas.append(PymallocArena(index, cluster[0].va, cluster[-1].end,
                                        tuple(cluster), confirmed))
    return sorted(arenas, key=lambda a: a.lo)


def _pyh_span_clusters(pools: List[PymallocPool], arena_size: int) -> List[List[PymallocPool]]:
    clusters: List[List[PymallocPool]] = []
    for pool in pools:
        if clusters and pool.end - clusters[-1][0].va <= arena_size:
            clusters[-1].append(pool)
        else:
            clusters.append([pool])
    return clusters


def _pyh_linked_pools(pools: Sequence[PymallocPool]) -> frozenset:
    """VAs of pools that link to, or are linked from, another validated pool."""
    known = {pool.va for pool in pools}
    linked: Set[int] = set()
    for pool in pools:
        for target in (pool.header.nextpool, pool.header.prevpool):
            if target != pool.va and target in known:
                linked.update((pool.va, target))
    return frozenset(linked)


class PymallocHeap:
    """Every validated pool and arena of one process, with VA lookups."""

    def __init__(self, pools: Sequence[PymallocPool], arena_size: int = PYMALLOC_ARENA_SIZES[1],
                 version: Optional[Tuple[int, ...]] = None):
        self.pools = sorted(pools, key=lambda p: p.va)
        self.arenas = group_arenas(self.pools, arena_size)
        self.version = version
        self.layout = layout_for(version)
        self._starts = [pool.va for pool in self.pools]

    def pool_at(self, va: int) -> Optional[PymallocPool]:
        index = bisect.bisect_right(self._starts, va) - 1
        if index >= 0 and va < self.pools[index].end:
            return self.pools[index]
        return None

    def block_at(self, va: int) -> Optional[PymallocBlock]:
        pool = self.pool_at(va)
        return pool.block_at(va) if pool is not None else None

    def iter_blocks(self, include_virgin: bool = False) -> Iterator[Tuple[PymallocPool, PymallocBlock]]:
        for pool in self.pools:
            for block in pool.blocks(include_virgin):
                yield pool, block


def scan_pymalloc(segments: Iterable[Tuple[int, bytes]],
                  version: Optional[Tuple[int, ...]] = None) -> PymallocHeap:
    """Find every pool in *segments* and group them (:class:`PymallocHeap`).

    *version* (``(3, 12)``, ``(3, 12, 3)``) picks the arena span used for grouping; the
    largest arena size is assumed without one.
    """
    arena_size = layout_for(version).arena_size if version else PYMALLOC_ARENA_SIZES[1]
    return PymallocHeap(find_pools(segments), arena_size, version)


# --------------------------------------------------------------------------- type objects


class PyTypeInfo(NamedTuple):
    """A validated ``PyTypeObject``: its address, ``tp_name`` and size/flag fields."""

    va: int
    name: str
    basicsize: int
    itemsize: int
    flags: int


_pyh_NAME = re.compile(rb"[\x21-\x7e][\x20-\x7e]{0,127}")
_pyh_TYPE_HEAD = struct.Struct("<QQqQqq")
_pyh_MAX_BASICSIZE = 1 << 20
_pyh_MAX_ITEMSIZE = 1 << 12
_pyh_MAX_META_DEPTH = 6


class TypeResolver:
    """Resolves and caches ``ob_type`` pointers through a :data:`ReadFn`."""

    def __init__(self, read: ReadFn):
        self._read = read
        self._cache: Dict[int, Optional[PyTypeInfo]] = {}

    def type_at(self, va: int) -> Optional[PyTypeInfo]:
        """The type object at *va*, or ``None`` when it does not validate."""
        return self._resolve(va, 0)

    def _resolve(self, va: int, depth: int) -> Optional[PyTypeInfo]:
        if va in self._cache:
            return self._cache[va]
        self._cache[va] = None  # cycle guard while resolving the metatype chain
        info = self._parse(va)
        if info is not None and not self._meta_ok(va, info, depth):
            info = None
        self._cache[va] = info
        return info

    def _parse(self, va: int) -> Optional[PyTypeInfo]:
        if va <= 0xFFFF or va % 8:
            return None
        data = self._read(va, PYTYPE_READ_SIZE)
        if data is None or len(data) < PYTYPE_READ_SIZE:
            return None
        _ref, _meta, _size, name_ptr, basic, item = _pyh_TYPE_HEAD.unpack_from(data, 0)
        flags = _pyh_U64.unpack_from(data, PYTYPE_FLAGS_OFFSET)[0]
        if not (0 < basic <= _pyh_MAX_BASICSIZE and 0 <= item <= _pyh_MAX_ITEMSIZE
                and flags & TPFLAGS_READY):
            return None
        name = self._c_string(name_ptr)
        return PyTypeInfo(va, name, basic, item, flags) if name else None

    def _meta_ok(self, va: int, info: PyTypeInfo, depth: int) -> bool:
        data = self._read(va + 8, 8)
        meta = _pyh_U64.unpack(data)[0] if data is not None and len(data) == 8 else 0
        if meta == va:  # only ``type`` is its own type
            return info.name == "type" and bool(info.flags & TPFLAGS_TYPE_SUBCLASS)
        if depth >= _pyh_MAX_META_DEPTH:
            return False
        meta_info = self._resolve(meta, depth + 1)
        return meta_info is not None and bool(meta_info.flags & TPFLAGS_TYPE_SUBCLASS)

    def _c_string(self, va: int) -> Optional[str]:
        if va <= 0xFFFF:
            return None
        data = self._read(va, 129) or self._read(va, 64) or self._read(va, 16)
        if not data:
            return None
        end = data.find(b"\x00")
        match = _pyh_NAME.fullmatch(data[:end]) if end > 0 else None
        return match.group(0).decode("ascii") if match else None


def expected_preheader(type_info: PyTypeInfo, layout: Optional[PyLayout] = None) -> int:
    """Bytes before the ``PyObject`` in its block: GC head and managed dict/weakref words."""
    size = PY_GC_HEAD_SIZE if type_info.flags & TPFLAGS_HAVE_GC else 0
    managed = layout is None or layout.managed_preheader
    if managed and type_info.flags & (TPFLAGS_MANAGED_DICT | TPFLAGS_MANAGED_WEAKREF):
        size += PY_MANAGED_PREHEADER_SIZE
    return size


class PyObjectInfo(NamedTuple):
    """A typed object in a block.

    ``va`` is the ``PyObject*`` (block + ``preheader``); ``refcnt`` is ``None`` when the
    free-list link overwrote it (a freed block whose object starts at offset 0).
    """

    va: int
    preheader: int
    type: PyTypeInfo
    refcnt: Optional[int]


_pyh_PREHEADERS = (0, PY_GC_HEAD_SIZE, PY_GC_HEAD_SIZE + PY_MANAGED_PREHEADER_SIZE)


def object_in_block(block_va: int, data: bytes, state: str, resolver: TypeResolver,
                    layout: Optional[PyLayout] = None) -> Optional[PyObjectInfo]:
    """The ``PyObject`` in a block's bytes *data*, or ``None`` when none validates."""
    for pre in _pyh_PREHEADERS:
        if pre + 16 > len(data):
            break
        type_info = resolver.type_at(_pyh_U64.unpack_from(data, pre + 8)[0])
        if type_info is None or expected_preheader(type_info, layout) != pre:
            continue
        refcnt = None if state == BLOCK_FREE and pre == 0 else \
            _pyh_U64.unpack_from(data, pre)[0]
        return PyObjectInfo(block_va + pre, pre, type_info, refcnt)
    return None


def object_extent(obj: PyObjectInfo, data: bytes,
                  layout: Optional[PyLayout] = None) -> Optional[int]:
    """Bytes the object spans from ``obj.va`` (``None`` when its size cannot be read).

    ``bytes`` and ``int`` are measured from their length fields; any other type is
    ``tp_basicsize`` plus ``tp_itemsize * |ob_size|``.
    """
    off = obj.preheader
    if obj.type.name == "bytes":
        decoded = decode_bytes(data, off, obj.va, len(data) - off)
        return PYBYTES_BASIC_SIZE + decoded.length if decoded else None
    if obj.type.name == "int":
        decoded_int = decode_int(data, off, obj.va, len(data) - off, layout)
        return PYLONG_DIGITS_OFFSET + PYLONG_DIGIT_SIZE * max(decoded_int.ndigits, 1) \
            if decoded_int else None
    if obj.type.itemsize == 0:
        return obj.type.basicsize
    if off + 24 > len(data):
        return None
    count = abs(_pyh_I64.unpack_from(data, off + 16)[0])
    return obj.type.basicsize + obj.type.itemsize * count


# --------------------------------------------------------------------------- bytes / int


class PyBytesValue(NamedTuple):
    """A decoded ``bytes`` object: payload address/length and the payload itself."""

    va: int
    length: int
    payload_va: int
    payload: bytes
    hash_cached: bool


def decode_bytes(data: bytes, offset: int, va: int, available: int) -> Optional[PyBytesValue]:
    """The ``PyBytesObject`` at ``data[offset:]`` (address *va*), or ``None``.

    *available* is how many bytes the object may span (block size minus pre-header); the
    length must fit it and the byte after the payload must be the terminating NUL.
    """
    if offset < 0 or offset + PYBYTES_BASIC_SIZE > len(data):
        return None
    length = _pyh_I64.unpack_from(data, offset + 16)[0]
    shash = _pyh_I64.unpack_from(data, offset + 24)[0]
    if length < 0 or PYBYTES_BASIC_SIZE + length > available:
        return None
    end = offset + PYBYTES_SVAL_OFFSET + length
    if end >= len(data) or data[end] != 0:
        return None
    payload = bytes(data[offset + PYBYTES_SVAL_OFFSET:end])
    return PyBytesValue(va, length, va + PYBYTES_SVAL_OFFSET, payload, shash != -1)


class PyIntValue(NamedTuple):
    """A decoded ``int`` object."""

    va: int
    ndigits: int
    negative: bool
    value: int


def decode_int(data: bytes, offset: int, va: int, available: int,
               layout: Optional[PyLayout] = None) -> Optional[PyIntValue]:
    """The ``PyLongObject`` at ``data[offset:]``: ``ob_size`` (< 3.12) or ``lv_tag`` layout."""
    if offset < 0 or offset + PYLONG_DIGITS_OFFSET > len(data):
        return None
    long_layout = (layout or PY_LAYOUTS[PY_DEFAULT_VERSION]).long_layout
    head = _pyh_sign_and_digits(data, offset, long_layout)
    if head is None:
        return None
    negative, ndigits = head
    size = PYLONG_DIGITS_OFFSET + PYLONG_DIGIT_SIZE * ndigits
    if size > available or offset + size > len(data):
        return None
    digits = struct.unpack_from("<%dI" % ndigits, data, offset + PYLONG_DIGITS_OFFSET)
    if any(digit >> PYLONG_SHIFT for digit in digits):
        return None
    value = 0
    for digit in reversed(digits):
        value = (value << PYLONG_SHIFT) | digit
    return PyIntValue(va, ndigits, negative, -value if negative else value)


def _pyh_sign_and_digits(data: bytes, offset: int, long_layout: str) -> Optional[Tuple[bool, int]]:
    if long_layout == LONG_LAYOUT_LV_TAG:
        tag = _pyh_U64.unpack_from(data, offset + 16)[0]
        sign = tag & 3
        if sign == 3:
            return None
        return sign == 2, tag >> 3
    size = _pyh_I64.unpack_from(data, offset + 16)[0]
    return size < 0, abs(size)


def int_to_digits(value: int, ndigits: Optional[int] = None) -> bytes:
    """The little-endian 30-bit digit array of ``abs(value)`` (what ``ob_digit`` holds)."""
    value = abs(value)
    digits: List[int] = []
    while value or not digits:
        digits.append(value & ((1 << PYLONG_SHIFT) - 1))
        value >>= PYLONG_SHIFT
    if ndigits is not None:
        digits += [0] * max(0, ndigits - len(digits))
    return struct.pack("<%dI" % len(digits), *digits)


# --------------------------------------------------------------------------- typed blocks


class TypedBlock(NamedTuple):
    """A block with its object (``obj`` is ``None`` when no type validated)."""

    pool: PymallocPool
    block: PymallocBlock
    obj: Optional[PyObjectInfo]


def iter_typed_blocks(heap: PymallocHeap, resolver: TypeResolver,
                      include_virgin: bool = False) -> Iterator[TypedBlock]:
    """Every block of *heap* with its typed object (virgin blocks are never typed)."""
    for pool, block in heap.iter_blocks(include_virgin):
        obj = None
        if block.state != BLOCK_VIRGIN:
            obj = object_in_block(block.va, pool.block_bytes(block), block.state, resolver,
                                  heap.layout)
        yield TypedBlock(pool, block, obj)


def census(heap: PymallocHeap, resolver: TypeResolver, top: int = 20) -> Dict[str, object]:
    """Plain-dict statistics: arenas, pools, size classes, block states and top types."""
    blocks: Counter = Counter()
    block_bytes: Counter = Counter()
    types: Dict[str, Counter] = {BLOCK_LIVE: Counter(), BLOCK_FREE: Counter()}
    type_bytes: Dict[str, Counter] = {BLOCK_LIVE: Counter(), BLOCK_FREE: Counter()}
    for typed in iter_typed_blocks(heap, resolver, include_virgin=True):
        state = typed.block.state
        blocks[state] += 1
        block_bytes[state] += typed.block.size
        if typed.obj is not None and state in types:
            types[state][typed.obj.type.name] += 1
            type_bytes[state][typed.obj.type.name] += typed.block.size
    return {
        "version": list(heap.version) if heap.version else None,
        "arenas": len(heap.arenas),
        "unconfirmed_arenas": sum(1 for a in heap.arenas if not a.confirmed),
        "pools": len(heap.pools),
        "pool_bytes": sum(p.size for p in heap.pools),
        "pool_sizes": dict(Counter(p.size for p in heap.pools)),
        "pools_by_block_size": dict(sorted(Counter(p.header.block_size for p in heap.pools).items())),
        "inconsistent_pools": sum(1 for p in heap.pools if not p.count_consistent),
        "blocks": dict(blocks),
        "block_bytes": dict(block_bytes),
        "top_types": {state: _pyh_top(types[state], type_bytes[state], top) for state in types},
    }


def _pyh_top(counts: Counter, sizes: Counter, top: int) -> List[Dict[str, object]]:
    return [{"type": name, "count": count, "bytes": sizes[name]}
            for name, count in counts.most_common(top)]


# --------------------------------------------------------------------------- segment reader


class SegmentReader:
    """A :data:`ReadFn` over ``(va, bytes)`` stretches (reads may cross adjacent ones)."""

    def __init__(self, segments: Iterable[Tuple[int, bytes]]):
        self._segments = sorted(((va, data) for va, data in segments if data),
                                key=lambda s: s[0])
        self._starts = [va for va, _ in self._segments]

    def __call__(self, va: int, n: int) -> Optional[bytes]:
        out = b""
        while len(out) < n:
            index = bisect.bisect_right(self._starts, va + len(out)) - 1
            if index < 0:
                return None
            start, data = self._segments[index]
            offset = va + len(out) - start
            if offset >= len(data):
                return None
            out += bytes(data[offset:offset + n - len(out)])
        return out


# --------------------------------------------------------------------------- version


_pyh_MODULE_VERSION = re.compile(r"^(?:lib)?python(\d)\.(\d+)")


def version_from_module_names(names: Iterable[str]) -> Optional[Tuple[int, int]]:
    """``(3, minor)`` from an interpreter file name (``python3.12``, ``libpython3.11.so.1.0``)."""
    for name in names:
        match = _pyh_MODULE_VERSION.match(name.rsplit("/", 1)[-1])
        if match and match.group(1) == "3":
            return 3, int(match.group(2))
    return None


def version_from_hex(value: int) -> Optional[Tuple[int, int, int]]:
    """``(major, minor, micro)`` of a ``PY_VERSION_HEX`` value (``None`` if implausible)."""
    major, minor, micro = (value >> 24) & 0xFF, (value >> 16) & 0xFF, (value >> 8) & 0xFF
    if major != 3 or not 0 < minor < 64 or value >> 32:
        return None
    return major, minor, micro


_pyh_DT_STRTAB, _pyh_DT_SYMTAB, _pyh_DT_STRSZ, _pyh_DT_SYMENT, _pyh_DT_HASH = 5, 6, 10, 11, 4
_pyh_MAX_SYMBOLS = 1 << 17


def elf_dynamic_symbol(read: ReadFn, base: int, name: str) -> Optional[int]:
    """Address of the dynamic symbol *name* of the 64-bit LE ELF mapped at *base*.

    Reads the program headers, ``PT_DYNAMIC``, ``.dynsym`` and ``.dynstr`` from memory;
    ``None`` when any of them is not captured or the symbol is absent.
    """
    head = read(base, 64)
    if head is None or head[:4] != b"\x7fELF" or head[4] != 2 or head[5] != 1:
        return None
    phoff, = struct.unpack_from("<Q", head, 32)
    phentsize, phnum = struct.unpack_from("<HH", head, 54)
    phdrs = read(base + phoff, phentsize * phnum) if phentsize >= 56 else None
    if phdrs is None:
        return None
    bias, dynamic = _pyh_load_bias_and_dynamic(phdrs, phentsize, phnum, base)
    if dynamic is None:
        return None
    tables = _pyh_dynamic_tables(read, dynamic, bias)
    return _pyh_lookup(read, tables, bias, name) if tables else None


def _pyh_load_bias_and_dynamic(phdrs: bytes, entsize: int, count: int,
                               base: int) -> Tuple[int, Optional[Tuple[int, int]]]:
    first_load, dynamic = None, None
    for i in range(count):
        p_type, _flags, offset, vaddr = struct.unpack_from("<IIQQ", phdrs, i * entsize)
        memsz, = struct.unpack_from("<Q", phdrs, i * entsize + 40)
        if p_type == 1 and first_load is None:
            first_load = vaddr - offset
        elif p_type == 2:
            dynamic = (vaddr, memsz)
    bias = base - (first_load or 0) if first_load is not None and first_load < base else 0
    return bias, (None if dynamic is None else (dynamic[0] + bias, dynamic[1]))


def _pyh_dynamic_tables(read: ReadFn, dynamic: Tuple[int, int], bias: int) -> Optional[Dict[int, int]]:
    va, size = dynamic
    data = read(va, min(size, 64 * 16))
    if data is None:
        return None
    tables: Dict[int, int] = {}
    for offset in range(0, len(data) - 15, 16):
        tag, value = struct.unpack_from("<qQ", data, offset)
        if tag == 0:
            break
        tables.setdefault(tag, value)
    for tag in (_pyh_DT_STRTAB, _pyh_DT_SYMTAB, _pyh_DT_HASH):
        if tag in tables and tables[tag] < bias:
            tables[tag] += bias
    needed = (_pyh_DT_STRTAB, _pyh_DT_SYMTAB, _pyh_DT_STRSZ)
    return tables if all(tag in tables for tag in needed) else None


def _pyh_lookup(read: ReadFn, tables: Dict[int, int], bias: int, name: str) -> Optional[int]:
    strtab, symtab, strsz = tables[_pyh_DT_STRTAB], tables[_pyh_DT_SYMTAB], tables[_pyh_DT_STRSZ]
    strings = read(strtab, strsz)
    index = strings.find(b"\x00" + name.encode() + b"\x00") if strings else -1
    if index < 0:
        return None
    entsize = tables.get(_pyh_DT_SYMENT, 24)
    count = _pyh_symbol_count(read, tables, strtab, symtab, entsize)
    symbols = read(symtab, count * entsize) if count else None
    if symbols is None:
        return None
    for offset in range(0, len(symbols) - entsize + 1, entsize):
        st_name, = struct.unpack_from("<I", symbols, offset)
        if st_name == index + 1:
            value, = struct.unpack_from("<Q", symbols, offset + 8)
            return value + bias if value and value < bias else value or None
    return None


def _pyh_symbol_count(read: ReadFn, tables: Dict[int, int], strtab: int, symtab: int,
                      entsize: int) -> int:
    if _pyh_DT_HASH in tables:
        head = read(tables[_pyh_DT_HASH], 8)
        if head is not None:
            return min(struct.unpack_from("<I", head, 4)[0], _pyh_MAX_SYMBOLS)
    if strtab > symtab:
        return min((strtab - symtab) // entsize, _pyh_MAX_SYMBOLS)
    return 0


def read_py_version(read: ReadFn, base: int) -> Optional[Tuple[int, int, int]]:
    """``Py_Version`` (3.11+) of the interpreter ELF mapped at *base*, when captured."""
    address = elf_dynamic_symbol(read, base, "Py_Version")
    data = read(address, 8) if address else None
    return version_from_hex(_pyh_U64.unpack(data)[0]) if data and len(data) == 8 else None


__all__ = [
    "ReadFn", "PyLayout", "PY_LAYOUTS", "PY_DEFAULT_VERSION", "layout_for",
    "PoolHeader", "parse_pool_header", "pool_header_problem", "iter_pool_headers",
    "PymallocBlock", "PymallocPool", "PymallocArena", "PymallocHeap", "find_pools",
    "group_arenas", "scan_pymalloc",
    "PyTypeInfo", "TypeResolver", "PyObjectInfo", "object_in_block", "object_extent",
    "expected_preheader",
    "PyBytesValue", "decode_bytes", "PyIntValue", "decode_int", "int_to_digits",
    "TypedBlock", "iter_typed_blocks", "census", "SegmentReader",
    "version_from_module_names", "version_from_hex", "elf_dynamic_symbol", "read_py_version",
    "BLOCK_LIVE", "BLOCK_FREE", "BLOCK_VIRGIN", "BLOCK_UNKNOWN",
    "LONG_LAYOUT_OB_SIZE", "LONG_LAYOUT_LV_TAG",
]

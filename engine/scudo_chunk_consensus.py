"""Align Android Scudo primary heap chunks across dumps.

Scudo can change region order, region offsets, and block order between
runs. This builder groups live chunks by their header signature, which
contains the size class, allocation origin, and requested size. It pairs
a signature directly when each dump has exactly one matching chunk. By
default, it tries to resolve duplicate signatures using pointer-masked
content and can pair a single remaining chunk per dump.

Each pair contributes its user bytes to a
:class:`~memdiver.engine.consensus.ConsensusVector`. The synthetic slab
uses one layout row per pair, with the slab offset, user length, and
user virtual address in each dump, so a pair's bytes can be projected
back to the input dumps. The only production consumer is the Scudo
``search-reduce`` producer (:mod:`memdiver.app.tools_pipeline_android`);
the regular consensus / hex window does not display this vector.

The scanner uses the 64-bit Android size-class table in
``config/custom_scudo_config.h`` and the header layout in
``standalone/chunk.h``. Both come from AOSP
``platform/external/scudo`` at ``android-17.0.0_r1``. Scudo's class
lookup is specified in ``standalone/size_class_map.h``. A different
size-class table can cause valid headers to fail the scanner's checks.
The scanner checks header structure. It has no process checksum cookie.

The scanner needs every byte of a chunk's user payload. The result
counts zero-size, missing, and unresolved signatures separately.
Secondary allocations are outside this scan. If the dump has no named
Scudo primary ranges, the scan uses all writable regions and can
mistake unrelated bytes for a valid chunk header.

Scudo can grow a size-class region in several adjacent mappings. Under the
VAS scope, where the map names every piece ``[anon:scudo:primary]``, the scan
reads back-to-back primary mappings as one block grid (:func:`_scan_runs`).
The all-RW fallback cannot tell a heap continuation from an unrelated
neighbour, so it reads each region on its own grid and loses a continuation
whose start is not a multiple of the block size.
"""

from __future__ import annotations

import collections.abc
import logging
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import (
    Any, Callable, Dict, Iterator, List, Mapping, Optional, Sequence, Tuple, Union,
)

import numpy as np

from memdiver.core.memory_budget import MemoryEstimate
from memdiver.core.region_align import build_dump_region_map
from memdiver.msl.region_names import MappingNameIndex
from memdiver.core.variance import VarianceThresholds
from memdiver.engine.consensus import ConsensusVector
from memdiver.engine.heap_block_consensus import (
    CONTENT_DYNAMIC_RESIDUE,
    CONTENT_INVARIANT,
    CONTENT_SIGNATURE_UNIQUE,
    MASK_SOURCE_REGIONS,
    MASK_SOURCE_VAS,
    BlockConsensus,
    ContentAlignment,
    align_and_assemble,
    block_consensus_estimate,
    log_alignment,
    open_unlocked_sources,
    scan_each,
)
from memdiver.engine.object_consensus import ObjectSegment

logger = logging.getLogger("memdiver.engine.scudo_chunk_consensus")

__all__ = [
    "ALIGNMENT_SCUDO_CHUNK",
    "PRIMARY_MAPPING_NAME",
    "SCOPE_VAS_PRIMARY",
    "SCOPE_ALL_RW",
    "CHUNK_CONSENSUS_VERSION",
    "CONTENT_SIGNATURE_UNIQUE",
    "CONTENT_INVARIANT",
    "CONTENT_DYNAMIC_RESIDUE",
    "MASK_SOURCE_VAS",
    "MASK_SOURCE_REGIONS",
    "ScudoRegion",
    "ScudoChunk",
    "ScudoScanScope",
    "ContentAlignment",
    "SignatureRow",
    "ScudoChunkConsensus",
    "extract_chunks",
    "build_chunk_consensus",
    "chunk_consensus_estimate",
]

PathLike = Union[str, Path]

#: ``alignment.method`` value for a chunk-signature build. Deliberately NOT a
#: member of :data:`memdiver.core.region_align.ALIGNMENT_METHODS`: that tuple is
#: the closed vocabulary of POSITIONAL alignments the project DB keys on, and a
#: chunk-signature variance is produced by a different correspondence entirely.
#: It only ever reaches a surface's JSON ``alignment.method`` (never
#: ``project_db.add_consensus_run``), so it names itself without widening that
#: closed set.
ALIGNMENT_SCUDO_CHUNK = "scudo_chunk_signature"


# --------------------------------------------------------------------------
# Scudo geometry, Android 17, 64-bit (AOSP android-17.0.0_r1)
# --------------------------------------------------------------------------

#: ``AndroidNormalSizeClassConfig`` block sizes (incl. the 16-byte header area),
#: class 1..32; class 0 is the internal BatchClass and never holds user data.
CLASSES = [
    0x00020, 0x00030, 0x00040, 0x00050, 0x00060, 0x00070, 0x00090, 0x000b0,
    0x000c0, 0x000e0, 0x00120, 0x00160, 0x001c0, 0x00250, 0x00320, 0x00450,
    0x00670, 0x00830, 0x00a10, 0x00c30, 0x01010, 0x01210, 0x01bd0, 0x02210,
    0x02d90, 0x03790, 0x04010, 0x04810, 0x05a10, 0x07310, 0x08210, 0x10010,
]
NUM_BITS, MIN_SIZE_LOG, MID_SIZE_LOG, MAX_SIZE_LOG, SIZE_DELTA = 7, 4, 6, 16, 16
#: ``roundUp(sizeof(u64), 1 << SCUDO_MIN_ALIGNMENT_LOG)`` -- the user pointer
#: sits this many bytes past the block start, so a real header is in byte 0..7
#: of a 16-byte-aligned slot.
HEADER_SIZE = 16
STATE_ALLOCATED = 1
PROT_RW = 3

#: ``mapped_path`` of a Scudo primary region in a memslicer VAS map. memslicer
#: copies the kernel's ``/proc/<pid>/maps`` label verbatim (the agent reads
#: ``/proc/self/maps`` and ``acquirer/frida_bridge.py`` enriches each range with
#: it), so the bracketed form is exactly what the device reports. The match is
#: EXACT, never a prefix: ``[anon:scudo:primary]`` is itself a prefix of
#: ``[anon:scudo:primary_reserve]`` (the PROT_NONE reserve) and of nothing the
#: primary heap allocates from. A kernel that gave the label without brackets
#: has not been observed so far; such a dump takes the fallback.
PRIMARY_MAPPING_NAME = "[anon:scudo:primary]"

#: ``region_scope.kind`` recorded per dump: the VAS-named primary scan, or the
#: fallback over every RW region when the map cannot name the heap.
SCOPE_VAS_PRIMARY = "vas:scudo_primary"
SCOPE_ALL_RW = "all_rw_fallback"

#: Format version of the chunk-consensus provenance, stamped into the
#: ``scudo_alignment`` block and into ``candidates.json``. It counts changes to
#: this method's output and is independent of the MemDiver package version.
#: 0.3.0: a class region grown in several adjacent primary mappings is read as
#: one block grid (:func:`_scan_runs`), so its continuations are no longer lost.
CHUNK_CONSENSUS_VERSION = "0.3.0"

# --------------------------------------------------------------------------
# Content alignment: pointer masking + invariant-content pairing
# --------------------------------------------------------------------------
#
# The constants, the pointer mask and the content pairing are allocator-
# agnostic and live in :mod:`memdiver.engine.heap_block_consensus`.


def _compute_class_id(size: int) -> int:
    for i, c in enumerate(CLASSES):
        if size <= c:
            return i + 1
    return 255


def _scaled_log2(size: int, zero_log: int, log_bits: int) -> int:
    lg = size.bit_length() - 1
    return ((size >> (lg - log_bits)) - (1 << log_bits)) + ((lg - zero_log) << log_bits)


def _build_size_table() -> List[int]:
    s = NUM_BITS - 1
    pos, inc = 1 << MID_SIZE_LOG, 1 << (MID_SIZE_LOG - s)
    tab: List[int] = []
    for _ in range((MAX_SIZE_LOG - MID_SIZE_LOG) << s):
        pos += inc
        if pos & (pos - 1) == 0:
            inc *= 2
        tab.append(_compute_class_id(pos + SIZE_DELTA))
    return tab


_SIZE_TABLE = _build_size_table()


def class_id_by_size(needed: int) -> int:
    """``TableSizeClassMap::getClassIdBySize`` for the Android config."""
    if needed <= CLASSES[0]:
        return 1
    size = needed - SIZE_DELTA
    if size <= (1 << MID_SIZE_LOG):
        return ((size - 1) >> MIN_SIZE_LOG) + 1
    return _SIZE_TABLE[_scaled_log2(size - 1, MID_SIZE_LOG, NUM_BITS - 1)]


def needed_size(size: int) -> int:
    """Block size Scudo reserves for a ``size``-byte request (header included)."""
    return ((size + 15) & ~15) + HEADER_SIZE


#: Expected ClassId for every requested size a primary chunk can carry, so the
#: size-fits-class test below is a table lookup instead of a per-header call.
_MAX_USER = CLASSES[-1] - HEADER_SIZE
_EXPECTED_CLASS = np.zeros(1 << 20, dtype=np.uint8)
for _sz in range(0, _MAX_USER + 1):
    _EXPECTED_CLASS[_sz] = class_id_by_size(needed_size(_sz))
_BLOCK_SIZE = np.array([0] + CLASSES, dtype=np.int64)


# --------------------------------------------------------------------------
# Per-dump chunk extraction
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class ScudoRegion:
    """One detected Scudo primary region and how confidently it was read."""

    key: str
    base: int
    class_id: int
    block_size: int
    chunks: int
    off_grid_plausible: int
    other_class_votes: int
    #: The region's VAS-map name (``PRIMARY_MAPPING_NAME`` under the VAS scope,
    #: whatever the map says under the fallback, ``""`` when the map does not
    #: cover its base). Additive; names WHY a region was in scope.
    name: str = ""
    #: How many captured memory regions (one per kernel mapping) were read as
    #: this one class region: more than 1 when Scudo grew it in adjacent
    #: primary mappings (:func:`_scan_runs`). ``key`` is then the first one's,
    #: ``base`` the grid origin (the first mapping's base), and slots count
    #: from ``base``. Additive.
    vmas: int = 1

    def to_dict(self) -> Dict[str, Any]:
        return {
            "key": self.key, "base": self.base, "class": self.class_id,
            "block_size": self.block_size, "chunks": self.chunks,
            "off_grid_plausible": self.off_grid_plausible,
            "other_class_votes": self.other_class_votes,
            "name": self.name,
            "vmas": self.vmas,
        }


@dataclass(frozen=True)
class ScudoScanScope:
    """Record which writable regions the header scan used.

    When the dump's VAS map names :data:`PRIMARY_MAPPING_NAME` ranges,
    the scan uses those ranges. If the map is absent or has no matching
    range, the scan uses every writable region. A header-shaped word
    in a stack or unrelated mapping can pass the fallback scan.
    """

    kind: str
    reason: str
    rw_regions: int
    rw_regions_scanned: int
    bytes_scanned: int
    bytes_skipped: int
    #: Scanned regions read as the continuation of the address-contiguous
    #: primary region before them, i.e. ``rw_regions_scanned`` minus the
    #: number of block grids the scan ran (:func:`_scan_runs`). Always 0 under
    #: the all-RW fallback. Additive.
    joined_regions: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "kind": self.kind, "reason": self.reason,
            "rw_regions": self.rw_regions,
            "rw_regions_scanned": self.rw_regions_scanned,
            "bytes_scanned": self.bytes_scanned,
            "bytes_skipped": self.bytes_skipped,
            "joined_regions": self.joined_regions,
        }


@dataclass(frozen=True)
class ScudoChunk:
    """One allocated primary chunk's identity and its user bytes."""

    sig: str
    user_va: int
    slot: int
    data: bytes


def _region_slots(region: Any) -> Tuple[np.ndarray, np.ndarray]:
    """``(rel_offsets, header_words)`` for every 16-byte slot of the region.

    *region* is anything with ``captured_pages`` -- a memory region or a
    :class:`_ScanRun` of several. A real header is the first u64 of a
    16-byte-aligned slot (the user pointer is 16 bytes in), so the captured
    pages are scanned as a grid of 16-byte slots and only the low 8 bytes of
    each are taken as a candidate. Uncaptured pages leave gaps in
    ``captured_pages`` and are simply absent.
    """
    rels: List[np.ndarray] = []
    hdrs: List[np.ndarray] = []
    for page_off, data in sorted(region.captured_pages.items()):
        words = np.frombuffer(data[: len(data) // 16 * 16], dtype="<u8")[::2]
        rels.append(page_off + 16 * np.arange(len(words), dtype=np.int64))
        hdrs.append(words)
    if not rels:
        return np.empty(0, np.int64), np.empty(0, np.uint64)
    return np.concatenate(rels), np.concatenate(hdrs)


def _plausible(hdr: np.ndarray) -> Tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Vectorised ``UnpackedHeader`` test over a whole word array.

    A word is a plausible allocated primary header when its ClassId is in
    range, its state is Allocated, its Offset is 0 (no realignment in the
    primary) and its recorded size maps -- through Scudo's own size-class
    table -- back to that ClassId. Returns ``(ok_mask, class_ids, sizes)``.
    """
    cls = (hdr & 0xFF).astype(np.int64)             # ClassId, bits 0..7
    state = (hdr >> 8) & 3                           # State, bits 8..9
    size = ((hdr >> 12) & 0xFFFFF).astype(np.int64)  # requested size, bits 12..31
    offset = (hdr >> 32) & 0xFFFF                     # Offset, bits 32..47
    ok = (cls >= 1) & (cls <= len(CLASSES)) & (state == STATE_ALLOCATED) & (offset == 0)
    ok &= size <= _MAX_USER
    ok &= _EXPECTED_CLASS[np.minimum(size, _MAX_USER)] == cls
    return ok, cls, size


def _captured_user_bytes(
    pages: Mapping[int, bytes], page_size: int, user_rel: int, size: int,
) -> Optional[bytes]:
    """The ``size`` bytes at region offset ``user_rel``, or None if not all captured.

    EVERY page the span touches must be captured: joining only the captured
    ones would splice the next captured page into an uncaptured hole and hand
    back the right length from the wrong address.
    """
    if size == 0:
        return b""
    first = user_rel - user_rel % page_size
    last = user_rel + size - 1
    span = range(first, last - last % page_size + page_size, page_size)
    if any(p not in pages for p in span):
        return None
    buf = b"".join(pages[p] for p in span)
    start = user_rel - first
    user = buf[start:start + size]
    return user if len(user) == size else None


def _scope_from_vas(
    entries: Sequence[Any], index: MappingNameIndex,
) -> Tuple[Any, str, str]:
    """``(in_scope(base), kind, reason)`` for one dump's RW header scan.

    When the dump's effective VAS map names at least one
    :data:`PRIMARY_MAPPING_NAME` region, ``in_scope`` is CONTAINMENT in such a
    region: :class:`~memdiver.msl.region_names.MappingNameIndex` resolves a base
    that sits inside an entry, not only one equal to its start, so a region
    whose recorded base falls within a larger primary mapping still matches.
    Otherwise every RW region is in scope and a warning
    is logged -- never "0 chunks because the names were missing".
    """
    n_primary = sum(e.mapped_path == PRIMARY_MAPPING_NAME for e in entries)
    if n_primary:
        reason = f"VAS map names {n_primary} {PRIMARY_MAPPING_NAME} region(s)"
        return (lambda base: index.name_for(base) == PRIMARY_MAPPING_NAME,
                SCOPE_VAS_PRIMARY, reason)
    reason = ("dump carries no VAS map" if not entries
              else f"VAS map names no {PRIMARY_MAPPING_NAME} region")
    logger.warning("scudo chunk scan: %s; scanning every RW region -- "
                   "header-shaped words outside the Scudo primary heap may be "
                   "mistaken for chunks", reason)
    return (lambda _base: True, SCOPE_ALL_RW, reason)


class _RunPages(collections.abc.Mapping):
    """Run-relative ``{page_offset: page_bytes}`` over several regions, lazily.

    Holds only ``(region pages, page offset)`` references, shifted by each
    region's distance from the run base; a page's bytes are read from its own
    region only when indexed, exactly as :class:`LazyCapturedPages` does for
    one region. So joining regions costs metadata, never a copy of the heap.
    """

    __slots__ = ("_refs",)

    def __init__(self, members: Sequence[Tuple[int, Mapping[int, bytes]]]) -> None:
        refs: Dict[int, Tuple[Mapping[int, bytes], int]] = {}
        for shift, pages in members:
            for page_off in pages:  # keys only: no page is read here
                refs[shift + page_off] = (pages, page_off)
        self._refs = refs

    def __getitem__(self, page_off: int) -> bytes:
        pages, own_off = self._refs[page_off]
        return pages[own_off]

    def __contains__(self, page_off: object) -> bool:
        return page_off in self._refs

    def __iter__(self) -> Iterator[int]:
        return iter(self._refs)

    def __len__(self) -> int:
        return len(self._refs)


@dataclass(frozen=True)
class _ScanRun:
    """One block grid: a scanned region, or several address-contiguous ones.

    ``base`` is the grid origin -- the base of the chain's first mapping, which
    is the first scanned region's base unless that mapping has no captured
    page -- and ``captured_pages`` is keyed by page offset from it, so a
    header's run-relative offset is what the block-size test and ``slot``
    count from. ``key`` is the first scanned region's key.
    """

    key: str
    base: int
    page_size: int
    captured_pages: Mapping[int, bytes]
    vmas: int = 1


def _scan_runs(
    scanned: Sequence[Any], stored: Sequence[Any], in_scope: Callable[[int], bool],
    *, join: bool,
) -> List[_ScanRun]:
    """The block grids one dump's scanned regions are read as.

    Scudo carves a size class's blocks contiguously from the start of its class
    region and maps that region on demand, in ``MapSizeIncrement`` steps
    (AOSP ``standalone/primary64.h``). When the kernel keeps the steps apart,
    ``/proc/<pid>/maps`` -- and so the VAS map and memslicer's region table --
    lists one ``[anon:scudo:primary]`` mapping per step, back to back. The
    block grid runs on across those boundaries: measured from a continuation's
    own base it is shifted by ``first_length % block_size``, so every real
    header there is off-grid, and a block that straddles the boundary is in
    neither mapping alone. (Observed on a Galaxy S20+: a class-15 region of
    800-byte blocks as ``+256 KiB`` then ``+1 MiB``; 262144 % 800 = 544.)

    With ``join`` (the VAS scope) regions whose bases chain without a gap --
    ``base == previous base + previous region_size``, both in scope (named
    exactly :data:`PRIMARY_MAPPING_NAME`), same page size -- form ONE run whose
    grid starts at the first base. Two DIFFERENT class regions never touch:
    each lives in its own slice of the primary reservation, behind a random
    offset, with the unmapped rest of the slice left as a PROT_NONE
    ``[anon:scudo:primary_reserve]`` mapping. The chain is built over every
    STORED region (*stored*, from ``reader.collect_regions()``), captured or
    not, so a mapping whose pages were all released still links the mappings
    on either side of it. Without ``join`` (the all-RW fallback, which cannot
    tell a heap continuation from an unrelated neighbour) every region is its
    own run, exactly as before.

    Runs come back in the order of their first region in *scanned*, so with
    nothing to join the scan order -- and its output -- is unchanged.
    """
    if not join:
        return [_ScanRun(key=r.key, base=r.source_base_addr, page_size=r.page_size,
                         captured_pages=r.captured_pages) for r in scanned]

    chained = sorted(
        (r for r in stored if r.protection == PROT_RW and in_scope(r.base_addr)),
        key=lambda r: r.base_addr)
    origin_of: Dict[int, int] = {}
    origin = prev_end = prev_page = None
    for r in chained:
        if origin is None or r.base_addr != prev_end or r.page_size != prev_page:
            origin = r.base_addr
        origin_of[r.base_addr] = origin
        prev_end, prev_page = r.base_addr + r.region_size, r.page_size

    groups: Dict[int, List[Any]] = {}
    for region in scanned:
        base = region.source_base_addr
        groups.setdefault(origin_of.get(base, base), []).append(region)

    runs: List[_ScanRun] = []
    for origin, members in groups.items():
        members.sort(key=lambda m: m.source_base_addr)
        first = members[0]
        if len(members) == 1 and first.source_base_addr == origin:
            pages: Mapping[int, bytes] = first.captured_pages
        else:
            pages = _RunPages([(m.source_base_addr - origin, m.captured_pages)
                               for m in members])
        runs.append(_ScanRun(key=first.key, base=origin, page_size=first.page_size,
                             captured_pages=pages, vmas=len(members)))
    return runs


def extract_chunks(
    reader: Any,
) -> Tuple[List[ScudoRegion], List[ScudoChunk], ScudoScanScope]:
    """Detect Scudo primary regions by header grid and return their chunks.

    *reader* is an open MSL reader (``DumpSource.get_reader()``). Only
    read/write regions are considered, and the scan is narrowed to the regions
    the dump's VAS map names :data:`PRIMARY_MAPPING_NAME` (:func:`_scope_from_vas`),
    falling back to every RW region when the map is absent or names no primary
    region. Under the VAS scope, address-contiguous primary regions -- one class
    region Scudo grew in several mappings -- are read as one block grid
    (:func:`_scan_runs`). Within each grid a class is accepted when its
    plausible headers land on the stride of that class's block size, and the
    dominant on-grid class names the region. The returned
    :class:`ScudoScanScope` records which scope ran, how many RW regions /
    captured bytes it read vs skipped, and how many regions it joined.
    """
    stored = reader.collect_regions()
    prot = {r.base_addr: r.protection for r in stored}
    rmap = build_dump_region_map(0, reader)

    vas = reader.effective_vas_map()
    entries = list(vas.entries) if vas else []
    index = MappingNameIndex.from_vas_entries(entries)
    in_scope, scope_kind, scope_reason = _scope_from_vas(entries, index)

    scanned: List[Any] = []
    rw_regions = rw_scanned = bytes_scanned = bytes_skipped = 0
    for region in rmap.regions.values():
        if prot.get(region.source_base_addr) != PROT_RW:
            continue
        rw_regions += 1
        # Captured bytes, counted without materialising a page: a skipped
        # region is never read at all, which is where the scope earns its time.
        region_bytes = len(region.captured_pages) * region.page_size
        if not in_scope(region.source_base_addr):
            bytes_skipped += region_bytes
            continue
        rw_scanned += 1
        bytes_scanned += region_bytes
        scanned.append(region)
    runs = _scan_runs(scanned, stored, in_scope, join=scope_kind == SCOPE_VAS_PRIMARY)
    joined = len(scanned) - len(runs)
    if joined:
        logger.info("scudo chunk scan: %d address-contiguous primary region(s) "
                    "joined their predecessor; %d region(s) read as %d block grid(s)",
                    joined, len(scanned), len(runs))

    regions: List[ScudoRegion] = []
    chunks: List[ScudoChunk] = []
    for run in runs:
        rel, hdr = _region_slots(run)
        if not len(hdr):
            continue
        ok, cls, size = _plausible(hdr)
        # The sharpest test: a real chunk begins exactly on its class's block
        # grid, i.e. its offset from the grid origin is a multiple of the block
        # size. 1 is a placeholder divisor for the words already rejected.
        on_grid = ok & (rel % _BLOCK_SIZE[np.where(ok, cls, 1)] == 0)
        if not on_grid.any():
            continue
        votes = Counter(cls[on_grid].tolist())
        region_cls, n = votes.most_common(1)[0]
        regions.append(ScudoRegion(
            key=run.key, base=run.base, class_id=region_cls,
            block_size=CLASSES[region_cls - 1], chunks=n,
            off_grid_plausible=int(ok.sum() - on_grid.sum()),
            other_class_votes=sum(votes.values()) - n,
            name=index.name_for(run.base) or "", vmas=run.vmas))

        pages = run.captured_pages
        ps = run.page_size
        for i in np.nonzero(on_grid & (cls == region_cls))[0]:
            r, h = int(rel[i]), int(hdr[i])
            sz = int(size[i])
            user_rel = r + HEADER_SIZE
            # Across a joined boundary too: every page the user bytes touch
            # must be captured, in whichever region it lies.
            user = _captured_user_bytes(pages, ps, user_rel, sz)
            if user is None:  # some byte of it lies in an uncaptured page
                continue
            chunks.append(ScudoChunk(
                sig=f"scudo:c{region_cls}:o{(h >> 10) & 3}:s{sz}",
                user_va=run.base + user_rel,
                slot=r // CLASSES[region_cls - 1], data=user))

    scope = ScudoScanScope(
        kind=scope_kind, reason=scope_reason, rw_regions=rw_regions,
        rw_regions_scanned=rw_scanned, bytes_scanned=bytes_scanned,
        bytes_skipped=bytes_skipped, joined_regions=joined)
    return regions, chunks, scope


# --------------------------------------------------------------------------
# Cross-dump alignment by signature + content (see heap_block_consensus)
# --------------------------------------------------------------------------



# --------------------------------------------------------------------------
# The synthetic consensus vector
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class SignatureRow:
    """Map one aligned chunk signature to a row in the synthetic slab.

    A unique header signature uses the bare key. Content pairing adds
    ``#content:<hex>`` or ``#dynamic``. The ``content_class`` records the
    type of pairing. ``masked_word_offsets`` gives the chunk-relative
    offsets of the 8-byte words masked during pairing.
    """

    sig: str
    slab_offset: int
    length: int
    class_id: int
    origin: int
    size: int
    mean_variance: float
    user_vas: Tuple[int, ...]
    content_class: str = CONTENT_SIGNATURE_UNIQUE
    masked_word_offsets: Tuple[int, ...] = ()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "signature": self.sig, "slab_offset": self.slab_offset,
            "length": self.length, "class": self.class_id,
            "origin": self.origin, "size": self.size,
            "mean_variance": round(self.mean_variance, 2),
            "user_vas": [hex(v) for v in self.user_vas],
            "content_class": self.content_class,
            "masked_word_offsets": list(self.masked_word_offsets),
        }


@dataclass
class ScudoChunkConsensus(BlockConsensus[SignatureRow, ScudoChunk]):
    """A chunk-signature consensus: the vector plus its alignment provenance.

    ``empty`` (:class:`BlockConsensus`) holds the signatures present exactly
    once in every dump but with no user bytes to compare (``malloc(0)``):
    pairable, yet nothing to put in the slab. ``per_dump_chunks`` is kept so the
    producer can name the signature at an anchor VA that fell in no aligned row
    (e.g. a dynamic chunk content alignment could not uniquely pair); the rows
    of ``content`` are already folded into ``signatures`` / the vector, it
    holds the provenance and the per-signature candidate counts.
    """

    vector: ConsensusVector = field(kw_only=True)
    per_dump_regions: List[List[ScudoRegion]] = field(default_factory=list)
    #: One :class:`ScudoScanScope` per dump, in ``dump_paths`` order: which
    #: region scope the header scan ran under and how much it read vs skipped.
    per_dump_scopes: List[ScudoScanScope] = field(default_factory=list)

    def row_for_signature(self, signature: str) -> Optional[SignatureRow]:
        for row in self.signatures:
            if row.sig == signature:
                return row
        return None

    def chunk_at_va(self, dump_index: int, va: int) -> Optional[ScudoChunk]:
        """The extracted chunk whose user bytes contain *va* in ``dump_index``."""
        if not 0 <= dump_index < len(self.per_dump_chunks):
            return None
        for chunk in self.per_dump_chunks[dump_index]:
            if chunk.user_va <= va < chunk.user_va + len(chunk.data):
                return chunk
        return None

    def alignment_provenance(self) -> Dict[str, Any]:
        """The ``scudo_alignment`` block attached to a window payload.

        ``region_scope`` has one entry per dump, in ``dump_paths`` order.
        ``aligned_signatures`` also carries content-paired rows, each tagged
        ``content_class``, and ``ambiguous_skipped`` means "at least partially
        unpaired".
        """
        return self._alignment_provenance(
            ALIGNMENT_SCUDO_CHUNK, CHUNK_CONSENSUS_VERSION, "region_scope",
            self.per_dump_scopes)


def _parse_signature(sig: str) -> Tuple[int, int, int]:
    """``scudo:c<class>:o<origin>:s<size>`` -> ``(class, origin, size)``.

    A content-aligned key carries a ``#content:<hex>`` / ``#dynamic`` suffix on
    the base signature; it is dropped before parsing, so ``s<size>#...`` does not
    make ``int()`` choke. The size field already pins the slab length, so the
    suffix adds nothing to ``(class, origin, size)``.
    """
    base = sig.split("#", 1)[0]
    cls = origin = size = 0
    for part in base.split(":")[1:]:
        if part.startswith("c"):
            cls = int(part[1:])
        elif part.startswith("o"):
            origin = int(part[1:])
        elif part.startswith("s"):
            size = int(part[1:])
    return cls, origin, size


def _signature_row(
    seg: ObjectSegment, content_class: str, masked_word_offsets: Tuple[int, ...],
) -> SignatureRow:
    """The :class:`SignatureRow` of one laid-out chunk segment."""
    cls, origin, size = _parse_signature(seg.key)
    return SignatureRow(
        sig=seg.key, slab_offset=seg.slab_offset, length=seg.length, class_id=cls,
        origin=origin, size=size, mean_variance=seg.mean_variance,
        user_vas=seg.member_vas, content_class=content_class,
        masked_word_offsets=masked_word_offsets)


def chunk_consensus_estimate(
    first_dump_chunks: Sequence[ScudoChunk], num_dumps: int,
) -> MemoryEstimate:
    """Peak memory of a build, extrapolated from its first scanned dump.

    The cost of a Scudo heap follows its chunk count, not its size: a heap of
    32-byte blocks costs several times its own bytes in Python objects, and only
    a scan can tell how many chunks there are. Runs of one app allocate alike,
    so one real dump is a sound basis, but this stays an extrapolation.
    """
    return block_consensus_estimate(
        first_dump_chunks, num_dumps, f"Scudo chunk consensus ({num_dumps} dumps)")


def build_chunk_consensus(
    dump_paths: Sequence[PathLike],
    *,
    key_material: Optional[Mapping[str, Any]] = None,
    thresholds: Optional[VarianceThresholds] = None,
    content_alignment: bool = True,
    on_dump_scanned: Optional[Callable[[int, int, Sequence[ScudoChunk]], None]] = None,
) -> ScudoChunkConsensus:
    """Open the dumps, extract + align Scudo chunks, build the consensus.

    Mirrors :func:`memdiver.engine.consensus_service.build_consensus`: the
    sources are opened together, every chunk's user bytes are materialised
    while they are live, then the sources are closed -- the returned vector
    holds its own copies of ``variance`` / ``reference_bytes`` and the per-dump
    user VAs, so the window producer re-opens the dumps independently for the
    byte read-back, exactly as it does after a positional build.

    A LOCKED source (encrypted, no usable key) is refused with
    :class:`~memdiver.core.service_errors.EncryptedDumpLockedError` before any
    chunk is read: it reads back empty, so every signature of the other dumps
    would otherwise be reported "missing" from it -- a confident claim about
    bytes nobody decrypted.

    :param dump_paths: Native Scudo ``.msl`` dumps, in order (>= 2).
    :param key_material: Optional ``open_dump`` keyword arguments for encrypted
        containers.
    :param thresholds: Optional variance band boundaries for classification.
    :param content_alignment: When True (the default), subdivide each AMBIGUOUS
        signature by pointer-masked content, pairing the groups that line up one
        per dump (:func:`_content_align`). Signature-unique pairings are
        untouched either way; ``False`` pairs by header signature alone.
    :param on_dump_scanned: Optional ``(done, total, chunks)`` hook called after
        each dump's chunks are extracted, the one slow, per-dump step here. It
        is how a caller reports progress, cancels and gates memory on real
        chunk counts: an exception it raises propagates, and the sources are
        closed on the way out.
    """
    paths = [str(p) for p in dump_paths]
    with open_unlocked_sources(paths, key_material) as sources:
        scans, per_ranges = scan_each(
            sources, lambda src: extract_chunks(src.get_reader()), lambda r: r[1],
            with_pointer_ranges=content_alignment, on_dump_scanned=on_dump_scanned)
    per_regions = [regions for regions, _chunks, _scope in scans]
    per_dump = [chunks for _regions, chunks, _scope in scans]
    per_scopes = [scope for _regions, _chunks, scope in scans]

    aligned = align_and_assemble(
        per_dump, per_ranges, paths, method=ALIGNMENT_SCUDO_CHUNK, log=logger,
        row_factory=_signature_row, thresholds=thresholds,
        content_alignment=content_alignment)
    log_alignment(logger, "Scudo chunk consensus", aligned, len(paths))
    return ScudoChunkConsensus(
        vector=aligned.vector, signatures=aligned.rows, ambiguous=aligned.ambiguous,
        missing=aligned.missing, empty=aligned.empty, per_dump_regions=per_regions,
        per_dump_scopes=per_scopes,
        per_dump_chunks=[list(chunks) for chunks in per_dump], content=aligned.content,
        dump_paths=paths)

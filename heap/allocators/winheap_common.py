"""Shared helpers of the Windows heap allocators (segment heap and NT heap).

Both Windows parsers (:mod:`.segheap`, :mod:`.ntheap`) need the same small
pieces, kept here so they cannot drift:

* **gating** -- a Windows heap parser runs only on a 64-bit little-endian
  target that maps ``ntdll.dll`` (or whose platform says ``windows``). Module
  paths are matched with :func:`ntpath.basename` lower-cased: the generic
  :attr:`DetectContext.module_basenames` uses :func:`os.path.basename`, which on a
  posix host does not split ``C:\\Windows\\System32\\ntdll.dll``;
* **reads** -- :class:`WinReader`, a little-endian reader over a
  :class:`~memdiver.heap.memory.VaMemory` with a bounded LRU page cache (every
  read is exact or ``None``); :meth:`WinReader.window` serves the fields of one
  structure (a subsegment) from a single bulk read;
* **signature scans** -- :func:`scan_signature` finds every granule-aligned base
  whose u32 at a fixed offset equals a heap signature, in bulk reads; a hit is
  only a candidate until the caller's self-pointer ``validate`` accepts it.
  :func:`heap_signature_hits` scans once per process for both Windows heap
  signatures (segment heap and NT heap share the ``+0x10`` offset);
* **intervals** -- :func:`union_spans`, :func:`overlaps_any`,
  :func:`overlap_bytes`, :func:`intersect_spans` over VA-sorted ``(lo, hi)``;
* **PEB** -- :func:`peb_process_heaps` follows a thread's TEB (``x18`` on ARM64,
  ``gs_base`` on amd64, both stored with the TLS register role) to the PEB's
  ``ProcessHeaps`` array; signature scanning stays the primary discovery path;
* **per-process caches** -- :func:`context_cache` keeps one parse / one derived
  key per :class:`DetectContext` (the keys are process-global).

Nothing here is allocator-specific; no key bytes or key values are logged.
"""

from __future__ import annotations

import bisect
import ntpath
import struct
from collections import OrderedDict
from dataclasses import dataclass
from typing import (Any, Callable, Dict, Iterator, List, Optional, Sequence, Tuple,
                    TypeVar)

import numpy as np

# One copy of the captured-run walk: golang.py owns it (re-exported here).
from memdiver.heap.allocators.golang import captured_runs
from memdiver.heap.memory import VaMemory
from memdiver.heap.model import AllocatorKind, Evidence, HeapLayout
from memdiver.msl.enums import REG_ROLE_TLS, RegionType
from memdiver.heap.platform import MappedRegion, TargetPlatform
from memdiver.heap.registry import DetectContext, DetectScore

NTDLL_BASENAME = "ntdll.dll"
WINDOWS_OS = "windows"
PAGE_SIZE = 0x1000
#: ``RtlCreateHeap`` reserves NT heaps on the allocation granularity.
ALLOCATION_GRANULARITY = 0x10000
POINTER_SIZE = 8

#: ``Evidence.source`` of every Windows-heap gating / refusal signal.
EVIDENCE_SOURCE = "winheap"
NO_NTDLL_REASON = "ntdll.dll absent and platform is not windows"
UNSUPPORTED_REASON = "only 64-bit little-endian Windows heaps are supported"

#: TEB -> PEB, and the PEB's heap list (64-bit, identical 1507..25H2).
TEB_PEB_OFFSET = 0x060
PEB_PROCESS_HEAP = 0x030
PEB_NUMBER_OF_HEAPS = 0x0E8
PEB_MAXIMUM_NUMBER_OF_HEAPS = 0x0EC
PEB_PROCESS_HEAPS = 0x0F0
#: More heaps than this in a PEB is a misread, not a process.
MAX_PEB_HEAPS = 4096

#: Both Windows heap kinds keep their header signature at ``+0x10``: the
#: segment heap's ``_SEGMENT_HEAP.Signature`` (page-aligned) and the NT heap's
#: ``_HEAP.SegmentSignature`` (64 KiB-aligned, so a subset of the page bases).
HEAP_SIGNATURE_OFFSET = 0x10
SEGMENT_HEAP_SIGNATURE = 0xDDEEDDEE
NT_HEAP_SEGMENT_SIGNATURE = 0xFFEEFFEE
HEAP_SIGNATURES = (SEGMENT_HEAP_SIGNATURE, NT_HEAP_SEGMENT_SIGNATURE)

#: Pages kept by one :class:`WinReader` (2 MiB at 4 KiB pages).
READER_CACHE_PAGES = 512

_READ_PIECE = 16 << 20

_Span = Tuple[int, int]

T = TypeVar("T")


# -- gating -----------------------------------------------------------------------


def win_module_key(path: str) -> str:
    """Lower-cased basename of a Windows *or* posix module path.

    Unlike :func:`memdiver.core.module_relative.module_basename` it always
    splits on both separators (:mod:`ntpath`) and folds case.
    """
    return ntpath.basename(path).lower()


def _module_paths(ctx: DetectContext) -> List[str]:
    paths = list(ctx.modules)
    paths += [r.module_path for r in ctx.regions if r.module_path]
    return paths


def ntdll_present(ctx: DetectContext) -> bool:
    """True when a module named ``ntdll.dll`` (any case, any separator) is mapped."""
    return any(win_module_key(p) == NTDLL_BASENAME for p in _module_paths(ctx))


def is_windows_target(ctx: DetectContext) -> bool:
    """``ntdll.dll`` is mapped or the platform says ``windows``."""
    return ctx.platform.os == WINDOWS_OS or ntdll_present(ctx)


def ntdll_regions(regions: Sequence[MappedRegion]) -> List[MappedRegion]:
    """Mappings of ``ntdll.dll``."""
    return [r for r in regions
            if r.module_path and win_module_key(r.module_path) == NTDLL_BASENAME]


def ntdll_base(ctx: DetectContext) -> Optional[int]:
    """Lowest VA of an ``ntdll.dll`` mapping, else ``None``."""
    images = ntdll_regions(ctx.regions)
    return min(r.va for r in images) if images else None


def unsupported_platform_reason(platform: TargetPlatform) -> Optional[str]:
    """Why a Windows heap parser must refuse *platform*, else ``None``."""
    if platform.pointer_size != POINTER_SIZE or platform.endianness != "little":
        return UNSUPPORTED_REASON
    return None


def refusal_evidence(detail: str) -> Evidence:
    """A zero-weight :class:`Evidence` naming why a heap (or a process) was refused."""
    return Evidence(EVIDENCE_SOURCE, detail, 0.0)


def refused_layout(kind: AllocatorKind, ctx: DetectContext,
                   refusal: DetectScore) -> HeapLayout:
    """The empty *kind* layout of a gate *refusal* (its evidence doubles as diagnostics)."""
    return HeapLayout(allocator=kind, platform=ctx.platform,
                      evidence=tuple(refusal.evidence),
                      diagnostics=tuple(e.detail for e in refusal.evidence))


def gate_refusal(ctx: DetectContext) -> Optional[DetectScore]:
    """A 0-score verdict when *ctx* is not a supported Windows target, else ``None``.

    Reads no memory: the gate is module names and platform only, so a Linux /
    Android dump never pays for a Windows signature scan.
    """
    if not is_windows_target(ctx):
        return DetectScore(0.0, [refusal_evidence(NO_NTDLL_REASON)])
    reason = unsupported_platform_reason(ctx.platform)
    if reason is not None:
        return DetectScore(0.0, [refusal_evidence(reason)])
    return None


# -- per-process caches ----------------------------------------------------------------


def context_cache(ctx: DetectContext, name: str, factory: Callable[[], T]) -> T:
    """``factory()`` computed once per *ctx* and kept in ``ctx.__dict__``.

    Windows heap keys are process-global, so one derivation serves every heap
    of the process (and both the probe and the parse).
    """
    key = "_winheap_" + name
    if key not in ctx.__dict__:
        ctx.__dict__[key] = factory()
    return ctx.__dict__[key]  # type: ignore[no-any-return]


# -- reads ------------------------------------------------------------------------------


_U8, _U16, _U32, _U64 = (struct.Struct(f) for f in ("<B", "<H", "<I", "<Q"))


class FieldReader:
    """``u8``..``u64`` on top of an exact ``read(va, n)`` (``None`` = not captured)."""

    def read(self, va: int, n: int) -> Optional[bytes]:
        raise NotImplementedError

    def _unpack(self, va: int, field: struct.Struct) -> Optional[int]:
        data = self.read(va, field.size)
        return None if data is None else field.unpack(data)[0]  # type: ignore[no-any-return]

    def u8(self, va: int) -> Optional[int]:
        return self._unpack(va, _U8)

    def u16(self, va: int) -> Optional[int]:
        return self._unpack(va, _U16)

    def u32(self, va: int) -> Optional[int]:
        return self._unpack(va, _U32)

    def u64(self, va: int) -> Optional[int]:
        return self._unpack(va, _U64)


class WinReader(FieldReader):
    """Little-endian exact reads over a :class:`VaMemory` through an LRU page cache.

    Every accessor returns ``None`` when any byte of the field is not captured.
    Walkers read many small fields of the same pages; the cache (at most
    *cache_pages* pages) turns those into one source read per page while
    keeping memory bounded on a multi-GB heap.
    """

    def __init__(self, memory: VaMemory, *, page_size: int = PAGE_SIZE,
                 cache_pages: int = READER_CACHE_PAGES):
        self.memory = memory
        self._page = page_size
        self._limit = max(cache_pages, 1)
        self._pages: "OrderedDict[int, Optional[bytes]]" = OrderedDict()

    def _page_bytes(self, base: int) -> Optional[bytes]:
        pages = self._pages
        if base in pages:
            pages.move_to_end(base)
            return pages[base]
        data = pages[base] = self.memory.read(base, self._page)
        if len(pages) > self._limit:
            pages.popitem(last=False)
        return data

    def read(self, va: int, n: int) -> Optional[bytes]:
        """Exactly *n* captured bytes at *va*, else ``None``."""
        if n < 0 or va < 0:
            return None
        base = va - va % self._page
        if va + n <= base + self._page:
            page = self._page_bytes(base)
            if page is not None:
                return page[va - base:va - base + n]
        return self.memory.read(va, n)

    def window(self, va: int, length: int) -> "FieldReader":
        """A reader serving ``[va, va + length)`` from one bulk read.

        Reads inside the window come from that buffer; everything else (and
        the whole window when any byte of it is not captured) falls back to
        this reader, so every accessor returns exactly what this reader would.
        """
        data = self.read(va, length) if length > 0 else None
        return self if data is None else _Window(self, va, data)


class _Window(FieldReader):
    """One bulk-read span of a :class:`WinReader` (see :meth:`WinReader.window`)."""

    def __init__(self, parent: WinReader, va: int, data: bytes):
        self._parent, self._va, self._data = parent, va, data
        self._end = va + len(data)

    def read(self, va: int, n: int) -> Optional[bytes]:
        if n >= 0 and self._va <= va and va + n <= self._end:
            return self._data[va - self._va:va - self._va + n]
        return self._parent.read(va, n)

    def _unpack(self, va: int, field: struct.Struct) -> Optional[int]:
        if self._va <= va and va + field.size <= self._end:
            return field.unpack_from(self._data, va - self._va)[0]  # type: ignore[no-any-return]
        return self._parent._unpack(va, field)  # noqa: SLF001 -- same class family


def reader_in_context(ctx: DetectContext) -> WinReader:
    """The shared :class:`WinReader` of *ctx* (one page cache per process)."""
    return context_cache(ctx, "reader", lambda: WinReader(ctx.memory))


def list_walk(reader: WinReader, head: int, limit: int = 4096) -> Tuple[List[int], bool]:
    """``(entries, complete)`` of a ``LIST_ENTRY`` ring starting at *head*.

    Stops on an unreadable link, a repeated entry (cycle) or *limit*; then
    ``complete`` is False and the caller must not treat the list as whole.
    """
    entries: List[int] = []
    seen = {head}
    cursor = reader.u64(head)
    while cursor is not None and cursor != head:
        if cursor in seen or len(entries) >= limit or cursor == 0:
            return entries, False
        seen.add(cursor)
        entries.append(cursor)
        cursor = reader.u64(cursor)
    return entries, cursor == head


# -- signature scans ----------------------------------------------------------------


def _pieces(va: int, length: int, granularity: int) -> Iterator[Tuple[int, int]]:
    piece = max(_READ_PIECE - _READ_PIECE % granularity, granularity)
    end = va + length
    while va < end:
        stop = min(end, (va // piece + 1) * piece)
        yield va, stop - va
        va = stop


def scan_signature(memory: VaMemory, *, offset: int, signature: int,
                   granularity: int,
                   runs: Optional[Sequence[Tuple[int, int]]] = None) -> List[int]:
    """Every *granularity*-aligned base whose u32 at ``base + offset`` is *signature*.

    Candidates only: a hit is a heap once the caller's self-pointer checks hold.
    *offset* must be smaller than *granularity* (true for every heap header).
    """
    return scan_signatures(memory, offset=offset, signatures=(signature,),
                           granularity=granularity, runs=runs)[signature]


def scan_signatures(memory: VaMemory, *, offset: int, signatures: Sequence[int],
                    granularity: int,
                    runs: Optional[Sequence[Tuple[int, int]]] = None) -> Dict[int, List[int]]:
    """:func:`scan_signature` for several *signatures* in one strided pass."""
    hits: Dict[int, List[int]] = {signature: [] for signature in signatures}
    for run_va, run_len in (runs if runs is not None else captured_runs(memory)):
        for va, length in _pieces(run_va, run_len, granularity):
            _scan_piece(memory, va, length, offset, granularity, hits)
    return hits


def _scan_piece(memory: VaMemory, va: int, length: int, offset: int,
                granularity: int, hits: Dict[int, List[int]]) -> None:
    first = -(-va // granularity) * granularity
    if first + offset + 4 > va + length:
        return
    data = memory.read(va, length)
    if data is None:
        return
    start = first - va + offset
    count = (length - start - 4) // granularity + 1
    words = np.ndarray((count,), dtype="<u4", buffer=data, offset=start,
                       strides=(granularity,))
    for signature, found in hits.items():
        found += [first + int(i) * granularity for i in np.flatnonzero(words == signature)]


def heap_signature_hits(ctx: DetectContext, signature: int, granularity: int) -> List[int]:
    """*granularity*-aligned bases whose u32 at ``+0x10`` is *signature* (one of
    :data:`HEAP_SIGNATURES`).

    One page-granular pass per context finds both Windows heap signatures; a
    coarser *granularity* (the NT heap's 64 KiB) keeps the page hits aligned to it,
    which is exactly what a scan at that granularity returns.
    """
    page_hits = context_cache(ctx, "signature_hits", lambda: scan_signatures(
        ctx.memory, offset=HEAP_SIGNATURE_OFFSET, signatures=HEAP_SIGNATURES,
        granularity=PAGE_SIZE))
    return [va for va in page_hits[signature] if va % granularity == 0]


def validated_bases(candidates: Sequence[int], validate: Callable[[int], bool]) -> List[int]:
    """The sorted, de-duplicated *candidates* that *validate* accepts."""
    return [va for va in sorted(set(candidates)) if validate(va)]


#: .msl ``RegionType`` codes of private memory (heap, stack, anonymous).
_PRIVATE_REGION_TYPES = frozenset({RegionType.HEAP, RegionType.STACK, RegionType.ANONYMOUS})


def private_spans(ctx: DetectContext) -> List[Tuple[int, int]]:
    """``(lo, hi)`` of the process's private mappings (heaps, stacks, VirtualAlloc).

    An .msl keeps the region type (``HEAP``/``STACK``/``ANONYMOUS`` = Windows
    ``MEM_PRIVATE``); other sources fall back to mappings without a module or
    file behind them. Empty when the source has no memory map.
    """
    typed = _typed_private_spans(ctx.source)
    if typed is not None:
        return typed
    return sorted((r.va, r.end) for r in ctx.regions if not r.module_path)


def _typed_private_spans(source: Any) -> Optional[List[Tuple[int, int]]]:
    get_reader = getattr(source, "get_reader", None)
    if not callable(get_reader):
        return None
    try:
        regions = get_reader().collect_regions()
    except Exception:  # noqa: BLE001 -- fall back to the module-less mappings
        return None
    spans = [(r.base_addr, r.base_addr + r.region_size) for r in regions
             if getattr(r, "region_type", None) in _PRIVATE_REGION_TYPES]
    return sorted(spans) if regions else None


# -- intervals -------------------------------------------------------------------------


def union_spans(spans: Sequence[_Span]) -> List[_Span]:
    """The VA-sorted, disjoint union of ``(lo, hi)`` *spans* (empty spans dropped;
    touching spans merge)."""
    merged: List[List[int]] = []
    for lo, hi in sorted(spans):
        if merged and lo <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], hi)
        elif hi > lo:
            merged.append([lo, hi])
    return [(lo, hi) for lo, hi in merged]


def overlaps_any(spans: Sequence[_Span], lo: int, hi: int) -> bool:
    """True when ``[lo, hi)`` overlaps one of the VA-sorted, disjoint *spans*."""
    index = bisect.bisect_left(spans, (hi,)) - 1
    return index >= 0 and spans[index][1] > lo


def overlap_bytes(runs: Sequence[_Span], spans: Sequence[_Span]) -> int:
    """Bytes of the disjoint, sorted *spans* inside each of the sorted *runs* (summed)."""
    starts = [lo for lo, _hi in spans]
    total = 0
    for lo, hi in runs:
        index = max(bisect.bisect_right(starts, lo) - 1, 0)
        while index < len(spans) and spans[index][0] < hi:
            s_lo, s_hi = spans[index]
            total += max(0, min(hi, s_hi) - max(lo, s_lo))
            index += 1
    return total


def intersect_spans(runs: Sequence[_Span], spans: Sequence[_Span]) -> List[_Span]:
    """Every non-empty ``run & span`` of two VA-sorted, disjoint span lists, in order."""
    out: List[_Span] = []
    i = j = 0
    while i < len(runs) and j < len(spans):
        lo, hi = max(runs[i][0], spans[j][0]), min(runs[i][1], spans[j][1])
        if lo < hi:
            out.append((lo, hi))
        if runs[i][1] <= spans[j][1]:
            i += 1
        else:
            j += 1
    return out


# -- PEB -------------------------------------------------------------------------------


@dataclass(frozen=True)
class PebHeaps:
    """``PEB.ProcessHeap`` and the ``PEB.ProcessHeaps`` array."""

    peb: int
    process_heap: int
    heaps: Tuple[int, ...]


def teb_candidates(source: Any) -> List[int]:
    """TEB VAs from the stored thread registers (TLS role), when the source keeps them."""
    get_reader = getattr(source, "get_reader", None)
    if not callable(get_reader):
        return []
    try:
        contexts = get_reader().collect_thread_contexts()
    except Exception:  # noqa: BLE001 -- thread contexts are optional
        return []
    tebs: List[int] = []
    for context in contexts:
        for reg in getattr(context, "registers", ()):
            if reg.flags & REG_ROLE_TLS and len(reg.value) == POINTER_SIZE:
                tebs.append(int.from_bytes(reg.value, "little"))
    return list(dict.fromkeys(t for t in tebs if t))


def read_peb_heaps(reader: WinReader, peb: int) -> Optional[PebHeaps]:
    """The heap list of the PEB at *peb*, or ``None`` when it is not self-consistent."""
    process_heap = reader.u64(peb + PEB_PROCESS_HEAP)
    count = reader.u32(peb + PEB_NUMBER_OF_HEAPS)
    maximum = reader.u32(peb + PEB_MAXIMUM_NUMBER_OF_HEAPS)
    array = reader.u64(peb + PEB_PROCESS_HEAPS)
    if None in (process_heap, count, maximum, array) or not count:
        return None
    assert count is not None and maximum is not None and array is not None
    if count > maximum or maximum > MAX_PEB_HEAPS:
        return None
    raw = reader.read(array, count * POINTER_SIZE)
    if raw is None:
        return None
    heaps = struct.unpack(f"<{count}Q", raw)
    if process_heap not in heaps:
        return None
    assert process_heap is not None
    return PebHeaps(peb, process_heap, tuple(heaps))


def peb_process_heaps(ctx: DetectContext) -> Optional[PebHeaps]:
    """The PEB heap list reached through a stored TEB, else ``None`` (cached)."""

    def find() -> Optional[PebHeaps]:
        reader = reader_in_context(ctx)
        for teb in teb_candidates(ctx.source):
            peb = reader.u64(teb + TEB_PEB_OFFSET)
            found = read_peb_heaps(reader, peb) if peb else None
            if found is not None:
                return found
        return None

    return context_cache(ctx, "peb_heaps", find)


__all__ = [
    "ALLOCATION_GRANULARITY", "EVIDENCE_SOURCE", "HEAP_SIGNATURES", "HEAP_SIGNATURE_OFFSET",
    "NO_NTDLL_REASON", "NTDLL_BASENAME", "NT_HEAP_SEGMENT_SIGNATURE", "PAGE_SIZE",
    "FieldReader", "PebHeaps", "READER_CACHE_PAGES", "SEGMENT_HEAP_SIGNATURE", "UNSUPPORTED_REASON",
    "WINDOWS_OS", "WinReader", "captured_runs", "context_cache", "gate_refusal",
    "heap_signature_hits", "intersect_spans", "is_windows_target", "list_walk",
    "ntdll_base", "ntdll_present", "ntdll_regions", "overlap_bytes", "overlaps_any",
    "peb_process_heaps", "private_spans", "read_peb_heaps", "reader_in_context",
    "refusal_evidence", "refused_layout", "scan_signature", "scan_signatures",
    "teb_candidates", "union_spans", "unsupported_platform_reason", "validated_bases",
    "win_module_key",
]

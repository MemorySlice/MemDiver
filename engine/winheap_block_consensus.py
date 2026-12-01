"""Align Windows heap blocks (segment heap, NT heap) across process dumps.

Separately started processes do not place their heaps alike: the heap bases
move with ASLR and the blocks inside them land in different subsegments and
slots, so a POSITIONAL consensus compares unrelated bytes (the
``alignment.private_memory_not_comparable`` warning). This builder instead
reads every allocated block through the heap parsers
(:func:`memdiver.heap.analyze.analyze_heap`, the segment-heap and NT-heap
parsers composed into one layout) and pairs blocks across dumps by a
**block signature** plus pointer-masked content, exactly as the Android Scudo
method does (the pairing itself is shared:
:mod:`memdiver.engine.heap_block_consensus`).

Block signature
---------------
``win:<heap kind>:<heap role>:<component>:<bucket>:s<user length>``

* heap kind -- ``segment_heap`` or ``nt_heap`` (per block: one layout can hold
  both kinds, see ``heap/allocators/winheap_composite.py``);
* heap role -- the segment heap's ``heap_role`` (``process``, ...), ``heap``
  for an NT heap (the parser names no role there);
* component -- ``lfh``, ``vs``, ``backend`` or ``large``;
* bucket -- ``b<block size>`` for an LFH block (its size class), ``vs`` /
  ``backend`` / ``large`` otherwise (their user length is already exact);
* user length -- the block's user bytes as the parser reports them (the
  segment heap's LFH and VS record the unused tail, so this is the requested
  size there; an NT LFH slot's length is the slot minus its header).

What is judged and what is not
------------------------------
Only blocks the parser reports allocated (``IN_USE``), with user bytes, that
are not allocator metadata are blocks here. Areas the parser could not decode
are recorded per dump as :class:`OpaqueArea` -- never paired, never kept, never
silently dropped:

* a segment-heap range marked ``opaque`` (an unwalked VS tail, a range of an
  unknown kind);
* an NT-heap LFH subsegment whose blocks could not be placed
  (``nt_lfh_subsegment_opaque``: its block offsets are encoded, ``RtlpLFHKey``
  could not be derived as one key -- not even by the block-header tie-break --
  and neither the ``BusyBitmap`` / ``UnusedBytes`` agreement nor a single
  remaining ``FirstAllocationOffset`` candidate picks its first block);
* a block whose allocation state is ``UNKNOWN`` (the busy bitmap was
  unreadable, or the block's ``UnusedBytes`` contradicts it).

LFH blocks the NT-heap decoder does place (plain offsets, a derived key, or a
per-subsegment offset without the key) arrive here as ordinary
``nt_lfh_<n>`` blocks through the same layout.

An allocated block with any user byte not captured is counted
(``uncaptured_blocks``) and left out: its signature is then missing from that
dump and reported, never paired on partial bytes.
"""

from __future__ import annotations

import logging
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Tuple, Union

from memdiver.core.memory_budget import MemoryEstimate
from memdiver.core.variance import VarianceThresholds
from memdiver.engine.consensus import ConsensusVector
from memdiver.engine.heap_block_consensus import (
    CONTENT_SIGNATURE_UNIQUE,
    BlockConsensus,
    align_and_assemble,
    block_consensus_estimate,
    log_alignment,
    open_unlocked_sources,
    scan_each,
)
from memdiver.engine.object_consensus import ObjectSegment

logger = logging.getLogger("memdiver.engine.winheap_block_consensus")

__all__ = [
    "ALIGNMENT_WINHEAP_BLOCK",
    "WINHEAP_CONSENSUS_VERSION",
    "OPAQUE_RANGE",
    "OPAQUE_LFH_SUBSEGMENT",
    "OPAQUE_STATE_UNKNOWN",
    "WinHeapBlock",
    "OpaqueArea",
    "WinHeapScan",
    "WinHeapSignatureRow",
    "WinHeapBlockConsensus",
    "block_signature",
    "parse_block_signature",
    "blocks_from_layout",
    "scan_from_layout",
    "extract_blocks",
    "scan_blocks",
    "build_winheap_consensus",
    "winheap_consensus_estimate",
]

PathLike = Union[str, Path]

#: ``alignment.method`` of a Windows heap-block build. Like the Scudo method's
#: name it is deliberately NOT a member of
#: :data:`memdiver.core.region_align.ALIGNMENT_METHODS` (the closed vocabulary
#: of POSITIONAL alignments).
ALIGNMENT_WINHEAP_BLOCK = "winheap_block_signature"

#: Format version of this method's provenance, stamped into
#: ``candidates.json``. Independent of the MemDiver package version.
WINHEAP_CONSENSUS_VERSION = "0.1.0"

#: ``OpaqueArea.reason`` values.
OPAQUE_RANGE = "opaque_range"
OPAQUE_LFH_SUBSEGMENT = "lfh_subsegment_undecoded"
OPAQUE_STATE_UNKNOWN = "allocation_state_unknown"

#: The parser's bin for an NT-heap LFH subsegment it could not place blocks in.
_NT_LFH_OPAQUE_BIN = "nt_lfh_subsegment_opaque"
#: Components that hold user allocations (``meta`` never does).
_BLOCK_COMPONENTS = ("lfh", "vs", "backend", "large")
#: The chunk cap handed to the parser: a layout that hit it says so in its
#: diagnostics, which this module reports per dump.
_MAX_CHUNKS = 10_000_000


# --------------------------------------------------------------------------
# Blocks and their signatures
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class WinHeapBlock:
    """One allocated heap block's identity and its user bytes."""

    sig: str
    user_va: int
    data: bytes
    heap_kind: str
    component: str
    bin: str


@dataclass(frozen=True)
class OpaqueArea:
    """A heap area the parser could not decode into blocks: not judged."""

    va: int
    length: int
    heap_kind: str
    component: str
    bin: str
    reason: str

    def to_dict(self) -> Dict[str, Any]:
        return {"va": hex(self.va), "length": self.length, "heap_kind": self.heap_kind,
                "component": self.component, "bin": self.bin, "reason": self.reason}


@dataclass
class WinHeapScan:
    """What one dump's heap scan found, beside its blocks."""

    #: The layout's primary allocator (``segment_heap`` / ``nt_heap``), or what
    #: detection named instead (``unknown``, ``ptmalloc2`` ...).
    allocator: str
    windows_heap: bool
    heap_kinds: List[str] = field(default_factory=list)
    blocks: int = 0
    block_bytes: int = 0
    by_component: Dict[str, int] = field(default_factory=dict)
    free_blocks: int = 0
    uncaptured_blocks: int = 0
    opaque: List[OpaqueArea] = field(default_factory=list)
    truncated: bool = False
    diagnostics: List[str] = field(default_factory=list)

    @property
    def opaque_bytes(self) -> int:
        return sum(area.length for area in self.opaque)

    def opaque_summary(self) -> Dict[str, Any]:
        by_reason: Counter = Counter()
        bytes_by_reason: Counter = Counter()
        for area in self.opaque:
            by_reason[area.reason] += 1
            bytes_by_reason[area.reason] += area.length
        return {
            "areas": len(self.opaque),
            "bytes": self.opaque_bytes,
            "by_reason": {r: {"areas": by_reason[r], "bytes": bytes_by_reason[r]}
                          for r in sorted(by_reason)},
        }

    def to_dict(self) -> Dict[str, Any]:
        return {
            "kind": "heap_parser",
            "allocator": self.allocator,
            "windows_heap": self.windows_heap,
            "heap_kinds": list(self.heap_kinds),
            "blocks": self.blocks,
            "block_bytes": self.block_bytes,
            "by_component": dict(self.by_component),
            "free_blocks": self.free_blocks,
            "uncaptured_blocks": self.uncaptured_blocks,
            "opaque": self.opaque_summary(),
            "truncated": self.truncated,
            "diagnostics": list(self.diagnostics),
        }


def _bucket(component: str, block_size: Optional[int]) -> str:
    if component == "lfh":
        return f"b{int(block_size)}" if block_size else "b?"
    return component


def block_signature(heap_kind: str, role: Optional[str], component: str,
                    block_size: Optional[int], user_len: int) -> str:
    """``win:<heap kind>:<role>:<component>:<bucket>:s<user length>``."""
    return (f"win:{heap_kind}:{role or 'heap'}:{component}:"
            f"{_bucket(component, block_size)}:s{int(user_len)}")


def parse_block_signature(sig: str) -> Dict[str, Any]:
    """The fields of a :func:`block_signature` (a ``#...`` row suffix is dropped)."""
    parts = sig.split("#", 1)[0].split(":")
    if len(parts) != 6 or parts[0] != "win" or not parts[5].startswith("s"):
        raise ValueError(f"not a Windows heap block signature: {sig!r}")
    return {"heap_kind": parts[1], "role": parts[2], "component": parts[3],
            "bucket": parts[4], "size": int(parts[5][1:])}


def _state_name(chunk: Any) -> str:
    return getattr(chunk.state, "name", str(chunk.state))


def _opaque_reason(chunk: Any) -> Optional[str]:
    extra = chunk.extra or {}
    if chunk.bin == _NT_LFH_OPAQUE_BIN:
        return OPAQUE_LFH_SUBSEGMENT
    if extra.get("opaque"):
        return OPAQUE_RANGE
    if _state_name(chunk) == "UNKNOWN" and not extra.get("meta"):
        return OPAQUE_STATE_UNKNOWN
    return None


def _opaque_area(chunk: Any, heap_kind: str, reason: str) -> OpaqueArea:
    length = chunk.user_len if chunk.user_len > 0 else chunk.size
    va = chunk.user_va if chunk.user_len > 0 else chunk.va
    return OpaqueArea(va=int(va), length=int(length), heap_kind=heap_kind,
                      component=str((chunk.extra or {}).get("component", "")),
                      bin=chunk.bin, reason=reason)


def _new_scan(layout: Any, kinds: Sequence[str]) -> WinHeapScan:
    """The scan record of *layout* before its chunks are judged."""
    allocator = getattr(layout.allocator, "value", str(layout.allocator))
    scan = WinHeapScan(allocator=allocator, windows_heap=allocator in kinds)
    scan.diagnostics = [str(d) for d in (layout.diagnostics or ())][:20]
    scan.truncated = any("stopped after" in d for d in scan.diagnostics)
    return scan


def _allocated_chunks(layout: Any, scan: WinHeapScan,
                      kinds: Sequence[str]) -> Iterator[Tuple[Any, str, str]]:
    """``(chunk, heap kind, component)`` of every allocated block chunk of *layout*.

    Judges every chunk without reading memory: the heap kinds, opaque areas
    and free blocks go into *scan* as the chunks pass.
    """
    heap_kinds: set = set()
    for chunk in layout.chunks:
        extra = chunk.extra or {}
        heap_kind = str(extra.get("allocator") or scan.allocator)
        if heap_kind not in kinds:
            continue
        heap_kinds.add(heap_kind)
        reason = _opaque_reason(chunk)
        if reason is not None:
            scan.opaque.append(_opaque_area(chunk, heap_kind, reason))
            continue
        component = str(extra.get("component", ""))
        if extra.get("meta") or component not in _BLOCK_COMPONENTS or chunk.user_len <= 0:
            continue
        if _state_name(chunk) != "IN_USE":
            scan.free_blocks += 1
            continue
        yield chunk, heap_kind, component
    scan.heap_kinds = sorted(heap_kinds)


def _finish_scan(scan: WinHeapScan, by_component: Counter, blocks: int,
                 block_bytes: int) -> WinHeapScan:
    scan.blocks = blocks
    scan.block_bytes = block_bytes
    scan.by_component = dict(sorted(by_component.items()))
    return scan


def blocks_from_layout(
    layout: Any, read: Callable[[int, int], Optional[bytes]],
) -> Tuple[List[WinHeapBlock], WinHeapScan]:
    """Split a parsed Windows heap layout into blocks and opaque areas.

    *read* is ``(va, n) -> bytes | None`` (``None`` when any byte is not
    captured, e.g. :meth:`memdiver.heap.memory.VaMemory.read`). Pure over its
    inputs, so it is testable on a hand-made layout.
    """
    from memdiver.heap.registry import windows_heap_kinds

    kinds = windows_heap_kinds()
    scan = _new_scan(layout, kinds)
    if not scan.windows_heap:
        return [], scan

    blocks: List[WinHeapBlock] = []
    by_component: Counter = Counter()
    for chunk, heap_kind, component in _allocated_chunks(layout, scan, kinds):
        data = read(int(chunk.user_va), int(chunk.user_len))
        if data is None:
            scan.uncaptured_blocks += 1
            continue
        extra = chunk.extra or {}
        sig = block_signature(heap_kind, extra.get("heap_role"), component,
                              extra.get("block_size"), chunk.user_len)
        blocks.append(WinHeapBlock(sig=sig, user_va=int(chunk.user_va), data=data,
                                   heap_kind=heap_kind, component=component,
                                   bin=chunk.bin))
        by_component[component] += 1
    return blocks, _finish_scan(scan, by_component, len(blocks),
                                sum(len(b.data) for b in blocks))


def scan_from_layout(layout: Any, captured: Callable[[int, int], bool]) -> WinHeapScan:
    """:func:`blocks_from_layout`'s scan record without reading any block byte.

    *captured* is ``(va, n) -> bool``, true exactly when *read* would return
    the bytes (e.g. :meth:`memdiver.heap.memory.VaMemory.captured`): the
    counts then equal those of :func:`blocks_from_layout`.
    """
    from memdiver.heap.registry import windows_heap_kinds

    kinds = windows_heap_kinds()
    scan = _new_scan(layout, kinds)
    if not scan.windows_heap:
        return scan
    by_component: Counter = Counter()
    blocks = block_bytes = 0
    for chunk, _heap_kind, component in _allocated_chunks(layout, scan, kinds):
        if not captured(int(chunk.user_va), int(chunk.user_len)):
            scan.uncaptured_blocks += 1
            continue
        blocks += 1
        block_bytes += int(chunk.user_len)
        by_component[component] += 1
    return _finish_scan(scan, by_component, blocks, block_bytes)


def extract_blocks(source: Any, allocator: str = "auto"
                   ) -> Tuple[List[WinHeapBlock], WinHeapScan]:
    """Parse one open dump source's Windows heaps into blocks + its scan record.

    *allocator* is the parser hint (``auto``, ``segment_heap``, ``nt_heap``);
    either Windows parser composes the other kind's blocks into its layout.
    """
    from memdiver.heap.analyze import analyze_heap
    from memdiver.heap.memory import VaMemory

    layout = analyze_heap(source, allocator, max_chunks=_MAX_CHUNKS)
    memory = VaMemory(source)
    return blocks_from_layout(layout, memory.read)


def scan_blocks(source: Any, allocator: str = "auto") -> WinHeapScan:
    """:func:`extract_blocks`'s scan record: the heap metadata only, no block bytes.

    What a method probe needs (``app.pipeline_method``): the heap kinds and
    how many allocated, fully captured blocks the parsers found.
    """
    from memdiver.heap.analyze import analyze_heap
    from memdiver.heap.memory import VaMemory

    layout = analyze_heap(source, allocator, max_chunks=_MAX_CHUNKS)
    return scan_from_layout(layout, VaMemory(source).captured)


# --------------------------------------------------------------------------
# Rows and the consensus
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class WinHeapSignatureRow:
    """One aligned block signature's row in the synthetic slab."""

    sig: str
    slab_offset: int
    length: int
    heap_kind: str
    role: str
    component: str
    bucket: str
    size: int
    mean_variance: float
    user_vas: Tuple[int, ...]
    content_class: str = CONTENT_SIGNATURE_UNIQUE
    masked_word_offsets: Tuple[int, ...] = ()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "signature": self.sig, "slab_offset": self.slab_offset,
            "length": self.length, "heap_kind": self.heap_kind, "role": self.role,
            "component": self.component, "bucket": self.bucket, "size": self.size,
            "mean_variance": round(self.mean_variance, 2),
            "user_vas": [hex(v) for v in self.user_vas],
            "content_class": self.content_class,
            "masked_word_offsets": list(self.masked_word_offsets),
        }


def _signature_row(seg: ObjectSegment, content_class: str,
                   masked_word_offsets: Tuple[int, ...]) -> WinHeapSignatureRow:
    fields = parse_block_signature(seg.key)
    return WinHeapSignatureRow(
        sig=seg.key, slab_offset=seg.slab_offset, length=seg.length,
        mean_variance=seg.mean_variance, user_vas=seg.member_vas,
        content_class=content_class, masked_word_offsets=masked_word_offsets,
        **fields)


@dataclass
class WinHeapBlockConsensus(BlockConsensus[WinHeapSignatureRow, WinHeapBlock]):
    """A Windows heap-block consensus: the vector plus its provenance.

    Same shape as :class:`~memdiver.engine.scudo_chunk_consensus.ScudoChunkConsensus`
    where the verdict rule reads it (:class:`BlockConsensus`).
    """

    vector: ConsensusVector = field(kw_only=True)
    per_dump_scans: List[WinHeapScan] = field(default_factory=list)

    def alignment_provenance(self) -> Dict[str, Any]:
        return self._alignment_provenance(
            ALIGNMENT_WINHEAP_BLOCK, WINHEAP_CONSENSUS_VERSION, "heap_scan",
            self.per_dump_scans)


def winheap_consensus_estimate(first_dump_blocks: Sequence[WinHeapBlock],
                               num_dumps: int) -> MemoryEstimate:
    """Peak memory of a build, extrapolated from its first scanned dump."""
    return block_consensus_estimate(
        first_dump_blocks, num_dumps,
        f"Windows heap block consensus ({num_dumps} dumps)")


def build_winheap_consensus(
    dump_paths: Sequence[PathLike],
    *,
    key_material: Optional[Dict[str, Any]] = None,
    thresholds: Optional[VarianceThresholds] = None,
    content_alignment: bool = True,
    allocator: str = "auto",
    on_dump_scanned: Optional[Callable[[int, int, Sequence[WinHeapBlock]], None]] = None,
) -> WinHeapBlockConsensus:
    """Open the dumps, extract + align their Windows heap blocks, build the consensus.

    Mirrors :func:`~memdiver.engine.scudo_chunk_consensus.build_chunk_consensus`:
    a LOCKED source is refused with
    :class:`~memdiver.core.service_errors.EncryptedDumpLockedError` before any
    block is read; every block's user bytes are materialised while the sources
    are open; ``on_dump_scanned(done, total, blocks)`` runs after each dump
    (progress, cancellation, the memory gate) and an exception it raises
    propagates with the sources closed. A dump whose heap is not a Windows heap
    contributes no blocks; its scan says so (``windows_heap`` false) and the
    caller decides whether to refuse. ``allocator`` is the parser hint
    (:func:`extract_blocks`).
    """
    paths = [str(p) for p in dump_paths]
    with open_unlocked_sources(paths, key_material) as sources:
        scans, per_ranges = scan_each(
            sources, lambda src: extract_blocks(src, allocator), lambda r: r[0],
            with_pointer_ranges=content_alignment, on_dump_scanned=on_dump_scanned)
    per_dump = [blocks for blocks, _scan in scans]
    per_scans = [scan for _blocks, scan in scans]

    aligned = align_and_assemble(
        per_dump, per_ranges, paths, method=ALIGNMENT_WINHEAP_BLOCK, log=logger,
        row_factory=_signature_row, thresholds=thresholds,
        content_alignment=content_alignment)
    log_alignment(logger, "Windows heap block consensus", aligned, len(paths))
    return WinHeapBlockConsensus(
        vector=aligned.vector, signatures=aligned.rows, ambiguous=aligned.ambiguous,
        missing=aligned.missing, empty=aligned.empty, per_dump_chunks=per_dump,
        per_dump_scans=per_scans, content=aligned.content, dump_paths=paths)

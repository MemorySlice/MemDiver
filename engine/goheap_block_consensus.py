"""Cross-dump correspondence of Go heap slots -- the ``go_heap`` method's consensus.

Go processes started separately do not place objects at the same addresses,
so a positional consensus compares unrelated bytes there. This module puts
every object slot of the dumps' parsed Go heaps (live AND freed: a freed slot
is where a per-run value often survives -- on gocryptfs every master-key copy
sits in a freed 128-byte ``noscan`` slot) in correspondence in three steps,
each only over the slots the earlier steps left:

1. **Span pairing** (primary) -- :func:`~memdiver.engine.go_span_pairing.pair_go_spans`
   pairs whole spans by geometry, slot states and word shapes, then by
   pointer-masked content, then by bounded slot shifts. Every slot row of a
   paired span is one row here (``pairing="span"``).
2. **Anchor labels** (secondary) -- a live slot a global reaches has an
   ``anchor`` (the nearest-typed label of its path,
   :meth:`~memdiver.heap.allocators.golang_semantics.GoSemantics.anchor`). A
   label that names exactly one unpaired slot of one size in every dump pairs
   those slots. When several such label pairs agree on one set of otherwise
   unpaired spans (same geometry, same slot shift), the whole spans are paired
   slot by slot (``pairing="anchor_span"``, freed slots included); the other
   label pairs stay single-slot rows (``pairing="anchor"``). A label NEVER
   overrides span pairing: a slot or span step 1 paired in any dump is not a
   candidate here, so a label that disagrees with span pairing simply loses.
3. **Block fallback** -- every slot still unpaired becomes a block with the
   signature ``go:sc<spanclass>:s<size>`` and goes through the allocator-agnostic
   block consensus (:func:`~memdiver.engine.heap_block_consensus.align_and_assemble`:
   signature pairing, then pointer-masked content).

The verdicts are the shared rule of :mod:`memdiver.engine.heap_block_verdicts`
(the consensus here is duck-typed like the Scudo and Windows ones); a paired
row of steps 1--2 is a ``signature_unique`` row with its exact per-byte
variance across the dumps. :func:`reduce_kept_slots` then lays the kept slots
of the reference end to end and applies the positional reduce gates (variance
floor, entropy, alignment, minimum region) at their N-scaled defaults, which is
what brings a kept 128-byte slot down to the bytes that vary.

Reachability ranks the candidates, it never filters them: see
:data:`TIER_REACHABLE` and :func:`reduce_kept_slots`.

A slot whose state the parser could not read (``unknown``) or whose bytes are
not all captured is counted and left out, never paired on partial bytes.
"""

from __future__ import annotations

import bisect
import logging
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

import numpy as np

from memdiver.core.variance import compute_variance
from memdiver.engine.heap_block_consensus import (
    CONTENT_SIGNATURE_UNIQUE,
    BlockConsensus,
    PointerRanges,
    align_and_assemble,
    block_consensus_estimate,
    open_unlocked_sources,
    scan_each,
)
from memdiver.engine.go_span_pairing import _digest, _geometry
from memdiver.engine.object_consensus import ObjectSegment

logger = logging.getLogger("memdiver.engine.goheap_block_consensus")

__all__ = [
    "ALIGNMENT_GOHEAP_SLOT",
    "GOHEAP_CONSENSUS_VERSION",
    "PAIRING_SPAN",
    "PAIRING_ANCHOR",
    "PAIRING_ANCHOR_SPAN",
    "PAIRING_BLOCK",
    "PAIRINGS",
    "TIER_REACHABLE",
    "TIER_LIVE",
    "TIER_FREED",
    "UNPAIRED_VARIANCE",
    "GoSlotBlock",
    "GoSlotRow",
    "GoHeapScan",
    "GoHeapConsensus",
    "KeptSlice",
    "build_goheap_consensus",
    "goheap_consensus_estimate",
    "reduce_kept_slots",
]

#: ``consensus.method`` of the artifact.
ALIGNMENT_GOHEAP_SLOT = "goheap_slot_pairing"
GOHEAP_CONSENSUS_VERSION = "0.1.0"

#: How a row was paired (``GoSlotRow.pairing``), in precedence order.
PAIRING_SPAN = "span"
PAIRING_ANCHOR_SPAN = "anchor_span"
PAIRING_ANCHOR = "anchor"
PAIRING_BLOCK = "block"
PAIRINGS = (PAIRING_SPAN, PAIRING_ANCHOR_SPAN, PAIRING_ANCHOR, PAIRING_BLOCK)

#: Rank tiers of a candidate slot (lower ranks first): a live slot a global
#: reaches, any other live slot, a freed slot.
TIER_REACHABLE, TIER_LIVE, TIER_FREED = 0, 1, 2

#: Variance given to an unpaired dynamic candidate's bytes in the reduce: it
#: has no cross-dump variance, so the variance gate must not judge it (the
#: entropy, alignment and minimum-region gates still do).
UNPAIRED_VARIANCE = 1.0e6

#: Zero bytes between two kept slots in the reduce slab, so no region spans two
#: slots, and the slot alignment there.
_SLAB_SEPARATOR = 64
_SLAB_ALIGN = 16

_LIVE, _FREED = "live", "freed"
_SLOT_STATES = {"allocated": _LIVE, "free": _FREED}


# --------------------------------------------------------------------------
# Per-dump facts
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class GoSlotBlock:
    """One slot's user bytes; ``sig`` is the key it was paired (or grouped) by."""

    sig: str
    user_va: int
    data: bytes
    state: str
    spanclass: int
    reachable: Optional[bool] = None
    type_name: Optional[str] = None

    @property
    def tier(self) -> int:
        if self.state != _LIVE:
            return TIER_FREED
        return TIER_REACHABLE if self.reachable else TIER_LIVE


@dataclass
class _Slot:
    """A parsed slot before it is assigned to a row."""

    obj: Any
    va: int
    size: int
    state: str
    data: bytes
    reachable: Optional[bool]
    anchor: Optional[str]
    type_name: Optional[str]

    def block(self, sig: str, length: Optional[int] = None) -> GoSlotBlock:
        data = self.data if length is None else self.data[:length]
        return GoSlotBlock(sig, self.va, data, self.state, int(self.obj.span.spanclass),
                           self.reachable, self.type_name)


@dataclass
class GoHeapScan:
    """What one dump's Go heap held, for the report (no bytes)."""

    go_heap: bool = False
    go_version: Optional[str] = None
    spans: int = 0
    live_slots: int = 0
    freed_slots: int = 0
    unknown_slots: int = 0
    uncaptured_slots: int = 0
    typed: bool = False
    reachable_slots: int = 0
    anchored_slots: int = 0
    diagnostics: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {"go_heap": self.go_heap, "go_version": self.go_version,
                "spans": self.spans, "live_slots": self.live_slots,
                "freed_slots": self.freed_slots, "unknown_slots": self.unknown_slots,
                "uncaptured_slots": self.uncaptured_slots, "typed": self.typed,
                "reachable_slots": self.reachable_slots,
                "anchored_slots": self.anchored_slots,
                "diagnostics": list(self.diagnostics)}


class _Dump:
    """One opened dump's member, heap, semantics and slots (by user VA)."""

    def __init__(self, source: Any) -> None:
        from memdiver.core.module_relative import alignment_vmas
        from memdiver.engine.pointer_alignment import GoHeapObjects, Member
        from memdiver.heap.allocators.golang import (go_heap_in_context,
                                                     go_semantics_in_context)
        from memdiver.heap.memory import VaMemory
        from memdiver.heap.registry import DetectContext

        ctx = DetectContext(source)
        self.scan = GoHeapScan()
        self.heap = go_heap_in_context(ctx)
        self.slots: Dict[int, _Slot] = {}
        self.member: Optional[Any] = None
        if not self.heap.spans:
            self.scan.diagnostics.append("no validated Go heap span")
            return
        memory = VaMemory(source)
        self.member = Member(memory=memory, objects=GoHeapObjects(self.heap),
                             vmas=alignment_vmas(source) or [])
        semantics = self._semantics(go_semantics_in_context, ctx)
        self.scan.go_heap, self.scan.go_version = True, self.heap.go_version
        self._read_slots(semantics, memory)

    def _semantics(self, build: Callable[[Any], Any], ctx: Any) -> Optional[Any]:
        try:
            semantics = build(ctx)
        except Exception as exc:  # noqa: BLE001 -- typing is optional evidence
            self.scan.diagnostics.append(f"Go runtime metadata unreadable: {exc}")
            return None
        self.scan.diagnostics.extend(semantics.diagnostics)
        self.scan.typed = semantics.reach is not None
        return semantics if semantics.reach is not None else None

    def _read_slots(self, semantics: Optional[Any], memory: Any) -> None:
        scan = self.scan
        for span in self.heap.spans:
            if span.kind == "manual":
                continue  # goroutine stacks hold no object slots
            scan.spans += 1
            pages = _SpanBytes(memory, span.start, span.span_bytes)
            for obj in self.heap.iter_objects(span):
                state = _SLOT_STATES.get(obj.alloc_state)
                if state is None:
                    scan.unknown_slots += 1
                    continue
                va, size = self.heap.user_extent(obj)
                data = pages.read(va, size) if size > 0 else None
                if data is None:
                    scan.uncaptured_slots += 1
                    continue
                self.slots[va] = self._slot(obj, va, size, state, data, semantics,
                                            pages.head(obj.start))

    def _slot(self, obj: Any, va: int, size: int, state: str, data: bytes,
              semantics: Optional[Any], head: Optional[bytes] = None) -> _Slot:
        scan = self.scan
        if state == _LIVE:
            scan.live_slots += 1
        else:
            scan.freed_slots += 1
        reachable = anchor = type_name = None
        if semantics is not None:
            reachable = semantics.reachable(obj)
            anchor = semantics.anchor(obj) if reachable else None
            slot_type = semantics.slot_type(obj, head)
            type_name = getattr(slot_type, "name", None) or None
            scan.reachable_slots += bool(reachable)
            scan.anchored_slots += anchor is not None
        return _Slot(obj, va, size, state, data, reachable, anchor, type_name)


class _SpanBytes:
    """One span's pages, read once (lazily) and sliced per slot.

    :meth:`VaMemory.read` is all-or-nothing, so a slice of a whole-span read
    equals the slot's own read. A span not captured in full falls back to one
    read per slot, which keeps a partly captured span's captured slots."""

    def __init__(self, memory: Any, start: int, length: int) -> None:
        self.memory, self.start, self.length = memory, start, length
        self._data: Optional[bytes] = None
        self._tried = False

    def _whole(self) -> Optional[bytes]:
        if not self._tried:
            self._tried = True
            data = self.memory.read(self.start, self.length) if self.length > 0 else None
            self._data = None if data is None else bytes(data)
        return self._data

    def read(self, va: int, size: int) -> Optional[bytes]:
        whole = self._whole()
        lo = va - self.start
        if whole is not None and 0 <= lo and lo + size <= len(whole):
            return whole[lo:lo + size]
        data = self.memory.read(va, size)
        return None if data is None else bytes(data)

    def head(self, va: int) -> Optional[bytes]:
        """The 8 bytes at *va* when the whole span was captured (else ``None``)."""
        whole = self._whole()
        lo = va - self.start
        return whole[lo:lo + 8] if whole is not None and 0 <= lo <= len(whole) - 8 else None


# --------------------------------------------------------------------------
# Rows and the consensus
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class GoSlotRow:
    """One paired slot row: ``user_vas[d]`` is dump ``d``'s slot."""

    sig: str
    user_vas: Tuple[int, ...]
    length: int
    mean_variance: float
    pairing: str
    content_class: str = CONTENT_SIGNATURE_UNIQUE
    slab_offset: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        return {"signature": self.sig, "pairing": self.pairing, "length": self.length,
                "mean_variance": round(self.mean_variance, 2),
                "user_vas": [hex(v) for v in self.user_vas],
                "content_class": self.content_class}


def _block_row(seg: ObjectSegment, content_class: str,
               _masked_word_offsets: Tuple[int, ...]) -> GoSlotRow:
    return GoSlotRow(sig=seg.key, user_vas=seg.member_vas, length=seg.length,
                     mean_variance=seg.mean_variance, pairing=PAIRING_BLOCK,
                     content_class=content_class, slab_offset=seg.slab_offset)


@dataclass
class GoHeapConsensus(BlockConsensus[GoSlotRow, GoSlotBlock]):
    """The Go heap slot consensus, duck-typed for :func:`classify_blocks`."""

    per_dump_scans: List[GoHeapScan] = field(default_factory=list)
    report: Dict[str, Any] = field(default_factory=dict)
    #: Per-byte variance of the block-fallback slab (rows with a ``slab_offset``).
    block_variance: Optional[np.ndarray] = None
    #: Per-byte variance of the span/anchor-paired rows, laid end to end, and
    #: each such row's offset in it (by ``(sig, user_vas)``).
    paired_variance: Optional[np.ndarray] = None
    paired_offsets: Dict[Tuple[str, Tuple[int, ...]], int] = field(default_factory=dict)

    def row_variance(self, row: GoSlotRow) -> np.ndarray:
        """Per-byte variance of *row* across the dumps (float32, ``row.length``)."""
        if row.slab_offset is not None and self.block_variance is not None:
            return self.block_variance[row.slab_offset:row.slab_offset + row.length]
        offset = self.paired_offsets.get((row.sig, row.user_vas))
        if offset is not None and self.paired_variance is not None:
            return self.paired_variance[offset:offset + row.length]
        return _variance(self._row_bytes(row))

    def _row_bytes(self, row: GoSlotRow) -> List[bytes]:
        by_va = getattr(self, "_by_va", None)
        if by_va is None:
            by_va = [{b.user_va: b for b in chunks} for chunks in self.per_dump_chunks]
            self._by_va = by_va
        return [by_va[d][va].data[:row.length] for d, va in enumerate(row.user_vas)]


def _variance(datas: Sequence[bytes]) -> np.ndarray:
    return compute_variance(list(datas), min(len(d) for d in datas))


#: Bytes per dump joined at a time when the paired rows' variance is computed.
_VARIANCE_GROUP_BYTES = 1 << 22


def _slab_variance(per_dump: Sequence[Sequence[GoSlotBlock]], lengths: Sequence[int]
                   ) -> np.ndarray:
    """Per-byte variance of rows laid end to end (``per_dump[d][r]`` is row
    ``r``'s block of dump ``d``), joined in bounded groups. Column-local, so
    equal to each row's own variance."""
    out = np.empty(sum(lengths), dtype=np.float32)
    first = offset = 0
    while first < len(lengths):
        last, size = first, 0
        while last < len(lengths) and (last == first or
                                       size + lengths[last] <= _VARIANCE_GROUP_BYTES):
            size += lengths[last]
            last += 1
        if size:
            out[offset:offset + size] = compute_variance(
                [b"".join(b.data for b in blocks[first:last]) for blocks in per_dump], size)
        first, offset = last, offset + size
    return out


class _Rows:
    """The paired rows of steps 1--2 and the slots they claimed, per dump.

    A row's blocks are kept when it is added; its variance is computed for all
    rows at once by :meth:`finish` (one slab, never recomputed for the reduce)."""

    def __init__(self, dumps: Sequence[_Dump]) -> None:
        self.dumps = dumps
        self.rows: List[GoSlotRow] = []
        self._pending: List[Tuple[str, Tuple[int, ...], int, str]] = []
        self.blocks: List[List[GoSlotBlock]] = [[] for _ in dumps]
        self.claimed: List[set] = [set() for _ in dumps]
        self.counts: Counter = Counter()

    def add(self, sig: str, vas: Sequence[int], pairing: str) -> bool:
        found = [d.slots.get(va) for d, va in zip(self.dumps, vas)]
        slots = [s for s in found if s is not None]
        if len(slots) != len(found):
            self.counts[f"{pairing}_rows_unreadable"] += 1
            return False
        if any(va in claimed for va, claimed in zip(vas, self.claimed)):
            self.counts[f"{pairing}_rows_claimed"] += 1
            return False
        length = min(s.size for s in slots)
        self._pending.append((sig, tuple(s.va for s in slots), length, pairing))
        for d, slot in enumerate(slots):
            self.blocks[d].append(slot.block(sig, length))
            self.claimed[d].add(slot.va)
        self.counts[f"{pairing}_rows"] += 1
        return True

    def finish(self, consensus: "GoHeapConsensus") -> None:
        """Build :attr:`rows` (with their mean variance) and hand *consensus*
        the paired rows' variance slab."""
        lengths = [length for _sig, _vas, length, _pairing in self._pending]
        slab = _slab_variance(self.blocks, lengths)
        offset = 0
        for sig, vas, length, pairing in self._pending:
            mean = float(slab[offset:offset + length].mean()) if length else 0.0
            self.rows.append(GoSlotRow(sig, vas, length, mean, pairing))
            consensus.paired_offsets.setdefault((sig, vas), offset)
            offset += length
        consensus.paired_variance = slab

    def claimed_spans(self, d: int) -> set:
        heap = self.dumps[d].heap
        return {heap.span_at(va).start for va in self.claimed[d]}


def _pair_spans(dumps: Sequence[_Dump], rows: _Rows, shift_window: Optional[int]
                ) -> Dict[str, Any]:
    from memdiver.engine.go_span_pairing import pair_go_spans

    kwargs = {} if shift_window is None else {"shift_window": shift_window}
    pairing = pair_go_spans([d.member for d in dumps], **kwargs)
    for obj in pairing.objects:
        rows.add(f"go:span:{obj.path}", obj.member_vas, PAIRING_SPAN)
    return {k: pairing.report.get(k) for k in (
        "paired_spans", "signature_pairs", "content_pairs", "shift_pairs",
        "shift_rejected_by_pointer", "objects")}


def _label_tuples(dumps: Sequence[_Dump], rows: _Rows) -> List[Tuple[_Slot, ...]]:
    """Unclaimed labelled slots whose ``(anchor, size)`` is unique in every dump."""
    groups: List[Dict[Tuple[str, int], List[_Slot]]] = []
    for d, dump in enumerate(dumps):
        group: Dict[Tuple[str, int], List[_Slot]] = {}
        for va, slot in dump.slots.items():
            if slot.anchor and va not in rows.claimed[d]:
                group.setdefault((slot.anchor, slot.size), []).append(slot)
        groups.append(group)
    keys = set.intersection(*(set(g) for g in groups)) if groups else set()
    unique = sorted(k for k in keys if all(len(g[k]) == 1 for g in groups))
    return [tuple(g[k][0] for g in groups) for k in unique]


def _span_votes(dumps: Sequence[_Dump], rows: _Rows, tuples: Sequence[Tuple[_Slot, ...]]
                ) -> Counter:
    """``(span starts, slot shifts) -> label pairs`` that agree on unpaired spans."""
    taken = [rows.claimed_spans(d) for d in range(len(dumps))]
    votes: Counter = Counter()
    for slots in tuples:
        spans = [s.obj.span for s in slots]
        if any(sp.start in taken[d] for d, sp in enumerate(spans)):
            continue
        if len({_geometry(sp) for sp in spans}) != 1:
            continue
        low = min(s.obj.index for s in slots)
        votes[(tuple(sp.start for sp in spans),
               tuple(s.obj.index - low for s in slots))] += 1
    return votes


def _pair_anchor_spans(dumps: Sequence[_Dump], rows: _Rows,
                       tuples: Sequence[Tuple[_Slot, ...]]) -> int:
    """Pair whole unpaired spans that label pairs agree on; most votes first."""
    used: List[set] = [set() for _ in dumps]
    paired = 0
    for (starts, shifts), _votes in sorted(_span_votes(dumps, rows, tuples).items(),
                                          key=lambda kv: (-kv[1], kv[0])):
        if any(start in used[d] for d, start in enumerate(starts)):
            continue  # a span pairs once; the stronger agreement won it
        for d, start in enumerate(starts):
            used[d].add(start)
        paired += 1
        _emit_span_rows(dumps, rows, starts, shifts)
    return paired


def _emit_span_rows(dumps: Sequence[_Dump], rows: _Rows, starts: Sequence[int],
                    shifts: Sequence[int]) -> None:
    spans = [d.heap.span_at(start) for d, start in zip(dumps, starts)]
    objs = [list(d.heap.iter_objects(sp)) for d, sp in zip(dumps, spans)]
    count = min(len(o) - s for o, s in zip(objs, shifts))
    label = _digest("/".join(f"{s:x}@{k}" for s, k in zip(starts, shifts)).encode())
    for p in range(max(0, count)):
        vas = [d.heap.user_extent(o[p + k])[0] for d, o, k in zip(dumps, objs, shifts)]
        rows.add(f"go:anchor_span:{label}#{p}", vas, PAIRING_ANCHOR_SPAN)


def _pair_anchors(dumps: Sequence[_Dump], rows: _Rows) -> Dict[str, Any]:
    tuples = _label_tuples(dumps, rows)
    spans = _pair_anchor_spans(dumps, rows, tuples)
    for slots in tuples:  # labels no span pairing absorbed stay single-slot rows
        if all(s.va not in claimed for s, claimed in zip(slots, rows.claimed)):
            rows.add(f"go:anchor:{_digest((slots[0].anchor or '').encode())}:s{slots[0].size}",
                     [s.va for s in slots], PAIRING_ANCHOR)
    return {"label_pairs": len(tuples), "anchor_spans": spans}


def _fallback_blocks(dumps: Sequence[_Dump], rows: _Rows) -> List[List[GoSlotBlock]]:
    out = []
    for d, dump in enumerate(dumps):
        out.append([slot.block(f"go:sc{int(slot.obj.span.spanclass)}:s{slot.size}")
                    for va, slot in sorted(dump.slots.items())
                    if va not in rows.claimed[d]])
    return out


def goheap_consensus_estimate(first_dump_blocks: Sequence[Any], num_dumps: int) -> Any:
    """Peak memory of a build, extrapolated from its first scanned dump."""
    return block_consensus_estimate(first_dump_blocks, num_dumps,
                                    f"Go heap slot consensus ({num_dumps} dumps)")


def build_goheap_consensus(
    dump_paths: Sequence[str],
    *,
    key_material: Optional[Dict[str, Any]] = None,
    shift_window: Optional[int] = None,
    on_dump_scanned: Optional[Callable[[int, int, Sequence[Any]], None]] = None,
) -> GoHeapConsensus:
    """Open the dumps, read their Go heap slots, pair them, build the consensus.

    A LOCKED source is refused with
    :class:`~memdiver.core.service_errors.EncryptedDumpLockedError` before any
    slot is read. ``on_dump_scanned(done, total, slots)`` runs after each dump
    (progress, cancellation, the memory gate). A dump without a validated Go
    heap contributes nothing; its scan says so (``go_heap`` false), no pairing
    runs and the caller decides whether to refuse. ``shift_window`` bounds the
    span pairing's slot-shift search (``None``: its default).
    """
    paths = [str(p) for p in dump_paths]
    with open_unlocked_sources(paths, key_material) as sources:
        dumps, per_ranges = scan_each(
            sources, _Dump, lambda dump: list(dump.slots.values()),
            with_pointer_ranges=True, on_dump_scanned=on_dump_scanned)
        scans = [d.scan for d in dumps]
        if not all(s.go_heap for s in scans):
            return GoHeapConsensus(per_dump_scans=scans, dump_paths=paths,
                                   per_dump_chunks=[[] for _ in paths])
        return _assemble(dumps, per_ranges, paths, shift_window)


def _assemble(dumps: Sequence[_Dump], per_ranges: Sequence[PointerRanges],
              paths: Sequence[str], shift_window: Optional[int]) -> GoHeapConsensus:
    rows = _Rows(dumps)
    report: Dict[str, Any] = {"span_pairing": _pair_spans(dumps, rows, shift_window)}
    report["anchor_pairing"] = _pair_anchors(dumps, rows)
    fallback = _fallback_blocks(dumps, rows)
    consensus = GoHeapConsensus(per_dump_scans=[d.scan for d in dumps],
                                dump_paths=list(paths))
    rows.finish(consensus)
    signatures = list(rows.rows)
    if any(fallback):
        aligned = align_and_assemble(
            fallback, per_ranges, list(paths), method=ALIGNMENT_GOHEAP_SLOT, log=logger,
            row_factory=_block_row, content_alignment=True)
        signatures += aligned.rows
        consensus.content, consensus.ambiguous = aligned.content, aligned.ambiguous
        consensus.missing, consensus.empty = aligned.missing, aligned.empty
        consensus.block_variance = np.asarray(aligned.vector.variance, dtype=np.float32)
    consensus.signatures = signatures
    consensus.per_dump_chunks = [paired + rest for paired, rest in zip(rows.blocks, fallback)]
    by_pairing = Counter(r.pairing for r in signatures)
    report.update(rows={p: by_pairing.get(p, 0) for p in PAIRINGS},
                  skipped=dict(sorted((k, v) for k, v in rows.counts.items()
                                      if not k.endswith("_rows"))))
    consensus.report = report
    logger.info("Go heap slot consensus: %s across %d dumps", report["rows"], len(paths))
    return consensus


# --------------------------------------------------------------------------
# The reduce over the reference's kept slots
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class KeptSlice:
    """A reduce region inside one kept slot, ready for the offset translation.

    ``verdict`` is a :class:`~memdiver.engine.heap_block_verdicts.ChunkVerdict`
    whose chunk holds only the region's bytes (``user_va`` = the region's VA),
    so :func:`memdiver.app.heap_block_reduce.translate_regions` verifies it.
    """

    verdict: Any
    score: float
    tier: int
    pairing: str
    slot_va: int
    slot_state: str
    reachable: Optional[bool]
    type_name: Optional[str]


def _kept_variance(consensus: GoHeapConsensus, rows: Dict[str, GoSlotRow],
                   verdict: Any) -> np.ndarray:
    row = rows.get(verdict.row_key) if verdict.row_key else None
    if row is None:
        return np.full(verdict.length, UNPAIRED_VARIANCE, dtype=np.float32)
    return consensus.row_variance(row)[:verdict.length]


def _lay_out(consensus: GoHeapConsensus, kept: Sequence[Any]
             ) -> Tuple[bytes, np.ndarray, List[int]]:
    rows = {r.sig: r for r in consensus.signatures}
    starts, off = [], _SLAB_SEPARATOR
    for v in kept:
        starts.append(off)
        off += -(-v.length // _SLAB_ALIGN) * _SLAB_ALIGN + _SLAB_SEPARATOR
    ref = bytearray(off)
    var = np.zeros(off, dtype=np.float32)
    for v, start in zip(kept, starts):
        ref[start:start + v.length] = v.chunk.data
        var[start:start + v.length] = _kept_variance(consensus, rows, v)
    return bytes(ref), var, starts


def _row_pairing(rows: Dict[str, GoSlotRow], verdict: Any) -> str:
    row = rows.get(verdict.row_key) if verdict.row_key else None
    return row.pairing if row is not None else PAIRING_BLOCK


def _slice(verdict: Any, lo: int, hi: int, score: float, rows: Dict[str, GoSlotRow],
           verdict_type: Callable[..., Any]) -> KeptSlice:
    """Bytes ``[lo, hi)`` of a kept slot as a slice with its own verdict."""
    chunk = verdict.chunk
    piece = GoSlotBlock(chunk.sig, chunk.user_va + lo, chunk.data[lo:hi], chunk.state,
                        chunk.spanclass, chunk.reachable, chunk.type_name)
    return KeptSlice(verdict_type(piece, verdict.verdict, verdict.row_key,
                                  verdict.mean_variance),
                     score, chunk.tier, _row_pairing(rows, verdict), chunk.user_va,
                     chunk.state, chunk.reachable, chunk.type_name)


def reduce_kept_slots(consensus: GoHeapConsensus, verdicts: Sequence[Any],
                      num_dumps: int) -> Tuple[List[KeptSlice], Dict[str, Any]]:
    """The reduce gates over the reference's kept slots, as ranked slices.

    The kept slots are laid end to end (16-aligned, 64 zero bytes between),
    each byte carrying its row's per-byte variance across the dumps (an
    unpaired dynamic candidate: :data:`UNPAIRED_VARIANCE`), and run through
    :func:`~memdiver.engine.candidate_pipeline.reduce_search_space` at its
    defaults (N-scaled floor, rank order, no heap policy: every byte here is
    already a slot's user byte). Each region maps back into its slot.

    Returned in rank order: by tier (a live slot a global reaches, another
    live slot, a freed slot), then the reduce's score, then the slot address.
    Reachability only ORDERS the slices; none is dropped for it. The second
    value is the reduce's stage counts and floor.
    """
    from memdiver.engine.candidate_pipeline import ORDER_RANK, reduce_search_space
    from memdiver.engine.heap_block_verdicts import ChunkVerdict

    kept = sorted((v for v in verdicts if v.kept), key=lambda v: v.va)
    if not kept:
        return [], {"slots": 0}
    ref, var, starts = _lay_out(consensus, kept)
    result = reduce_search_space(var, ref, num_dumps, order=ORDER_RANK, heap_policy="off")
    rows = {r.sig: r for r in consensus.signatures}
    out: List[KeptSlice] = []
    for region in result.regions:
        end = region.offset + region.length
        # A region may start in the zero separator before a slot: clip it to
        # every slot it overlaps.
        first = max(0, bisect.bisect_right(starts, region.offset) - 1)
        for i in range(first, bisect.bisect_left(starts, end)):
            v, start = kept[i], starts[i]
            lo, hi = max(region.offset, start) - start, min(end, start + v.length) - start
            if hi > lo:
                out.append(_slice(v, lo, hi, float(region.score), rows, ChunkVerdict))
    out.sort(key=lambda s: (s.tier, -s.score, s.verdict.va))
    stats = {"slots": len(kept), "slot_bytes": sum(v.length for v in kept),
             "floor": result.thresholds.get("min_variance"),
             "stages": result.stages.to_dict()}
    return out, stats

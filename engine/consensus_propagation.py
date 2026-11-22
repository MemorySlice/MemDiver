"""Pointer-propagated object rows appended to a VA / module-relative consensus.

The positional consensus (:mod:`memdiver.engine.consensus_va`) only compares
bytes that sit at the same key in every member. Sibling processes hold their
session objects at DIFFERENT heap addresses, so those bytes are either missing
from the slab or -- under ``heap:+offset`` keying -- compared against an
unrelated object of the other allocation-order family.

:func:`propagate_into` closes that gap after the positional build:

1. every member becomes a :class:`~memdiver.engine.pointer_alignment.Member`
   (memory + allocator + VMAs);
2. roots are the writable module / ``.bss`` slots
   (:func:`~memdiver.engine.pointer_alignment.module_slot_runs`) plus every
   positional row that lies in private anonymous / heap memory;
3. :func:`~memdiver.engine.pointer_alignment.propagate` pairs the objects those
   slots reach in lockstep; a target tuple the positional slab already pairs
   (same slab offset in every member) is skipped;
4. on Go members, :func:`~memdiver.engine.go_span_pairing.pair_go_spans`
   adds a second pairing source: every object slot (free ones included) of
   the spans whose signature is unique in every member;
5. **object-level correspondence beats positional correspondence for the
   same bytes** (:func:`give_objects_precedence`): every VA a paired object
   covers in ANY member leaves the VA-identity keyed (``va:`` / ``anon:va:``)
   positional slab in EVERY member, and the slab is rebuilt without it -- so
   one VA cannot be aligned two ways (the object row pairing member A's key
   with member B's key, a positional row pairing A's key with whatever B
   holds at the same address). A build whose objects overlap no such byte is
   not rebuilt and stays byte-identical;
6. the in-use objects, then the freed / cached copies (compared, never
   followed), then the Go span slots are appended as layout rows after the
   positional slab
   (:func:`~memdiver.engine.object_consensus.append_object_rows`).

Each appended row is described by a :class:`PropagatedRow` on
``cm.object_rows``, which the candidate ranking uses to tell a reader HOW a
region's bytes were paired (:class:`ObjectRowIndex`).
"""

from __future__ import annotations

import bisect
from dataclasses import dataclass, field, replace
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from memdiver.core.service_errors import CapabilityError, ErrorCategory

__all__ = [
    "DEFAULT_PROPAGATION_DEPTH", "DEFAULT_DROP_HEAP_KEYS",
    "PROPAGATION_UNAVAILABLE", "PropagatedRow", "require_propagation_regime",
    "propagation_refusal",
    "ObjectPairing", "pair_objects", "give_objects_precedence", "append_pairing",
    "propagate_into", "ObjectRowIndex",
]

#: Depth 5 also pairs the OpenSSL-context copies of OpenSSH's enc keys
#: (v2b: 1,736 pairs, 0.33 s); depth 4 reaches only the primary copies.
DEFAULT_PROPAGATION_DEPTH = 5
#: Whether ``propagate=True`` drops ``heap:+offset`` keys from the positional
#: slab by default. Measured on v2b OpenSSH (module_relative, 4 sessions, see
#: ``tests/test_consensus_propagation_corpus.py``): dropping them puts every
#: key kind in the top 10; keeping them leaves the cross-family heap pages in
#: the slab, where they mis-pair unrelated objects.
DEFAULT_DROP_HEAP_KEYS = True
#: ``CapabilityError`` code: ``propagate=True`` on sources it cannot run on.
PROPAGATION_UNAVAILABLE = "consensus.propagation_unavailable"


@dataclass(frozen=True)
class PropagatedRow:
    """One appended slab row and how its member objects were paired."""

    slab_offset: int
    length: int
    path: str
    depth: int
    state: str
    extent_source: str
    member_lengths: Tuple[int, ...] = ()

    def describe(self, start: int, end: int) -> Dict[str, Any]:
        """The row as seen by the region ``[start, end)`` that overlaps it."""
        lo, hi = max(start, self.slab_offset), min(end, self.slab_offset + self.length)
        return {"path": self.path, "depth": self.depth, "state": self.state,
                "extent_source": self.extent_source,
                "object_offset": lo - self.slab_offset, "overlap": max(0, hi - lo)}


def require_propagation_regime(method: str, sources: Sequence[Any]) -> None:
    """Raise unless every source lists its VMAs and *method* is a VA regime.

    The listing is checked first: it is what a source LACKS (a native ``.msl``
    under ``auto`` would otherwise be refused for the ``module_offset`` regime
    it was given, which names no fix).
    """
    from memdiver.core.module_relative import alignment_vmas
    from memdiver.core.region_align import (ALIGNMENT_MODULE_RELATIVE,
                                            ALIGNMENT_VIRTUAL_ADDRESS)
    unlisted = [s for s in sources if not alignment_vmas(s)]
    if unlisted:
        raise CapabilityError(
            "propagate=True needs a VMA listing on every dump (a process image "
            "view, an image-extracted .msl or a minidump-imported .msl with a "
            "module list); missing on " + _missing_listings(unlisted),
            category=ErrorCategory.UNSUPPORTED, code=PROPAGATION_UNAVAILABLE)
    if method not in (ALIGNMENT_VIRTUAL_ADDRESS, ALIGNMENT_MODULE_RELATIVE):
        raise CapabilityError(
            f"propagate=True needs the virtual_address or module_relative "
            f"regime, not {method!r}", category=ErrorCategory.UNSUPPORTED,
            code=PROPAGATION_UNAVAILABLE)


def propagation_refusal(sources: Sequence[Any],
                        alignment: str = "auto") -> Optional[CapabilityError]:
    """The refusal a ``propagate=True`` build over *sources* would raise, else ``None``.

    The same two checks the build runs (:func:`~memdiver.engine.consensus.
    choose_alignment`, then :func:`require_propagation_regime`), so a preflight
    cannot drift from the build it predicts.
    """
    from memdiver.engine.consensus import choose_alignment
    try:
        require_propagation_regime(choose_alignment(sources, alignment), sources)
    except CapabilityError as refusal:
        return refusal
    return None


def _missing_listings(sources: Sequence[Any], shown: int = 3) -> str:
    """``"a.msl (why), b.bin (why)"`` for the first *shown* unlisted sources."""
    named = [_why_unlisted(s) for s in sources[:shown]]
    more = len(sources) - shown
    return ", ".join(named) + (f" and {more} more" if more > 0 else "")


def _why_unlisted(source: Any) -> str:
    """One source's name and what its missing VMA listing comes down to."""
    from pathlib import Path
    name = Path(str(getattr(source, "path", "") or "?")).name
    if getattr(source, "format_name", "") != "msl":
        return f"{name} (no process image view)"
    from memdiver.msl.source_format import reader_is_minidump_import
    reader = source.get_reader()
    if reader_is_minidump_import(reader):
        return (f"{name} (minidump .msl without a module list: re-import the "
                f"minidump so its ModuleListStream is captured)")
    if not reader.file_header.imported:
        return f"{name} (native .msl: it aligns by module+offset, not by VA)"
    return f"{name} (imported .msl without a VAS map or module list)"


# -- roots and the already-aligned guard ------------------------------------------


def _root_runs(cm: Any, members: Sequence[Any]) -> List[Any]:
    """Module slots, then positional rows in every member's private memory."""
    from memdiver.engine.pointer_alignment import SlotRun, module_slot_runs
    rows = [SlotRun(tuple(int(v) for v in vas), int(length))
            for _slab, length, vas in (cm.msl_layout or [])
            if all(m.private.end_of(int(va)) is not None for m, va in zip(members, vas))]
    return module_slot_runs(members) + rows


def _aligned_predicate(cm: Any):
    """``targets -> bool``: does the positional slab pair this tuple already?"""
    def already_aligned(targets: Tuple[int, ...]) -> bool:
        for _w, _n, slab, row in cm._walk_va_window(0, targets[0], 1):
            row_slab, _length, vas = cm.msl_layout[row]
            delta = slab - int(row_slab)
            return all(int(vas[i]) + delta == t for i, t in enumerate(targets))
        return False
    return already_aligned


# -- emitting rows ----------------------------------------------------------------


def _emit_order(result: Any) -> List[Any]:
    """In-use objects, then stale copies; each stably by (depth, path, VAs)."""
    def key(obj):
        return (obj.depth, obj.path, obj.member_vas)
    return sorted(result.objects, key=key) + sorted(result.stale_copies, key=key)


def _readable_pairs(objects: Sequence[Any], members: Sequence[Any]):
    """``(object, AlignedSlice)`` for every object all members can read."""
    from memdiver.engine.pointer_alignment import paired_slices
    for obj in objects:
        for slc in paired_slices([obj], members):
            yield obj, slc


def _append_rows(cm: Any, objects: Sequence[Any],
                 members: Sequence[Any]) -> List[PropagatedRow]:
    from memdiver.engine.object_consensus import append_object_rows
    pairs = list(_readable_pairs(objects, members))
    segments = append_object_rows(cm, [slc for _obj, slc in pairs])
    return [PropagatedRow(seg.slab_offset, seg.length, obj.path, obj.depth,
                          obj.state, obj.extent_source, obj.member_lengths)
            for (obj, _slc), seg in zip(pairs, segments)]


def _row_report(rows: Sequence[PropagatedRow], slab_start: int,
                drop_heap_keys: bool) -> Dict[str, Any]:
    stale = [r for r in rows if r.state != "in_use"]
    return {"rows": len(rows), "row_bytes": sum(r.length for r in rows),
            "stale_rows": len(stale), "slab_start": slab_start,
            "heap_keys_dropped": drop_heap_keys}


def _span_report(report: Dict[str, Any]) -> Dict[str, Any]:
    """``{"go_spans": ...}`` when Go span pairing ran, else nothing (the
    report of a non-Go build keeps its keys)."""
    return {"go_spans": report} if report.get("enabled") else {}


@dataclass
class ObjectPairing:
    """The paired objects of a build, in emission order, before they become rows."""

    members: List[Any]
    objects: List[Any]
    report: Dict[str, Any] = field(default_factory=dict)

    def footprint(self) -> Any:
        """:class:`~memdiver.core.va_ranges.VaRangeSet` of every member extent."""
        from memdiver.core.va_ranges import VaRangeSet
        return VaRangeSet((va, va + obj.length) for obj in self.objects
                          for va in obj.member_vas)


def pair_objects(cm: Any, sources: Sequence[Any], *,
                 max_depth: int = DEFAULT_PROPAGATION_DEPTH,
                 member_factory: Optional[Callable[[Any], Any]] = None,
                 ) -> ObjectPairing:
    """Pointer propagation + Go span pairing over the positional build *cm*.

    *cm* must hold a positional VA / module-relative build of *sources* (open,
    in the same order): its rows are roots, and a tuple it already pairs is
    skipped. *member_factory* turns a source into a ``pointer_alignment.Member``
    (default :func:`~memdiver.engine.pointer_alignment.member_from_source`).
    """
    from memdiver.engine.go_span_pairing import pair_go_spans
    from memdiver.engine.pointer_alignment import member_from_source, propagate
    members = [(member_factory or member_from_source)(s) for s in sources]
    aligned = _aligned_predicate(cm)
    result = propagate(members, _root_runs(cm, members), max_depth=max_depth,
                       already_aligned=aligned)
    spans = pair_go_spans(members, already_aligned=aligned,
                          claimed_by=result.objects + result.stale_copies)
    report = dict(result.report, max_depth=max_depth, **_span_report(spans.report))
    return ObjectPairing(members, _emit_order(result) + spans.objects, report)


def give_objects_precedence(positional_sources: Sequence[Any], pairing: ObjectPairing,
                            rebuild: Callable[[Any], None], *, keying: str,
                            heap_keys: bool) -> Dict[str, Any]:
    """Rebuild the positional slab without the bytes *pairing* explains.

    *rebuild* receives the pairing's footprint (a ``VaRangeSet``) and must
    rebuild the positional slab of *positional_sources* excluding it
    (``build_va_consensus(exclude_va=...)``). It is called only when the
    footprint overlaps a VA-identity keyed positional byte, so a build with
    no overlap is untouched. Returns the ``precedence`` report.
    """
    from memdiver.engine.consensus_va import object_excluded_bytes
    footprint = pairing.footprint()
    excluded = object_excluded_bytes(list(positional_sources), footprint,
                                     keying=keying, heap_keys=heap_keys)
    if any(excluded):
        rebuild(footprint)
    return {"footprint_bytes": footprint.total_bytes, "footprint_ranges": len(footprint),
            "excluded_bytes": excluded, "rebuilt": any(excluded)}


def append_pairing(cm: Any, pairing: ObjectPairing, *,
                   drop_heap_keys: bool = DEFAULT_DROP_HEAP_KEYS,
                   precedence: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Append *pairing*'s objects as rows after *cm*'s slab; return the report.

    Sets ``cm.object_rows`` and ``cm.alignment_report.propagation``; does NOT
    re-classify. *precedence* (:func:`give_objects_precedence`) joins the
    report when given.
    """
    slab_start = int(cm.size)
    rows = _append_rows(cm, pairing.objects, pairing.members)
    report = dict(pairing.report, **_row_report(rows, slab_start, drop_heap_keys))
    if precedence is not None:
        report["precedence"] = precedence
    cm.object_rows = rows
    cm.alignment_report = replace(cm.alignment_report, propagation=report)
    return report


def propagate_into(cm: Any, sources: Sequence[Any], *,
                   max_depth: int = DEFAULT_PROPAGATION_DEPTH,
                   drop_heap_keys: bool = DEFAULT_DROP_HEAP_KEYS,
                   member_factory: Optional[Callable[[Any], Any]] = None,
                   ) -> Dict[str, Any]:
    """Append pointer-propagated object rows to the built *cm*; return the report.

    :func:`pair_objects` then :func:`append_pairing`, WITHOUT the positional
    rebuild (``ConsensusVector.build_from_sources(propagate=True)`` adds
    :func:`give_objects_precedence` in between). Sets ``cm.object_rows`` and
    ``cm.alignment_report.propagation``; does NOT re-classify.
    """
    pairing = pair_objects(cm, sources, max_depth=max_depth, member_factory=member_factory)
    return append_pairing(cm, pairing, drop_heap_keys=drop_heap_keys)


# -- explaining candidate regions ---------------------------------------------------


class ObjectRowIndex:
    """Which propagated rows a candidate region overlaps (bisect by slab offset).

    *rows* must be in ascending ``slab_offset``, as :func:`propagate_into`
    appends them.
    """

    def __init__(self, rows: Sequence[PropagatedRow]) -> None:
        self._rows = list(rows)
        self._starts = [r.slab_offset for r in self._rows]

    def annotate(self, start: int, length: int) -> Optional[List[Dict[str, Any]]]:
        """``describe()`` of every row ``[start, start+length)`` overlaps, or ``None``."""
        end = start + length
        i = max(0, bisect.bisect_right(self._starts, start) - 1)
        hits = []
        while i < len(self._rows) and self._starts[i] < end:
            row = self._rows[i]
            if row.slab_offset + row.length > start:
                hits.append(row.describe(start, end))
            i += 1
        return hits or None

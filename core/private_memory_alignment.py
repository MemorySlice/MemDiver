"""Warn when a VA-keyed alignment drops private memory that does not co-locate.

Independent processes can share module bases (one boot, one ASLR slide per
image) while their heaps and other private allocations land at different
addresses in each process. An alignment keyed by virtual address then keeps
the modules and silently drops every private page that is not captured at the
same key in every dump -- including the heap pages where keys usually live.
``module_relative`` drops the same pages when the input marks no mapping as
heap (it has no ASLR-invariant key for them). The ``.msl`` region-key
alignment (``module_offset``, the positional pipeline's consensus) drops them
too: a private region keys by type, size and ordinal, and separate processes'
heaps rarely agree on all three.

The rule is data-driven: it classifies each dropped byte by the mapping that
holds it and never looks at the OS or format. Private memory is every mapping
that is not a module with a real file path: heaps, anonymous mappings,
stacks, and nameless section mappings (a Windows pagefile-backed
``MEM_MAPPED`` region is per-process like a heap).

It stays silent when every dump's heap was compared: then the heap
co-locates and the remaining loss is the anonymous memory that
``module_relative_unkeyed`` already reports. Otherwise it fires when a dump's
heap lost every captured page, or when the dropped private share of all
captured bytes reaches :data:`PRIVATE_DROP_WARN_FRACTION`.
"""

from __future__ import annotations

import bisect
from dataclasses import dataclass
from typing import Any, Dict, Iterable, Iterator, List, Mapping, Optional, Sequence, Tuple

#: Diagnostic code: private memory was dropped because it does not co-locate.
PRIVATE_MEMORY_NOT_COMPARABLE = "alignment.private_memory_not_comparable"

#: Dropped private bytes, as a share of all captured bytes, that earn a warning.
PRIVATE_DROP_WARN_FRACTION = 0.05

#: ``details.remedy_code`` of the remedy this module attaches itself: outside a
#: pipeline run nothing says which method was or could be used, so it names the
#: heap-block method that pairs Windows heaps and the known-key fallback. A
#: pipeline run replaces it with one chosen from its method record
#: (:mod:`memdiver.app.pipeline.private_memory_remedy`, via :func:`with_remedy`).
REMEDY_HEAP_METHOD = "heap_method"

_REMEDY = ("For Windows .msl dumps the windows_heap method pairs heap blocks across "
           "processes: run the pipeline with method windows_heap. Otherwise use a "
           "known-key route (anchor or keylog) for keys stored on the heap.")


@dataclass(frozen=True)
class _PrivateMappings:
    """One dump's private (non-module) mappings, sorted by start, for lookups."""

    starts: List[int]
    ends: List[int]
    is_heap: List[bool]

    @classmethod
    def from_vmas(cls, vmas: Sequence[Any]) -> "_PrivateMappings":
        """Every mapping that is not a module with a real file path."""
        private = sorted((v.start, v.end, v.is_heap) for v in vmas if not v.is_module)
        return cls([p[0] for p in private], [p[1] for p in private],
                   [p[2] for p in private])

    def overlaps(self, start: int, end: int) -> Iterable[Tuple[int, int]]:
        """``(mapping_index, bytes)`` of every mapping ``[start, end)`` overlaps."""
        i = max(bisect.bisect_right(self.starts, start) - 1, 0)
        while i < len(self.starts) and self.starts[i] < end:
            overlap = min(end, self.ends[i]) - max(start, self.starts[i])
            if overlap > 0:
                yield i, overlap
            i += 1


@dataclass(frozen=True)
class _DumpPrivateLoss:
    """Private bytes alignment dropped from one dump, and what became of its heap."""

    dropped_bytes: int
    heap_captured: int
    heap_compared: int

    @property
    def heap_fully_dropped(self) -> bool:
        """The dump had captured heap bytes and none of them was compared."""
        return bool(self.heap_captured) and not self.heap_compared


def private_memory_diagnostic(
    sources: Sequence[Any], indexes: Sequence[Any], slices: Sequence[Any],
    captured_bytes: Sequence[int], *, alignment: str, heap_keys: bool = True,
) -> Optional[Any]:
    """WARNING ``Diagnostic`` when non-co-located private memory was dropped.

    :param sources: The open dump sources, in alignment order.
    :param indexes: Their :class:`~memdiver.core.region_align.VaPageIndex`.
    :param slices: The :func:`~memdiver.core.region_align.align_dumps` result.
    :param captured_bytes: Per dump, the bytes offered to the alignment
        (``AlignmentCoverage.bytes_available``).
    :param alignment: The VA-keyed alignment method that was used.
    :param heap_keys: ``False`` when heaps were deliberately left to object
        pairing; heap pages then count as compared, never as dropped.
    :returns: ``None`` when a source has no mapping listing to classify by,
        when every heap co-locates, or when the loss stays under the threshold.
    """
    kept = {s.key for s in slices}
    return _diagnose(sources, [_va_index_spans(index, kept) for index in indexes],
                     captured_bytes, alignment=alignment, heap_keys=heap_keys)


def region_map_private_memory_diagnostic(
    sources: Sequence[Any], region_maps: Sequence[Any], aligned_pages: Iterable[Any],
    captured_bytes: Sequence[int], *, alignment: str,
) -> Optional[Any]:
    """The same WARNING for an alignment by region key and page offset.

    For :func:`~memdiver.core.region_align.build_dump_region_map` maps, whose
    regions hold many pages and may be kept only in part (the
    ``MslIncrementalBuilder`` layout pass behind the positional pipeline).

    :param region_maps: One ``DumpRegionMap`` per source, in alignment order.
    :param aligned_pages: The kept pages: anything with ``key`` and
        ``page_offset`` (``AlignedSlice`` or the builder's layout entries).
    :param captured_bytes: Per dump, the bytes offered to the alignment.
    :param alignment: The alignment method that was used.
    """
    kept = {(page.key, page.page_offset) for page in aligned_pages}
    return _diagnose(sources, [_region_map_spans(rmap, kept) for rmap in region_maps],
                     captured_bytes, alignment=alignment, heap_keys=True)


_Span = Tuple[int, int, bool]


def _diagnose(sources: Sequence[Any], spans_per_dump: Sequence[Iterable[_Span]],
              captured_bytes: Sequence[int], *, alignment: str,
              heap_keys: bool) -> Optional[Any]:
    """Classify every dump's ``(start, end, kept)`` spans; warn when it is earned."""
    from memdiver.core.module_relative import alignment_vmas
    listings = [alignment_vmas(s) for s in sources]
    if not listings or not all(listings):
        return None
    losses = [_dump_private_loss(_PrivateMappings.from_vmas(vmas), spans,
                                 heap_keys=heap_keys)
              for vmas, spans in zip(listings, spans_per_dump)]  # type: ignore[arg-type]
    dropped, captured = sum(x.dropped_bytes for x in losses), sum(captured_bytes)
    fraction = dropped / captured if captured else 0.0
    if not _warrants_warning(losses, fraction):
        return None
    return _diagnostic(losses, dropped, captured, fraction, alignment)


def _warrants_warning(losses: Sequence[_DumpPrivateLoss], fraction: float) -> bool:
    """Silent when every heap co-locates; else a lost heap or a material drop."""
    if all(x.heap_compared for x in losses):
        return False
    return (any(x.heap_fully_dropped for x in losses)
            or fraction >= PRIVATE_DROP_WARN_FRACTION)


def _va_index_spans(index: Any, kept: set) -> Iterator[_Span]:
    """A ``VaPageIndex``'s pages (one per key) and its unkeyed runs (never kept)."""
    for key, r in index.region_map.regions.items():
        yield r.source_base_addr, r.source_base_addr + r.page_size, key in kept
    for start, end in index.unkeyed_runs:
        yield start, end, False


def _region_map_spans(region_map: Any, kept: set) -> Iterator[_Span]:
    """Every captured page of a region-keyed map, kept when ``(key, offset)`` was."""
    for key, r in region_map.regions.items():
        for page_off in r.captured_pages:
            start = r.source_base_addr + page_off
            yield start, start + r.page_size, (key, page_off) in kept


def _dump_private_loss(mappings: _PrivateMappings, spans: Iterable[_Span], *,
                       heap_keys: bool) -> _DumpPrivateLoss:
    """Count one dump's dropped private bytes and its captured/compared heap."""
    dropped = heap_captured = heap_compared = 0
    for start, end, was_kept in spans:
        for i, n in mappings.overlaps(start, end):
            heap = mappings.is_heap[i]
            compared = was_kept or (heap and not heap_keys)  # object-paired heap
            dropped += 0 if compared else n
            heap_captured += n if heap else 0
            heap_compared += n if heap and compared else 0
    return _DumpPrivateLoss(dropped, heap_captured, heap_compared)


def _diagnostic(losses: Sequence[_DumpPrivateLoss], dropped: int, captured: int,
                fraction: float, alignment: str) -> Any:
    from memdiver.core.service_result import Diagnostic, Severity
    return Diagnostic(
        code=PRIVATE_MEMORY_NOT_COMPARABLE,
        message=(f"Heap and private memory from separate processes is not at the "
                 f"same addresses, so it can't be compared: {fraction:.1%} of "
                 f"captured bytes were dropped. Keys stored on the heap will not "
                 f"be found by the differential search. {_REMEDY}"),
        severity=Severity.WARNING,
        details={
            "dropped_bytes": dropped,
            "captured_bytes": captured,
            "dropped_fraction": round(fraction, 4),
            "n_dumps": len(losses),
            "alignment": alignment,
            "dropped_bytes_per_dump": [x.dropped_bytes for x in losses],
            "heap_fully_dropped_dumps": [i for i, x in enumerate(losses)
                                         if x.heap_fully_dropped],
            "remedy": _REMEDY,
            "remedy_code": REMEDY_HEAP_METHOD,
            "remedy_params": {},
        },
    )


def with_remedy(diagnostic: Mapping[str, Any], code: str, remedy: str,
                params: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    """*diagnostic* (a ``Diagnostic.to_dict``) with *remedy* in place of its own.

    The message always ends with ``details.remedy`` (:func:`_diagnostic`), so
    that suffix is swapped; ``remedy_code`` / ``remedy_params`` let a surface
    render the remedy in its own words.
    """
    details = dict(diagnostic.get("details") or {})
    message = str(diagnostic.get("message") or "")
    previous = str(details.get("remedy") or "")
    if previous and message.endswith(previous):
        message = message[:-len(previous)].rstrip()
    details.update(remedy=remedy, remedy_code=code, remedy_params=dict(params or {}))
    return {**diagnostic, "message": f"{message} {remedy}", "details": details}

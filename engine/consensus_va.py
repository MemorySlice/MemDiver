"""Compare captured pages from sources that expose virtual addresses.

Use absolute virtual addresses or module-relative keys to match pages
across the input sources. A page participates only if every source
has the matching captured page. A matching address establishes a
coordinate for comparison. It does not establish object identity.
"""

from __future__ import annotations

import logging
from dataclasses import replace
from typing import Any, FrozenSet, List, NamedTuple, Optional, Tuple

import numpy as np

from memdiver.core.region_align import (
    ALIGNMENT_MODULE_RELATIVE,
    ALIGNMENT_VIRTUAL_ADDRESS,
    VA_INDEX_BYTES_PER_PAGE,
    AlignedLayout,
    AlignmentCoverage,
    align_dumps,
    alignment_index_bytes,
    build_va_page_index,
    read_va_slab,  # noqa: F401  (re-exported for callers of the old eager path)
    stream_aligned_variance,
)
from memdiver.core.variance import CHUNK_BYTES, compute_variance  # noqa: F401

logger = logging.getLogger("memdiver.engine.consensus_va")


class VaConsensusResult(NamedTuple):
    """Hold variance, reference bytes, layout, and coverage for an aligned build.

    Each layout row gives the aligned start, byte length, and one virtual
    address per source.
    """

    variance: np.ndarray
    total_bytes: int
    reference_bytes: bytes
    layout: List[Tuple[int, int, List[int]]]
    coverage: AlignmentCoverage


def supports_va_alignment(source: Any) -> bool:
    """Check the source's declaration of virtual-address alignment support."""
    return bool(getattr(source, "supports_va_alignment", False))


def _anon_va_starts(sources: List, keying: str) -> FrozenSet[int]:
    """Anonymous start VAs common to every member (``module_relative`` only)."""
    if keying != ALIGNMENT_MODULE_RELATIVE:
        return frozenset()
    from memdiver.core.module_relative import va_identical_anon_starts_of
    return va_identical_anon_starts_of(sources)


def _page_indexes(sources: List, region_filter=None, *, keying: str,
                  heap_keys: bool, exclude_va: Optional[Any] = None) -> List[Any]:
    """Build one page index per source, applying the selected key and exclusion rules."""
    anon_starts = _anon_va_starts(sources, keying)
    return [build_va_page_index(i, src, region_filter=region_filter,
                                keying=keying, anon_va_starts=anon_starts,
                                heap_keys=heap_keys, exclude_va=exclude_va)
            for i, src in enumerate(sources)]


def object_excluded_bytes(sources: List, exclude_va: Any, *,
                          keying: str = ALIGNMENT_VIRTUAL_ADDRESS,
                          heap_keys: bool = True) -> List[int]:
    """Count bytes the virtual-address exclusion removes from each source.

    Build page indexes without reading their bytes.
    """
    if not exclude_va:
        return [0] * len(sources)
    return [ix.object_excluded_bytes for ix in
            _page_indexes(sources, keying=keying, heap_keys=heap_keys,
                          exclude_va=exclude_va)]


def _with_private_memory_note(coverage: AlignmentCoverage, sources: List,
                              indexes: List[Any], slices: List[Any], *,
                              keying: str, heap_keys: bool) -> AlignmentCoverage:
    """*coverage* plus the private-memory warning when this alignment earns it."""
    from memdiver.core.private_memory_alignment import private_memory_diagnostic
    note = private_memory_diagnostic(sources, indexes, slices,
                                     coverage.bytes_available, alignment=keying,
                                     heap_keys=heap_keys)
    if note is None:
        return coverage
    return replace(coverage, diagnostics=coverage.diagnostics + (note,))


def build_va_consensus(
    sources: List, region_filter=None, *,
    force: bool = False, budget=None, chunk_positions: Optional[int] = None,
    keying: str = ALIGNMENT_VIRTUAL_ADDRESS, heap_keys: bool = True,
    exclude_va: Optional[Any] = None,
) -> VaConsensusResult:
    """Compare captured pages across open sources with virtual-address maps.

    Set *keying* to absolute virtual addresses or module-relative offsets.
    Each layout row records the original address in each source.
    A common page participates only when every source captured it.
    If there are no common pages, return an empty result with coverage.

    Pass *region_filter* to the page indexer. Sources with stored
    region classification apply the filter there. Set *heap_keys* to
    false to omit module-relative heap keys. *exclude_va* can remove
    virtual-address ranges already represented by an object pairing.

    The builder streams aligned slabs and checks their estimated peak
    memory against *budget*. Set *force* to proceed above that limit.
    *chunk_positions* sets the requested slab width.
    """
    indexes = _page_indexes(sources, region_filter, keying=keying,
                            heap_keys=heap_keys, exclude_va=exclude_va)
    region_maps = [ix.region_map for ix in indexes]
    slices = align_dumps(region_maps)
    by_va = keying == ALIGNMENT_VIRTUAL_ADDRESS
    coverage = AlignmentCoverage.from_alignment(
        region_maps, slices,
        unkeyed_bytes=() if by_va else [ix.unkeyed_bytes for ix in indexes],
        anon_va_keyed_bytes=() if by_va
        else [ix.anon_va_keyed_bytes for ix in indexes])
    coverage = _with_private_memory_note(coverage, sources, indexes, slices,
                                         keying=keying, heap_keys=heap_keys)

    if not slices:
        logger.warning(
            "No %s-aligned pages across %d dumps — no page has the same key "
            "in every dump", keying, len(sources),
        )
        return VaConsensusResult(np.array([], dtype=np.float32), 0, b"", [], coverage)

    layout = AlignedLayout.from_slices(slices)
    total_bytes = coverage.bytes_compared
    variance, reference = stream_aligned_variance(
        region_maps, layout, force=force, budget=budget,
        chunk_positions=chunk_positions, legacy_chunk=CHUNK_BYTES,
        index_bytes=alignment_index_bytes(
            region_maps, len(slices), per_page=VA_INDEX_BYTES_PER_PAGE),
        operation=f"virtual-address consensus build ({len(sources)} dumps)",
    )
    va_layout = layout.va_layout(slices)

    logger.info(
        "VA consensus (%s): %d bytes across %d aligned pages (%d dumps)",
        keying, total_bytes, len(slices), len(sources),
    )
    return VaConsensusResult(variance, total_bytes, reference, va_layout, coverage)

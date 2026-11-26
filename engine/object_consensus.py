"""Build consensus over paired byte ranges across captures.

Each aligned slice contributes one slab range and a layout row with
the address in each capture. The slab stores the first capture's bytes
as the reference and per-byte variance across all member captures.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional, Sequence, Tuple

import numpy as np

from memdiver.core.region_align import AlignedSlice
from memdiver.core.variance import VarianceThresholds, classify_variance
from memdiver.engine.consensus import AlignmentReport, ConsensusVector

__all__ = ["ObjectSegment", "slab_length", "build_object_vector", "append_object_rows"]

#: One ``msl_layout`` row: ``(slab_offset, length, [va per dump])``.
LayoutRow = Tuple[int, int, List[int]]


@dataclass(frozen=True)
class ObjectSegment:
    """Where one paired object landed in the slab, plus its mean variance."""

    key: str
    slab_offset: int
    length: int
    member_vas: Tuple[int, ...]
    mean_variance: float


def slab_length(slices: Sequence[AlignedSlice]) -> int:
    """Total slab bytes the *slices* occupy when laid end to end."""
    return sum(s.page_size for s in slices)


def _segment_variance(data: Sequence[bytes]) -> np.ndarray:
    """Per-byte variance of one paired object across the dumps."""
    mat = np.stack([np.frombuffer(d, dtype=np.uint8) for d in data]).astype(np.float32)
    return np.var(mat, axis=0)


def _lay_out(
    slices: Sequence[AlignedSlice], base: int = 0,
) -> Tuple[np.ndarray, bytes, List[LayoutRow], List[ObjectSegment]]:
    """Compute slab variance, reference bytes, layout rows, and segment summaries.

    Start layout and segment offsets at *base*. The returned arrays
    contain only the supplied slices.
    """
    total = slab_length(slices)
    variance = np.zeros(total, dtype=np.float32)
    reference = bytearray(total)
    layout: List[LayoutRow] = []
    segments: List[ObjectSegment] = []
    off = 0
    for s in slices:
        seg_var = _segment_variance(s.data)
        variance[off:off + s.page_size] = seg_var
        reference[off:off + s.page_size] = s.data[0]
        layout.append((base + off, s.page_size, [int(v) for v in s.source_vaddrs]))
        segments.append(ObjectSegment(
            key=s.key, slab_offset=base + off, length=s.page_size,
            member_vas=tuple(int(v) for v in s.source_vaddrs),
            mean_variance=float(seg_var.mean()) if s.page_size else 0.0))
        off += s.page_size
    return variance, bytes(reference), layout, segments


def build_object_vector(
    slices: Sequence[AlignedSlice],
    dump_paths: Sequence[str],
    thresholds: Optional[VarianceThresholds],
    alignment_report: Optional[AlignmentReport] = None,
) -> Tuple[ConsensusVector, List[ObjectSegment]]:
    """Build the synthetic :class:`ConsensusVector` of the paired *slices*.

    Slices are laid out in the order given; a caller that needs stable slab
    offsets must sort them first. ``alignment_report`` is attached as is (the
    vector's default empty report when omitted).
    """
    variance, reference, layout, segments = _lay_out(slices)
    cm = ConsensusVector(thresholds=thresholds)
    cm.num_dumps = len(dump_paths)
    cm.size = len(reference)
    cm.variance = variance
    cm.reference_bytes = reference
    cm.classifications = classify_variance(variance, thresholds)
    cm.msl_layout = layout
    cm.dump_paths = [str(p) for p in dump_paths]
    cm.region_filter = None
    cm.heap = None
    if alignment_report is not None:
        cm.alignment_report = alignment_report
    return cm, segments


def append_object_rows(cm: ConsensusVector,
                       slices: Sequence[AlignedSlice]) -> List[ObjectSegment]:
    """Add paired slices to the end of the slab in input order.

    Update variance, reference bytes, size, and layout while keeping
    existing offsets. Clear the cached coordinate indexes. The caller
    must recompute classifications.
    """
    base = int(cm.size)
    variance, reference, layout, segments = _lay_out(slices, base)
    cm.variance = np.concatenate([np.asarray(cm.variance, dtype=np.float32)[:base],
                                  variance])
    cm.reference_bytes = bytes(cm.reference_bytes[:base]) + reference
    cm.msl_layout = list(cm.msl_layout or []) + layout
    cm.size = base + len(reference)
    cm._va_index_cache = {}
    cm._va_starts_cache = {}
    cm._slab_starts_cache = None
    return segments

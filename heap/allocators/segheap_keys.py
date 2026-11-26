"""Symbol-free derivation of the segment heap's process-global keys.

**HeapKey** (``RtlpHpHeapGlobals.HeapKey``) -- every page segment stores
``Signature = segment ^ &SegContext ^ HeapKey`` (26200 user mode, verified on
50/50 segments) or, per the kernel / older-build reading, additionally XORed
with :data:`LEGACY_PAGE_SEGMENT_CONSTANT`. Both variants give the same
candidate on every segment, so consistency cannot pick one: the variant under
which the VS chunk headers decode wins (:func:`derive_heap_key`). The candidate
must be identical over every page segment of every segment heap of the
process; differing candidates, or neither / both variants decoding, refuse the
key.

**LfhKey** (low 32 bits of ``RtlpHpHeapGlobals.LfhKey``) -- solved from the LFH
subsegments' encoded block offsets (:func:`.segheap_lfh.solve_lfh_key`).

Only the derivation *outcome* is reported (variant, segment counts, how many
subsegments agree); the coverage report does not include key values.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional, Sequence

from memdiver.heap.allocators.segheap_backend import PageSegment
from memdiver.heap.allocators.segheap_vs import first_header_decodes
from memdiver.heap.allocators.winheap_common import WinReader

LEGACY_PAGE_SEGMENT_CONSTANT = 0xA2E64EADA2E64EAD
VARIANT_PLAIN = "signature^segment^context"
VARIANT_LEGACY = "signature^segment^context^0xA2E64EADA2E64EAD"

NO_SEGMENTS_REASON = "no page segment to derive the HeapKey from"
INCONSISTENT_REASON = "HeapKey candidates differ across page segments"
NO_VS_REASON = "no VS subsegment to tell the HeapKey variants apart"
UNDECODABLE_REASON = "VS chunk headers decode under neither HeapKey variant"
AMBIGUOUS_REASON = "VS chunk headers decode under both HeapKey variants"


@dataclass(frozen=True)
class HeapKeyResult:
    """Outcome of the HeapKey derivation (``key`` is ``None`` on a refusal)."""

    key: Optional[int]
    variant: Optional[str]
    segments: int
    distinct_candidates: int
    vs_subsegments_tested: int
    refusal: Optional[str] = None

    def summary(self) -> Dict[str, Any]:
        """Report derivation evidence and any refusal without including the key."""
        return {"derived": self.key is not None, "variant": self.variant,
                "page_segments": self.segments,
                "distinct_candidates": self.distinct_candidates,
                "vs_subsegments_tested": self.vs_subsegments_tested,
                "refusal": self.refusal}


def segment_candidates(segments: Iterable[PageSegment]) -> List[int]:
    """``Signature ^ segment ^ &SegContext`` of every page segment."""
    return [s.signature ^ s.va ^ s.context.va for s in segments]


def _variant_decodes(reader: WinReader, vs_subsegments: Sequence[int],
                     key: int) -> Optional[bool]:
    results = [first_header_decodes(reader, sub, key) for sub in vs_subsegments]
    tested = [r for r in results if r is not None]
    if not tested:
        return None
    # The wrong variant leaves 0xA2 in the header's must-be-zero top byte, so
    # a single decoding subsegment is decisive; a corrupt one is flagged by its walk.
    return any(tested)


def derive_heap_key(reader: WinReader, segments: Sequence[PageSegment],
                    vs_subsegments: Sequence[int]) -> HeapKeyResult:
    """Return a heap key when the segments agree and one variant passes VS validation."""
    candidates = segment_candidates(segments)
    distinct = len(set(candidates))
    tested = len(vs_subsegments)
    if not candidates:
        return HeapKeyResult(None, None, 0, 0, tested, NO_SEGMENTS_REASON)
    if distinct != 1:
        return HeapKeyResult(None, None, len(candidates), distinct, tested,
                             INCONSISTENT_REASON)
    base = candidates[0]
    variants = {VARIANT_PLAIN: base, VARIANT_LEGACY: base ^ LEGACY_PAGE_SEGMENT_CONSTANT}
    verdicts = {name: _variant_decodes(reader, vs_subsegments, key)
                for name, key in variants.items()}
    if all(v is None for v in verdicts.values()):
        return HeapKeyResult(None, None, len(candidates), 1, tested, NO_VS_REASON)
    good = [name for name, ok in verdicts.items() if ok]
    if not good:
        return HeapKeyResult(None, None, len(candidates), 1, tested, UNDECODABLE_REASON)
    if len(good) > 1:
        return HeapKeyResult(None, None, len(candidates), 1, tested, AMBIGUOUS_REASON)
    return HeapKeyResult(variants[good[0]], good[0], len(candidates), 1, tested)


__all__ = [
    "AMBIGUOUS_REASON", "HeapKeyResult", "INCONSISTENT_REASON",
    "LEGACY_PAGE_SEGMENT_CONSTANT", "NO_SEGMENTS_REASON", "NO_VS_REASON",
    "UNDECODABLE_REASON", "VARIANT_LEGACY", "VARIANT_PLAIN", "derive_heap_key",
    "segment_candidates",
]

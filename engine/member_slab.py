"""Every member's bytes in consensus-slab order (for ``entropy_from="all"``).

``ConsensusVector.reference_bytes`` holds the FIRST member's bytes only, so a
candidate ranking that gates on entropy reads member 0 and nothing else: when
the members hold a value at different addresses (heap-offset keying, VA
regime over independently allocated objects) the other members' copy is scored
against member 0's unrelated bytes, and a region's rank depends on which dump
happened to be listed first.

:func:`member_slab_bytes` reads each member at ITS OWN address of every layout
row -- the same per-member VA the overlay and the VA jumps use -- so
:func:`memdiver.engine.candidate_pipeline.reduce_search_space` can gate on the
max and score on the mean of the per-member entropies. N x slab bytes are held; it is an
opt-in for the sibling-sized slabs it was made for.
"""

from __future__ import annotations

from typing import Any, List, Sequence

__all__ = ["read_member_slab", "member_slab_bytes"]


def _read_layout_rows(cm: Any, source: Any, index: int) -> bytes:
    """Member *index*'s bytes of every layout row; unreadable rows stay zero."""
    from memdiver.heap.memory import VaMemory
    memory = VaMemory(source)
    out = bytearray(int(cm.size))
    for slab, length, vas in cm.msl_layout:
        data = memory.read(int(vas[index]), int(length))
        if data is not None:
            out[int(slab):int(slab) + int(length)] = data
    return bytes(out)


def read_member_slab(cm: Any, source: Any, index: int) -> bytes:
    """Member *index*'s bytes in slab order (``len == cm.size``).

    Aligned builds read every ``msl_layout`` row at that member's VA; a flat
    build has no layout, so its member bytes are the flat view's prefix.
    """
    if cm.msl_layout:
        return _read_layout_rows(cm, source, index)
    from memdiver.core.slab_variance import as_slab_reader
    return bytes(as_slab_reader(source).read_prefix(int(cm.size)))


def member_slab_bytes(cm: Any, sources: Sequence[Any]) -> List[bytes]:
    """All members' slab bytes, in source order; member 0 is ``reference_bytes``."""
    rest = [read_member_slab(cm, src, i) for i, src in enumerate(sources) if i]
    return [bytes(cm.reference_bytes)] + rest

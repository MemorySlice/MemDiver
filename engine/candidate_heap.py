"""Apply heap roles during candidate reduction.

Use consensus roles and an optional chunk index in slab coordinates.

``off``
    Ignore heap roles.
``annotate`` (default)
    Add role counts and chunk evidence. Keep candidates and scores.
``mask``
    Mask allocator metadata and adjust region scores by heap role.
``user_data``
    Keep live payload, freed payload, and mixed roles. Drop each other
    role, including bytes outside the heap. Report overlapping chunks
    and freed evidence. Keep scores.
"""

from __future__ import annotations

from typing import Any, Dict, FrozenSet, Optional

import numpy as np

from memdiver.engine.consensus_heap import (
    FREED_STATE_VALUES,
    HeapChunkIndex,
    HeapRoleRuns,
)
from memdiver.heap.model import HeapRole, arena_entry

#: Roles the ``"mask"`` policy removes: bytes the allocator owns, which vary
#: across dumps (pointers, sizes, safe-linked next fields) without ever being
#: key material. ``MIXED`` is deliberately absent — "dumps disagree" is not
#: evidence that a byte is metadata.
METADATA_ROLES: FrozenSet[HeapRole] = frozenset({
    HeapRole.CHUNK_HEADER, HeapRole.FREE_LINK,
    HeapRole.ALLOCATOR_META, HeapRole.TOP,
})

#: Roles the ``"user_data"`` policy keeps. ``FREE_DATA`` is kept on purpose
#: (a freed slot still holds the key it held; it is flagged, not dropped) and
#: so is ``MIXED``: a chunk live in one dump and freed in another reads
#: USER_DATA vs FREE_LINK / FREE_DATA, and "dumps disagree" must not cost a key.
USER_DATA_ROLES: FrozenSet[HeapRole] = frozenset({
    HeapRole.USER_DATA, HeapRole.FREE_DATA, HeapRole.MIXED,
})

_METADATA_NAMES = frozenset(r.name.lower() for r in METADATA_ROLES)
_USER_DATA_NAME = HeapRole.USER_DATA.name.lower()
_FREE_DATA_NAME = HeapRole.FREE_DATA.name.lower()

#: ``CandidateScore.heap`` under ``"mask"``: a region touching allocator
#: metadata is demoted hard, one lying wholly in live user data nudged up.
METADATA_PENALTY = -0.5
USER_DATA_BONUS = 0.1


def metadata_mask(runs: HeapRoleRuns, size: int) -> np.ndarray:
    """Bool mask of length *size*: True on allocator-metadata bytes."""
    return runs.mask(METADATA_ROLES, size)


def user_data_mask(runs: HeapRoleRuns, size: int) -> np.ndarray:
    """Return a mask for live user data, freed user data, and mixed roles."""
    return runs.mask(USER_DATA_ROLES, size)


def _role_counts(runs: HeapRoleRuns, start: int, length: int) -> Dict[str, int]:
    """Bytes per role name inside ``[start, start + length)``, fill included."""
    counts: Dict[str, int] = {}
    covered = 0
    for _lo, n, role, _agree in runs.runs_in(start, length):
        name = role.name.lower()
        counts[name] = counts.get(name, 0) + n
        covered += n
    if covered < length:
        fill = HeapRole(runs.fill).name.lower()
        counts[fill] = counts.get(fill, 0) + length - covered
    return counts


def _agreement(runs: HeapRoleRuns, start: int, length: int) -> Optional[int]:
    """Fewest agreeing dumps over the region's role runs (None: no runs)."""
    agrees = [agree for *_rest, agree in runs.runs_in(start, length)]
    return min(agrees) if agrees else None


def _chunk_dict(chunks: Optional[HeapChunkIndex],
                start: int) -> Optional[Dict[str, Any]]:
    """The anchor chunk holding the region's first byte, or ``None``."""
    hit = chunks.chunk_at(start) if chunks is not None else None
    if hit is None:
        return None
    return {"start": hit["slab_start"], "size": hit["size"],
            "state": hit["state"], "offset_in_chunk": hit["offset_in_chunk"],
            "agree": hit["agree"],
            **arena_entry(hit.get("arena"))}


def region_heap_annotation(runs: HeapRoleRuns,
                           chunks: Optional[HeapChunkIndex],
                           start: int, length: int) -> Dict[str, Any]:
    """Report role counts, chunk evidence, and minimum role agreement.

    Set ``residual`` when the region starts in an anchor chunk marked as
    free, cached, or quarantined.
    """
    chunk = _chunk_dict(chunks, start)
    return {
        "role_counts": _role_counts(runs, start, length),
        "chunk": chunk,
        "residual": bool(chunk and chunk["state"] in FREED_STATE_VALUES),
        "agreement": _agreement(runs, start, length),
    }


def heap_score_adjustment(annotation: Dict[str, Any], length: int) -> float:
    """``CandidateScore.heap`` for one annotated region (``"mask"`` only)."""
    counts = annotation["role_counts"]
    if any(counts.get(name) for name in _METADATA_NAMES):
        return METADATA_PENALTY
    if length > 0 and counts.get(_USER_DATA_NAME, 0) == length:
        return USER_DATA_BONUS
    return 0.0


def user_data_annotation(runs: HeapRoleRuns,
                         chunks: Optional[HeapChunkIndex],
                         start: int, length: int) -> Dict[str, Any]:
    """Add overlapping anchor chunks and freed evidence to the region annotation.

    Set ``freed`` when an overlapping chunk is freed or the region contains
    bytes with the ``free_data`` role.
    """
    annotation = region_heap_annotation(runs, chunks, start, length)
    overlapping = chunks.chunks_in(start, length) if chunks is not None else []
    annotation["chunks"] = overlapping
    annotation["freed"] = bool(
        any(c["freed"] for c in overlapping)
        or annotation["role_counts"].get(_FREE_DATA_NAME, 0))
    return annotation

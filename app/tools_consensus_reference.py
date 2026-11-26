"""List and check reference fields across aligned capture objects."""

import bisect
import hashlib
import json
import threading
from collections import OrderedDict
from contextlib import ExitStack
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from memdiver.app.tools_consensus import (
    _effective_region_filter,
    _navigable_view,
    _shared_key_material,
    _single_cohort,
    _key_material_for,
)
from memdiver.core.service_errors import CapabilityError, ErrorCategory
from memdiver.engine.consensus import ConsensusVector
from memdiver.engine.consensus_reference import (
    ReferenceRow, compare_reference, eligible_rows, empty_reason,
    require_reference_propagation, select_reference,
)
from memdiver.engine.consensus_service import (
    build_consensus, capture_versions, open_consensus_sources,
)
from memdiver.heap.memory import VaMemory

#: Reference indexes kept for the dump_paths surfaces (MCP, web without a
#: consensus_id). Each holds rows and VAs only -- never the slab -- so the bound
#: is on how many selections stay warm, not on memory per entry.
_INDEX_CACHE_SIZE = 8
_index_cache: "OrderedDict[tuple, _ReferenceIndex]" = OrderedDict()
_index_cache_lock = threading.Lock()


@dataclass(frozen=True)
class _ReferenceIndex:
    """Store eligible reference rows, capture identities, and build metadata."""

    dump_paths: tuple[str, ...]
    region_filter: str | None
    capture_versions: Any
    rows: dict[int, ReferenceRow]
    #: ``rows``' slab offsets, ascending: the bisect key a page starts from.
    offsets: tuple[int, ...]
    build_id: str
    reason: dict[str, Any] | None


def _index_of(consensus: ConsensusVector) -> _ReferenceIndex:
    """Build the reference index once for a consensus vector."""
    if consensus.reference_index is None:
        rows = eligible_rows(consensus)
        consensus.reference_index = _ReferenceIndex(
            tuple(consensus.dump_paths), consensus.region_filter,
            consensus.reference_capture_versions, rows, tuple(sorted(rows)),
            _build_id(consensus, rows), empty_reason(consensus, rows),
        )
    return consensus.reference_index


def _key_material_digest(key_material) -> str | None:
    """Hash the key material for use in the index cache key."""
    if not key_material:
        return None
    return hashlib.sha256(repr(sorted(key_material.items())).encode()).hexdigest()


def _reference_build(
    dump_paths=None, *, normalize=False, region_filter=None, key_material_by_path=None,
    force=False, allocator="auto", mixed_ok=False, align_by="auto", frames="all",
    propagate=False,
) -> _ReferenceIndex:
    """Build and cache the reference index for the supplied captures.

    Key the cache by build options, key material digest, and capture
    versions. The cache retains the index without the consensus slab.
    """
    paths = [str(Path(path).expanduser()) for path in dump_paths or []]
    if len(paths) < 2:
        raise CapabilityError("Need at least 2 dumps to build a consensus")
    require_reference_propagation(propagate)
    _single_cohort(paths, mixed_ok)
    region = _effective_region_filter(None, region_filter)
    key_material = _shared_key_material(paths, key_material_by_path)
    key = (tuple(paths), normalize, region, allocator, align_by, frames,
           _key_material_digest(key_material), capture_versions(paths))
    with _index_cache_lock:
        if key in _index_cache:
            _index_cache.move_to_end(key)
            return _index_cache[key]
    index = _index_of(build_consensus(
        paths, normalize=normalize, region_filter=region, key_material=key_material,
        force=force, allocator=allocator, alignment=align_by, frames=frames, propagate=propagate,
    ))
    with _index_cache_lock:
        _index_cache[key] = index
        while len(_index_cache) > _INDEX_CACHE_SIZE:
            _index_cache.popitem(last=False)
    return index


def _resolve_index(consensus, key_material_by_path, build_options) -> _ReferenceIndex:
    if consensus is not None:
        return _index_of(consensus)
    return _reference_build(key_material_by_path=key_material_by_path, **build_options)


def _build_id(consensus: ConsensusVector, rows) -> str:
    payload = [
        [str(Path(path).resolve()) for path in consensus.dump_paths],
        consensus.reference_build_options, consensus.reference_capture_versions,
        [asdict(row) for row in rows.values()],
    ]
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()


def _stale_build() -> CapabilityError:
    return CapabilityError(
        "Consensus build has changed. List reference rows again before checking.",
        category=ErrorCategory.PRECONDITION, status=409, code="consensus.reference_stale_build",
    )


def _require_current_captures(index: _ReferenceIndex) -> None:
    if index.capture_versions != capture_versions(index.dump_paths):
        raise _stale_build()


def _open_members(stack, index: _ReferenceIndex, key_material_by_path):
    sources = []
    for path in index.dump_paths:
        sources.extend(stack.enter_context(open_consensus_sources(
            [path], key_material=_key_material_for(key_material_by_path, path),
            region_filter=index.region_filter,
        )))
    return sources


def _locators(sources):
    return [(str(source.path), _navigable_view(source), VaMemory(source)) for source in sources]


def _jump(member, va):
    path, view, memory = member
    return {"dump_path": path, "view": view, "va": hex(va),
            "offset": memory.va_to_view_offset(va, view)}


def reference_rows_result(
    *, consensus: ConsensusVector | None = None, after: int = -1, limit: int = 100,
    key_material_by_path=None, **build_options,
):
    """List the object rows eligible for a reference check.

    Page by slab offset. Use *after* of -1 to start and the returned
    ``next_after`` to continue. The response includes the build ID and
    the location of each row in the member captures.
    """
    if after < -1 or not 1 <= limit <= 500:
        raise CapabilityError(
            "Use after >= -1 and a row limit between 1 and 500",
            code="consensus.reference_invalid_page",
        )
    index = _resolve_index(consensus, key_material_by_path, build_options)
    _require_current_captures(index)
    start = bisect.bisect_right(index.offsets, after)
    page = [index.rows[offset] for offset in index.offsets[start:start + limit + 1]]
    with ExitStack() as stack:
        members = _locators(_open_members(stack, index, key_material_by_path)) if page else []
        items = [
            {"slab_offset": row.slab_offset, "length": row.length, "label": row.label,
             "state": row.state, "members": [_jump(member, va)
                                             for member, va in zip(members, row.vas)]}
            for row in page[:limit]
        ]
    _require_current_captures(index)
    return {
        "build_id": index.build_id,
        "total": len(index.rows),
        "next_after": page[limit - 1].slab_offset if len(page) > limit else None,
        "rows": items,
        # Why ``total`` is 0 when the build knows (e.g. window-bounded rows).
        "reason": index.reason,
    }


def reference_check_result(
    *, build_id: str, source_row: int, byte_offset: int, target_row: int,
    consensus: ConsensusVector | None = None,
    key_material_by_path=None, **build_options,
):
    """Check a proposed reference from one aligned object row to another.

    Use the build ID from the row list. *source_row* and *target_row*
    are slab offsets. *byte_offset* is relative to the source row.
    The result reports observed matches, mismatches, and unavailable
    observations separately for each capture.
    """
    index = _resolve_index(consensus, key_material_by_path, build_options)
    if build_id != index.build_id:
        raise _stale_build()
    source, target = select_reference(index.rows, source_row, byte_offset, target_row)
    _require_current_captures(index)
    with ExitStack() as stack:
        members = _locators(_open_members(stack, index, key_material_by_path))
        statuses = compare_reference(source, byte_offset, target, [m[2] for m in members])
        results = [
            {"dump_index": index, "status": status, "target_offset": delta,
             "source": _jump(member, source.vas[index] + byte_offset),
             "expected_target": _jump(member, target.vas[index])}
            for index, (member, (status, delta)) in enumerate(zip(members, statuses))
        ]
    _require_current_captures(index)
    return {
        "build_id": build_id, "source_row": source_row, "byte_offset": byte_offset,
        "target_row": target_row, "members": results,
        "observed_members": sum(status != "unobserved" for status, _ in statuses),
        "total_members": len(members),
    }

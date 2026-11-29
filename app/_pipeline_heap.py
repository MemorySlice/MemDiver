"""Store heap roles from consensus and load them for candidate reduction.

The consensus stage persists ``cm.heap`` as ``heap_roles.npz`` beside
``variance.npy`` plus a ``"heap"`` block in ``consensus.json``; the reduce
stages (``search_reduce`` / ``analyze_candidates``) read it back and hand it to
:func:`memdiver.engine.candidate_pipeline.reduce_search_space` under a
``heap_policy``. Engine imports stay function-local, as everywhere in ``app``.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from memdiver.core.service_errors import CapabilityError, ErrorCategory
from memdiver.heap.registry import user_data_kinds

logger = logging.getLogger(__name__)

#: Artifact the consensus stage writes beside ``variance.npy``.
HEAP_ROLES_FILENAME = "heap_roles.npz"

#: The ``"heap"`` block of the incremental (``persist_welford``) consensus,
#: which writes no ``consensus.json``; read back for the allocator check.
HEAP_BLOCK_FILENAME = "heap.json"

#: ``(heap_runs, heap_chunks)`` as ``reduce_search_space`` takes them.
HeapInputs = Tuple[Optional[Any], Optional[Any]]

_NO_HEAP: HeapInputs = (None, None)

#: Policies that cannot run without usable heap roles (PRECONDITION otherwise).
HEAP_REQUIRED_POLICIES: Tuple[str, ...] = ("mask", "user_data")

#: ``heap_policy="user_data"`` keeps only chunk user data, so a wrong chunk
#: map silently drops the key. It is enabled only for allocators whose map
#: was checked against real dumps: ptmalloc2 and cpython. cpython: live pymalloc objects and live malloc chunks are
#: kept; freed pymalloc blocks (``residue``) and the never-carved pool tail are
#: kept as FREE_DATA and flagged ``freed``, exactly as ptmalloc2's free chunks
#: (only a freed block's first word, the pool free-list link, and the pool
#: headers are dropped). Validated by a reduce run on capture v2b's Paramiko
#: processes: every sidecar key location stayed inside the kept bytes.
#: segment_heap / nt_heap (Windows; one composite layout carries both kinds):
#: busy LFH / VS / backend / large blocks are USER_DATA, freed LFH / VS blocks
#: and free page ranges FREE_DATA (flagged ``freed``); dropped are the segment
#: heap header, page-segment headers (page-range descriptors), VS / LFH
#: subsegment headers, VS chunk headers and free-tree links, the whole metadata
#: heap, the NT ``_HEAP`` / segment headers, HEAP_ENTRY headers, NT free-list
#: links and LFH UserBlocks headers. Validated on six real ssh.exe client dumps
#: (segment process heap plus NT heaps): all twelve proven session keys lay
#: fully inside the kept bytes with no metadata byte kept, and a 3-dump
#: file_offset reduce kept the same key bytes as ``off`` while dropping ~96%
#: of the variance survivors; an NT-heap-rich GUI process confirmed the
#: metadata drop. NT-primary processes (2026-11-29): on four Win10 22H2 x64
#: ssh.exe dumps whose process heap is an NT heap with a decoded LFH, a session
#: search-reduce with each dump as reference (default floor and
#: ``--min-variance 1``) kept under ``user_data`` exactly the key coverage of
#: ``off`` in all 16 runs -- all 8 proven session keys whole at the default
#: floor -- while dropping ~99.7% of the surviving bytes (5.2 MB -> ~13 KB);
#: nt_heap is reduce_ready since. NT VirtualAlloc'd blocks remain synthetic-only.
#: golang (2026-11-29, reduce_ready too): live / unknown span objects keep their
#: user extent as USER_DATA, freed slots and the free page-heap pages outside any
#: in-use span (bin ``spanless_pages``, a freed span's stale payload) FREE_DATA
#: (flagged ``freed``); unproven span-less pages stay USER_DATA. Before those
#: span-less pages were chunks, ``user_data`` lost 8 of wireguard-go's 1242 keys
#: (all on such pages). Validated by the positional reduce (default floor, order
#: rank): ``user_data`` kept exactly the keys of ``off`` (count and identity) in
#: all 153 runs -- gocryptfs (Go 1.22.1) N=3/5/10 with every reference (11 of 13
#: master keys whole under both; 33.7 MB -> 5.5 MB) and wireguard-go (Go 1.25.12)
#: 28 role x phase groups x 5 references (1242/1242 keys; 106.9 MB -> 3.1 MB) --
#: and by a session search-reduce on gocryptfs N=5 (key whole, 93 regions).
#: Derived from the ``user_data_ready`` descriptor flag (heap/builtin.py), in
#: :class:`~memdiver.heap.model.AllocatorKind` order:
#: ``("ptmalloc2", "golang", "cpython", "segment_heap", "nt_heap")``.
USER_DATA_ALLOCATORS: Tuple[str, ...] = user_data_kinds()


def checked_heap_policy(heap_policy: str) -> str:
    """Reject an unknown ``heap_policy`` as INVALID_INPUT."""
    from memdiver.engine.candidate_pipeline import HEAP_POLICIES

    if heap_policy not in HEAP_POLICIES:
        raise CapabilityError(
            f"heap_policy={heap_policy!r} is not one of {HEAP_POLICIES}",
            category=ErrorCategory.INVALID_INPUT,
        )
    return heap_policy


def _mask_unavailable(reason: str, *, reduce_ready: bool = False,
                      policy: str = "mask") -> CapabilityError:
    """PRECONDITION error for ``mask`` without usable heap roles.

    Only paths that enforce a reduce-ready allocator (the ``search-reduce``
    session / reference heap) pass ``reduce_ready=True``; the batch consensus
    paths do not, so their message must not claim that requirement.
    """
    allocator_clause = (f" whose heap allocator is reduce-ready "
                        f"({', '.join(reduce_ready_allocators())})"
                        if reduce_ready else "")
    return CapabilityError(
        f"heap_policy={policy!r} needs consensus heap roles, but {reason}. "
        f"{'Masking' if policy == 'mask' else 'Filtering'} needs dumps with a VA map (.msl / core){allocator_clause} "
        f"and heap analysis enabled (an allocator other than 'off'); "
        f"otherwise use heap_policy='annotate' / 'off'.",
        category=ErrorCategory.PRECONDITION,
    )


def _detected_allocator(heap: Any) -> Optional[Dict[str, Any]]:
    """The detector verdict in the report, else the first per-dump one."""
    detected = heap.report.get("detected")
    for record in heap.per_dump:
        detected = detected or record.get("detected")
    return detected


def _first_error(heap: Any) -> Optional[str]:
    errors = [heap.report.get("error")] + [r.get("error") for r in heap.per_dump]
    return next((e for e in errors if e), None)


def heap_unavailable_reason(heap: Optional[Any]) -> str:
    """``"<status>: <cause>"`` for a heap annotation that is not ``ok``."""
    from memdiver.engine.consensus_heap import STATUS_EMPTY, STATUS_NO_VA, STATUS_UNSUPPORTED

    if heap is None:
        return "allocator='off': heap analysis is disabled"
    status = heap.status
    source = heap.report.get("source", "consensus")
    if status == STATUS_NO_VA:
        return f"{status}: {source} dump has no VA map (raw dump)"
    if status == STATUS_UNSUPPORTED:
        found = _detected_allocator(heap) or {}
        return (f"{status}: detected {found.get('best', '?')} "
                f"({found.get('confidence', '?')}); the reduction supports "
                f"{', '.join(reduce_ready_allocators())}")
    if status == STATUS_EMPTY:
        return f"{status}: no heap projection was recorded"
    return f"{status}: {_first_error(heap) or 'heap analysis failed'}"


def require_heap_for_mask(heap: Optional[Any], heap_policy: str) -> None:
    """PRECONDITION error when ``mask`` / ``user_data`` meets an unusable heap."""
    from memdiver.engine.consensus_heap import STATUS_OK

    if heap_policy not in HEAP_REQUIRED_POLICIES:
        return
    if heap is None or heap.status != STATUS_OK:
        raise _mask_unavailable(
            f"the heap annotation is unavailable ({heap_unavailable_reason(heap)})",
            reduce_ready=True, policy=heap_policy)
    require_user_data_allocator(heap.per_dump, heap_policy)
    require_user_data_roles(heap.runs, heap_policy)


def require_user_data_roles(runs: Any, heap_policy: str) -> None:
    """PRECONDITION error when ``user_data`` meets a map with no user data.

    A heap annotation can be ``ok`` yet hold no chunk at all (an allocator
    detected but nothing parsed -- seen on a real Go dump detected as
    ptmalloc2). "Keep only user data" would then silently drop every byte.
    """
    from memdiver.engine.candidate_heap import USER_DATA_ROLES

    if heap_policy != "user_data":
        return
    roles = getattr(runs, "roles", None)
    wanted = {int(r) for r in USER_DATA_ROLES}
    if roles is None or not any(int(r) in wanted for r in set(roles.tolist())):
        raise CapabilityError(
            "heap_policy='user_data' needs chunk user data, but the heap "
            "annotation maps none (no chunk was parsed); filtering would drop "
            "every byte. Use heap_policy='annotate' / 'off'.",
            category=ErrorCategory.PRECONDITION,
        )


def require_user_data_allocator(per_dump: Any, heap_policy: str) -> None:
    """PRECONDITION error when ``user_data`` meets an allocator not enabled for it.

    *per_dump* are the consensus heap's per-dump records (``allocator`` set on
    every projected dump). Every other policy, and records without an
    allocator, pass.
    """
    if heap_policy != "user_data":
        return
    found = sorted({str(r["allocator"]) for r in per_dump or ()
                    if isinstance(r, dict) and r.get("allocator")})
    refused = [name for name in found if name not in USER_DATA_ALLOCATORS]
    if refused:
        raise CapabilityError(
            f"heap_policy='user_data' is enabled for "
            f"{', '.join(USER_DATA_ALLOCATORS)} only, but the heap was "
            f"analysed as {', '.join(refused)} (its user-data map is not yet "
            f"validated on real dumps); use heap_policy='mask' / 'annotate'.",
            category=ErrorCategory.PRECONDITION,
        )


def reduce_heap_block(heap: Any) -> Dict[str, Any]:
    """Compact payload block: status, report fields and per-dump records.

    Unlike :func:`write_consensus_heap`'s block it carries no run / chunk
    summaries and no ``heap_roles_path`` (the reduce's npz is scratch).
    """
    return {"status": heap.status, **heap.report,
            "per_dump": [dict(r) for r in heap.per_dump]}


def write_consensus_heap(heap: Optional[Any], out_dir: Path) -> Optional[Dict[str, Any]]:
    """Persist ``cm.heap``; return the ``"heap"`` block for ``consensus.json``.

    ``heap_roles.npz`` is written only for a usable (``status == "ok"``)
    annotation, so a later ``mask`` never silently masks with an empty map.
    Otherwise a ``heap_roles.npz`` left by an earlier build in *out_dir* is
    removed: it would describe a different consensus. ``None`` (allocator
    "off") returns ``None`` — no block.
    """
    from memdiver.engine.consensus_heap import STATUS_OK, save_heap_npz

    path = out_dir / HEAP_ROLES_FILENAME
    if heap is None or heap.status != STATUS_OK:
        path.unlink(missing_ok=True)
    if heap is None:
        return None
    block: Dict[str, Any] = {"status": heap.status, **heap.to_dict(),
                             "heap_roles_path": None}
    if heap.status == STATUS_OK:
        save_heap_npz(heap, path)
        block["heap_roles_path"] = str(path)
    return block


def load_heap_beside(variance_path: str, heap_policy: str) -> HeapInputs:
    """Heap inputs for a reduce over ``variance_path`` (its sibling npz).

    No npz: ``(None, None)`` — the reduction then behaves as ``"off"`` — except
    under an explicit ``"mask"`` / ``"user_data"``, which is a PRECONDITION
    error. ``"user_data"`` also checks the allocator the sibling
    ``consensus.json`` recorded (:func:`require_user_data_allocator`).
    """
    if heap_policy == "off":
        return _NO_HEAP
    path = Path(variance_path).parent / HEAP_ROLES_FILENAME
    if not path.is_file():
        if heap_policy in HEAP_REQUIRED_POLICIES:
            raise _mask_unavailable(f"no {HEAP_ROLES_FILENAME} beside {variance_path}",
                                    policy=heap_policy)
        return _NO_HEAP
    from memdiver.engine.consensus_heap import load_heap_npz

    runs, chunks = load_heap_npz(path)
    require_user_data_allocator(_recorded_per_dump(path.parent), heap_policy)
    require_user_data_roles(runs, heap_policy)
    return runs, chunks


def heap_inputs_from_consensus(cm: Any, heap_policy: str) -> HeapInputs:
    """Use heap runs and chunks from a successful in-memory annotation.

    Masking and user-data filtering require a usable annotation.
    Other policies can proceed when it is absent.
    """
    if heap_policy == "off":
        return _NO_HEAP
    from memdiver.engine.consensus_heap import STATUS_OK

    heap = getattr(cm, "heap", None)
    if heap is None or heap.status != STATUS_OK:
        if heap_policy in HEAP_REQUIRED_POLICIES:
            status = "allocator='off'" if heap is None else f"status={heap.status!r}"
            raise _mask_unavailable(
                f"the consensus heap annotation is unavailable ({status})",
                policy=heap_policy)
        return _NO_HEAP
    require_user_data_allocator(heap.per_dump, heap_policy)
    require_user_data_roles(heap.runs, heap_policy)
    return heap.runs, heap.chunks


def _recorded_per_dump(directory: Path) -> Any:
    """``heap.per_dump`` recorded in *directory* (``[]`` if absent).

    The batch consensus records it in ``consensus.json``'s ``"heap"`` block,
    the incremental one in :data:`HEAP_BLOCK_FILENAME` (the block itself).
    """
    import json

    for name, key in (("consensus.json", "heap"), (HEAP_BLOCK_FILENAME, None)):
        try:
            meta = json.loads((directory / name).read_text())
        except (OSError, ValueError):
            continue
        heap = meta.get(key) if key and isinstance(meta, dict) else meta
        if isinstance(heap, dict):
            return heap.get("per_dump", [])
    return []


def reference_consensus_heap(source: Any, slab_size: int, allocator: str, *,
                             va_runs: Optional[Any] = None) -> Optional[Any]:
    """Heap roles of the OPEN reference *source* on an incremental consensus slab.

    The incremental fold keeps no per-dump layout, so -- like the session
    reduce's reference fallback (``app.welford_heap``) -- only the reference
    (dump 0, the batch path's anchor) is analysed: the roles candidates are
    drawn from. *va_runs* (``(va, length, slab_offset)``) maps an aligned
    ``.msl`` slab; without them the flat view clipped to *slab_size* is used,
    as the batch flat build does. ``"off"`` returns ``None``; an analysis
    failure becomes an ``"error"`` result (it never breaks the consensus).
    The report gains ``source="reference"`` and ``seconds`` (analysis time).
    """
    import time

    from memdiver.engine.consensus_heap import (
        COORDINATE_ALIGNED, COORDINATE_FLAT_VIEW, STATUS_ERROR, ConsensusHeap,
        assemble_heap, project_dump_heap, project_dump_heap_via,
    )
    from memdiver.engine.consensus_service import ALLOCATOR_OFF

    if allocator == ALLOCATOR_OFF:
        return None
    started = time.monotonic()
    aligned = va_runs is not None
    try:
        projection, record = (project_dump_heap_via(source, va_runs, allocator)
                              if aligned else project_dump_heap(source, slab_size, allocator))
        pairs = [(0, projection)] if projection is not None else []
        heap = assemble_heap(pairs, [record], record.get("allocator") or allocator,
                             COORDINATE_ALIGNED if aligned else COORDINATE_FLAT_VIEW)
    except Exception as exc:  # noqa: BLE001 - annotation must never break consensus
        logger.warning("Reference heap annotation failed", exc_info=True)
        heap = ConsensusHeap.unavailable(STATUS_ERROR, allocator=allocator,
                                         error=f"{type(exc).__name__}: {exc}")
    heap.report.update(source="reference",
                       seconds=round(time.monotonic() - started, 3))
    return heap


def auto_user_data_allocators() -> Tuple[str, ...]:
    """Allocators the pipeline may pick ``user_data`` for on its own.

    Reduce-ready AND user-data-ready (``heap/builtin.py`` descriptor flags),
    in :data:`USER_DATA_ALLOCATORS` order.
    """
    ready = set(reduce_ready_allocators())
    return tuple(name for name in USER_DATA_ALLOCATORS if name in ready)


def allocator_for_policy(allocator: str, heap_policy: str) -> str:
    """``"off"`` when the policy ignores heap roles (skip the analysis cost)."""
    return "off" if heap_policy == "off" else allocator


def reduce_ready_allocators() -> Tuple[str, ...]:
    """Allocator names whose heap roles may feed a candidate reduction."""
    from memdiver.heap.registry import reduce_ready_kinds

    return tuple(kind.value for kind in reduce_ready_kinds())

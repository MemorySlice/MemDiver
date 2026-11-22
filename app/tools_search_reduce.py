"""``search_reduce`` pipeline stage.

Moved verbatim out of :mod:`memdiver.app.tools_pipeline` (move-only split, H12).
Still importable from ``memdiver.app.tools_pipeline``, which re-exports every
name defined here. A test that patches a name THIS module looks up must patch
``memdiver.app.tools_search_reduce``, not the facade.
"""

from __future__ import annotations

from contextlib import ExitStack
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

from memdiver.core.service_errors import (
    CapabilityError,
    ErrorCategory,
    FileNotFoundServiceError,
)

from ._pipeline_heap import checked_heap_policy, load_heap_beside
from ._progress import _emit, _experiment_check_cancelled, _progress_bridge
from .artifact_cache import mmapped_variance
from .key_material import key_material_kwargs
from ._pipeline_common import (
    _consensus_artifacts,
    _dump_json,
    _ensure_dir,
    _read_reference_bytes,
    _resolve_stage_region_filter,
)


# ----------------------------------------------------------------------
# search-reduce
# ----------------------------------------------------------------------

#: Default cap on the regions ``search_reduce`` returns INLINE. A pathological
#: reduction can produce tens of thousands of runs, and an MCP tool result is a
#: single JSON string an agent has to hold in its context — so the inline list
#: is bounded by default and the caller raises it deliberately. The persisted
#: ``candidates.json`` is never capped.
DEFAULT_MAX_RETURNED_REGIONS = 200


def _bounded_regions(
    regions: List[Dict[str, Any]], max_returned: int
) -> tuple[List[Dict[str, Any]], bool]:
    """Cap an ordered region list to the ``max_returned`` BEST-RANKED rows.

    Selection is by ``rank``, never by list position, so a cap applied to an
    offset-ordered list still keeps the top candidates instead of whatever
    happens to live at the lowest offsets. The rows that survive stay in the
    order they arrived in, so the caller's ``order`` still describes them.

    ``max_returned <= 0`` means uncapped.
    """
    if max_returned <= 0 or len(regions) <= max_returned:
        return list(regions), False
    return [r for r in regions if int(r.get("rank", 0)) <= max_returned], True


def search_reduce(
    *,
    variance_path: str,
    reference_path: str,
    num_dumps: int,
    output_dir: str,
    alignment: int = 8,
    block_size: int = 32,
    density_threshold: float = 0.5,
    min_variance: float = 3000.0,
    entropy_window: int = 32,
    entropy_threshold: float = 4.5,
    min_region: int = 16,
    max_region: int = 0,
    classes: Optional[Sequence[str]] = None,
    order: str = "offset",
    max_returned: int = DEFAULT_MAX_RETURNED_REGIONS,
    key_file: Optional[str] = None,
    passphrase: Optional[str] = None,
    kem_key_file: Optional[str] = None,
    on_source: Optional[Callable[[Any], None]] = None,
    on_progress: Optional[Callable[..., None]] = None,
    is_cancelled: Optional[Callable[[], bool]] = None,
    region_filter: Optional[str] = None,
    heap_policy: str = "annotate",
) -> Dict[str, Any]:
    """Reduce consensus variance to a region list via the Phase 25 filter chain.

    ``heap_policy`` ("annotate" | "mask" | "user_data" | "off") applies the
    consensus heap roles the consensus stage wrote beside ``variance_path``
    (``heap_roles.npz``; see ``engine.candidate_heap``). Without that file
    "annotate" behaves exactly as "off"; "mask" / "user_data" then raise
    PRECONDITION ("user_data" also for a heap outside
    ``USER_DATA_ALLOCATORS``: ptmalloc2, cpython, segment_heap, nt_heap).

    ``region_filter``: the region view filter the reference is read through.
    ``None`` reuses the one the consensus stage recorded beside
    ``variance_path`` (``consensus.json`` / ``state.json``), so a filtered
    consensus is never reduced against an unfiltered reference. When active it
    is recorded in ``candidates.json`` and the result, because every region
    offset is then a filtered-view offset.

    Encrypted ``.msl`` references are decrypted when key material is supplied;
    a plain ``reference.bin`` opens raw (byte-identical to the previous
    ``read_bytes`` path).

    ``classes`` narrows the result to named ByteClass bands ("key_candidate",
    "pointer", "structural", "invariant") IN ADDITION to ``min_variance`` —
    note that the default 3000.0 floor already excludes everything below
    KEY_CANDIDATE, so an all-non-invariant query needs ``min_variance=0.0`` to
    mean what it says. ``max_region`` mirrors ``min_region``.

    ``order`` orders both the persisted ``candidates.json`` and the returned
    ``regions``: "offset" (the default, unchanged from before ranking existed)
    or "rank", best-scoring first. Every row carries ``rank``/``score``/
    ``score_components`` in either order.

    The regions come back INLINE in the returned dict, not only as a path: an
    MCP client has no way to read ``candidates_path`` back, so returning only
    the path made this whole stage unreachable over that surface. The inline
    list is capped at ``max_returned`` rows (0 = uncapped) — always the
    TOP-RANKED rows, presented in ``order``, never a blind head of the list, so
    a cap can't drop the best candidate. ``regions_truncated`` says whether a
    cap bit and ``num_regions`` always reports the true total, so a capped
    result never reads as "that is all there is". ``candidates_path`` still
    holds every region.

    ``on_progress`` / ``is_cancelled`` are the optional surface hooks (the web
    passes ``ctx.emit`` / ``ctx.is_cancelled``); when unset the stage-bracketing
    emits are silent no-ops and the leaf keeps its ``noop_progress`` default, so
    the CLI/MCP result is byte-identical to before. Progress mirrors the web's
    ``search_reduce`` stage (sub-stages ``variance``/``aligned``/``entropy``).
    """
    from memdiver.engine import floor_policy
    from memdiver.engine.candidate_pipeline import (
        reduce_search_space,
        resolve_byte_classes,
    )

    wanted_classes = resolve_byte_classes(classes) if classes else None
    region_filter = _resolve_stage_region_filter(
        region_filter, *_consensus_artifacts(variance_path))
    heap_runs, heap_chunks = load_heap_beside(
        variance_path, checked_heap_policy(heap_policy))

    km = key_material_kwargs(key_file, passphrase, kem_key_file)
    with ExitStack() as _vstack:
        try:
            # enter_context runs np.load(mmap_mode="r"); its FileNotFound /
            # OSError / ValueError stay translated exactly as the old np.load.
            variance = _vstack.enter_context(mmapped_variance(variance_path))
            reference = _read_reference_bytes(
                reference_path, km, on_source, region_filter)
        except FileNotFoundError as exc:
            raise FileNotFoundServiceError(f"File not found: {exc.filename or exc}") from exc
        except (OSError, ValueError) as exc:
            raise CapabilityError(
                f"Invalid input: {exc}", category=ErrorCategory.INVALID_INPUT
            ) from exc
        _emit(on_progress, "stage_start", stage="search_reduce", pct=0.0,
              msg=f"total_bytes={len(reference)}")
        _experiment_check_cancelled(is_cancelled, on_progress)
        reduce_extra: Dict[str, Any] = {}
        pcb = _progress_bridge(on_progress, "search_reduce")
        if pcb is not None:
            reduce_extra["progress_callback"] = pcb
        result = reduce_search_space(
            variance, reference, num_dumps=num_dumps,
            alignment=alignment, block_size=block_size,
            density_threshold=density_threshold,
            min_variance=min_variance,
            entropy_window=entropy_window,
            entropy_threshold=entropy_threshold,
            min_region=min_region,
            max_region=max_region,
            classes=wanted_classes,
            order=order,
            heap_runs=heap_runs,
            heap_chunks=heap_chunks,
            heap_policy=heap_policy,
            **reduce_extra,
        )
        # Advisory only: a data-driven floor to consider for min_variance
        # (0.0 = too few dumps / no crypto component; keep everything).
        # Computed inside the mmap block (it reads ``variance``).
        recommended = floor_policy.recommended_floor(variance, num_dumps)
    out = _ensure_dir(Path(output_dir))
    candidates_path = out / "candidates.json"
    payload = result.to_dict()
    payload["recommended_floor"] = recommended
    if region_filter is not None:
        # Downstream stages (brute_force) read it back from here.
        payload["region_filter"] = region_filter
    _dump_json(payload, candidates_path)
    _emit(on_progress, "stage_end", stage="search_reduce", pct=1.0,
          msg=f"{len(result.regions)} regions",
          extra={"num_regions": len(result.regions),
                 "stages": result.stages.to_dict(),
                 "fallback_entropy_only": result.fallback_entropy_only})
    inline, truncated = _bounded_regions(payload["regions"], max_returned)
    reduced = {
        "candidates_path": str(candidates_path),
        "num_regions": len(result.regions),
        "stages": result.stages.to_dict(),
        "fallback_entropy_only": result.fallback_entropy_only,
        "recommended_floor": recommended,
        "regions": inline,
        "regions_returned": len(inline),
        "regions_truncated": truncated,
        "max_returned": int(max_returned),
        "order": order,
    }
    if region_filter is not None:
        reduced["region_filter"] = region_filter
    return reduced

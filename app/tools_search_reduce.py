"""Reduce a consensus vector to candidate regions and save the result."""

from __future__ import annotations

from contextlib import ExitStack
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

from memdiver.core.service_errors import (
    CapabilityError,
    ErrorCategory,
    FileNotFoundServiceError,
)
from memdiver.engine.candidate_pipeline import DEFAULT_CANDIDATE_ORDER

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
    """Keep the best-ranked rows and preserve their input order.

    A nonpositive limit keeps every row. Report whether a limit was applied.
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
    min_variance: Optional[float] = None,
    entropy_window: int = 32,
    entropy_threshold: float = 4.5,
    min_region: int = 16,
    max_region: int = 0,
    classes: Optional[Sequence[str]] = None,
    order: str = DEFAULT_CANDIDATE_ORDER,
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
    """Select and rank candidate regions from saved consensus artifacts.

    Use the region filter recorded by consensus unless a filter is
    supplied. Filtered output uses offsets in that view. Supply key
    material to read an encrypted Memory Slice reference.

    The heap policy uses the role data saved beside the variance array.
    If that file is absent, annotation is unavailable and the masking
    policies require more input. The user-data policy also requires a
    supported allocator.

    Apply byte classes along with the configured variance floor. Without
    an explicit *min_variance* the floor scales with *num_dumps*
    (``default_floor_for_n``), or is zero when classes are named; the result
    reports it as ``min_variance_effective`` with ``min_variance_source``.
    The default ``rank`` order keeps the floor and lists the strongest
    regions first; ``offset`` keeps the floor in offset order.
    Variance order disables that floor. The returned region list is
    limited to the highest-ranked rows in the requested order. The
    saved candidates file includes every selected region.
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
                 "fallback_entropy_only": result.fallback_entropy_only,
                 # The floor actually applied, so a UI needn't fetch candidates.json.
                 "min_variance_effective": result.thresholds["min_variance"],
                 "min_variance_source": result.thresholds["min_variance_source"]})
    inline, truncated = _bounded_regions(payload["regions"], max_returned)
    reduced = {
        "candidates_path": str(candidates_path),
        "num_regions": len(result.regions),
        "stages": result.stages.to_dict(),
        "fallback_entropy_only": result.fallback_entropy_only,
        "recommended_floor": recommended,
        "min_variance_effective": result.thresholds["min_variance"],
        "min_variance_source": result.thresholds["min_variance_source"],
        "regions": inline,
        "regions_returned": len(inline),
        "regions_truncated": truncated,
        "max_returned": int(max_returned),
        "order": order,
    }
    if region_filter is not None:
        reduced["region_filter"] = region_filter
    return reduced

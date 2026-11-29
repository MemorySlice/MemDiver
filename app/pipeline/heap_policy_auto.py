"""Pick a pipeline run's effective ``heap_policy`` and back ``user_data`` up with a fallback.

Policy
    An explicit ``heap_policy`` always wins (source ``explicit``). Otherwise,
    when the run's variance floor resolves to 0 (``N <= 5`` under the N-scaled
    default ``engine.candidate_pipeline.default_floor_for_n``, an explicit
    ``min_variance=0``, named byte classes, or ``order="variance"``) and the
    consensus stage's reference heap was analysed as an allocator that is both
    reduce-ready and user-data-ready (``heap/builtin.py``; see
    :func:`memdiver.app._pipeline_heap.auto_user_data_allocators`), the policy
    is ``user_data`` (source ``auto_floor0``): at floor 0 nothing else narrows
    the survivors. Through this pipeline (2026-11-29) TLS 1.3 OpenSSL /
    BoringSSL / GnuTLS runs at N=3/5 kept every key ``annotate`` found while
    the candidate bytes fell from ~3-4 MB to 4-17 KB. Anything else is the
    ``annotate`` default (source ``default``).

Fallback
    ``user_data`` keeps chunk user data only, so a key outside the heap
    (``.bss``, stack, a mapped region) is dropped. When an AUTOMATIC
    ``user_data`` run proves fewer distinct keys than ``expected_keys`` (none,
    when unset; :func:`memdiver.engine.screen_fallback.fallback_reason`), the
    pipeline re-runs brute force once over the candidates the filter removed:
    the unfiltered (``heap_policy="off"``) candidates minus the windows already
    tested. That set is built here by :func:`removed_candidate_regions`. Its
    budget follows the screen fallback's model (the caller's
    ``escalate_oracle_budget`` caps the windows tested, strongest regions
    first, ``truncated`` recorded), but without a caller budget it is
    unbounded: the set is a subset of what the ``annotate`` default would have
    swept in full, so the fallback never costs more than the run did before
    the automatic narrowing. Proven keys are merged into the run's hit set with
    ``source="heap_fallback"`` (:func:`merge_fallback_hits`).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from memdiver.core.service_errors import CapabilityError

#: ``heap_policy_source`` values.
SOURCE_EXPLICIT = "explicit"
SOURCE_AUTO_FLOOR0 = "auto_floor0"
SOURCE_DEFAULT = "default"
HEAP_POLICY_SOURCES: Tuple[str, ...] = (SOURCE_EXPLICIT, SOURCE_AUTO_FLOOR0, SOURCE_DEFAULT)

POLICY_DEFAULT = "annotate"
POLICY_AUTO = "user_data"

#: ``source`` of a hit the heap fallback added to the run's hit set.
HEAP_FALLBACK_HIT_SOURCE = "heap_fallback"

#: Run-dir paths of the fallback's own artifacts.
HEAP_FALLBACK_DIR = "heap_fallback"
HEAP_FALLBACK_CANDIDATES_RELPATH = "heap_fallback/candidates.json"
HEAP_FALLBACK_HITS_RELPATH = "heap_fallback/hits.json"


def consensus_allocator(requested: Optional[str]) -> str:
    """Heap analysis of the consensus stage: skipped only for an explicit ``off``."""
    return "off" if requested == "off" else "auto"


def resolved_floor(reduce_kwargs: Mapping[str, Any], num_dumps: int) -> float:
    """The variance floor ``search_reduce`` will apply with *reduce_kwargs*."""
    from memdiver.app.vocabulary import DEFAULT_CANDIDATE_ORDER
    from memdiver.engine.candidate_pipeline import resolve_min_variance

    floor, _source = resolve_min_variance(
        reduce_kwargs.get("min_variance"), num_dumps=int(num_dumps),
        classes=reduce_kwargs.get("classes") or None,
        order=reduce_kwargs.get("order") or DEFAULT_CANDIDATE_ORDER)
    return float(floor)


def user_data_usable(variance_path: str) -> bool:
    """True when the heap beside *variance_path* may be filtered to user data.

    Its recorded allocator must be one :func:`auto_user_data_allocators`
    lists, and ``load_heap_beside`` must accept ``user_data`` (roles file
    present, allocator enabled, some chunk user data mapped).
    """
    from memdiver.app._pipeline_heap import (
        _recorded_per_dump, auto_user_data_allocators, load_heap_beside,
    )

    found = {str(r.get("allocator")) for r in _recorded_per_dump(Path(variance_path).parent)
             if isinstance(r, dict) and r.get("allocator")}
    if not found or not found <= set(auto_user_data_allocators()):
        return False
    try:
        load_heap_beside(variance_path, POLICY_AUTO)
    except CapabilityError:
        return False
    return True


def resolve_heap_policy(requested: Optional[str], reduce_kwargs: Mapping[str, Any],
                        num_dumps: int, variance_path: str) -> Tuple[str, str]:
    """``(effective heap_policy, heap_policy_source)`` for the reduce stage."""
    if requested is not None:
        return requested, SOURCE_EXPLICIT
    if resolved_floor(reduce_kwargs, num_dumps) == 0 and user_data_usable(variance_path):
        return POLICY_AUTO, SOURCE_AUTO_FLOOR0
    return POLICY_DEFAULT, SOURCE_DEFAULT


def fallback_record(eligible: bool) -> Dict[str, Any]:
    """The ``heap_fallback`` summary block before anything ran."""
    return {"eligible": bool(eligible), "ran": False, "reason": None,
            "regions": 0, "bytes": 0, "candidates": 0, "budget": None,
            "truncated": False, "hits": 0, "keys_added": 0, "seconds": 0.0}


# -- the removed candidate set ----------------------------------------------------


def _intervals(regions: Sequence[Mapping[str, Any]]) -> List[Tuple[int, int]]:
    """Sorted, merged ``[start, end)`` byte intervals of *regions*."""
    spans = sorted((int(r["offset"]), int(r["offset"]) + int(r["length"])) for r in regions)
    merged: List[Tuple[int, int]] = []
    for start, end in spans:
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


def _subtract(start: int, end: int, kept: Sequence[Tuple[int, int]]) -> List[Tuple[int, int]]:
    """``[start, end)`` minus the *kept* intervals."""
    pieces, cursor = [], start
    for k_start, k_end in kept:
        if k_end <= cursor or k_start >= end:
            continue
        if k_start > cursor:
            pieces.append((cursor, k_start))
        cursor = max(cursor, k_end)
    if cursor < end:
        pieces.append((cursor, end))
    return pieces


def _untested_spans(start: int, end: int, kept: Sequence[Tuple[int, int]],
                    pad: int) -> List[Tuple[int, int]]:
    """Removed bytes of one region, widened by *pad* to reach straddling windows.

    A window that crosses a kept/removed boundary was tested by neither run;
    widening each removed piece by ``max(key_sizes) - 1`` on both sides
    (clipped to the region) covers it, at the cost of re-testing at most that
    many windows per side and key size.
    """
    widened: List[Tuple[int, int]] = []
    for lo, hi in _subtract(start, end, kept):
        lo, hi = max(start, lo - pad), min(end, hi + pad)
        if widened and lo <= widened[-1][1]:
            widened[-1] = (widened[-1][0], hi)
        else:
            widened.append((lo, hi))
    return widened


def _fit_length(start: int, end: int, windows_left: int, key_sizes: Sequence[int],
                stride: int, dump_len: int) -> int:
    """Longest prefix of ``[start, end)`` whose grid holds <= *windows_left* windows."""
    from memdiver.engine.candidate_grid import count_region_grid

    lo, hi = 0, end - start
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if count_region_grid(start, start + mid, key_sizes, stride, dump_len) <= windows_left:
            lo = mid
        else:
            hi = mid - 1
    return lo


def _strongest_first(regions: Sequence[Mapping[str, Any]]) -> List[Mapping[str, Any]]:
    from memdiver.engine.screen_fallback import strongest_first

    order = strongest_first([float(r.get("score", 0.0)) for r in regions],
                            [int(r["offset"]) for r in regions])
    return [regions[i] for i in order]


def removed_candidate_regions(
    unfiltered: Sequence[Mapping[str, Any]], tested: Sequence[Mapping[str, Any]], *,
    key_sizes: Sequence[int], stride: int, dump_len: int, budget: Optional[int],
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """The candidate regions ``user_data`` removed, strongest first, within *budget*.

    Returns ``(regions, stats)``; *stats* carries ``regions``, ``bytes``,
    ``candidates`` (grid windows, i.e. oracle calls at most), ``budget`` and
    ``truncated``. *budget* ``None`` is unbounded.
    """
    from memdiver.engine.candidate_grid import count_region_grid

    kept = _intervals(tested)
    pad = max(int(k) for k in key_sizes) - 1
    out: List[Dict[str, Any]] = []
    windows, truncated = 0, False
    for region in _strongest_first(unfiltered):
        r_start = int(region["offset"])
        r_end = r_start + int(region["length"])
        for lo, hi in _untested_spans(r_start, r_end, kept, pad):
            count = count_region_grid(lo, hi, key_sizes, stride, dump_len)
            if count == 0:
                continue
            if budget is not None and windows + count > budget:
                hi = lo + _fit_length(lo, hi, budget - windows, key_sizes, stride, dump_len)
                count = count_region_grid(lo, hi, key_sizes, stride, dump_len)
                truncated = True
            if count:
                out.append({"offset": lo, "length": hi - lo,
                            "score": float(region.get("score", 0.0))})
                windows += count
            if truncated:
                break
        if truncated:
            break
    stats = {"regions": len(out), "bytes": sum(r["length"] for r in out),
             "candidates": windows, "budget": budget, "truncated": truncated}
    return out, stats


# -- merging the fallback's keys ---------------------------------------------------


def merge_fallback_hits(doc: Mapping[str, Any], fallback: Mapping[str, Any],
                        out_path: Path) -> Tuple[int, int]:
    """Add the fallback's NEW keys to *doc* and rewrite *out_path*; ``(rows, keys)`` added.

    A row is new when neither its place, its bytes nor its key identity
    (``engine.key_identity``) is already in *doc*. Nothing is written when no
    row is new.
    """
    from memdiver.engine.key_identity import key_identities, key_identity_hex, link_copies

    hits = [dict(h) for h in doc.get("hits") or []]
    taken = {(int(h["offset"]), int(h["length"])) for h in hits}
    known = set(key_identities(hits))
    seen_rows = {h.get("key_hex") for h in hits}
    added: List[Dict[str, Any]] = []
    for hit in fallback.get("hits") or []:
        place = (int(hit["offset"]), int(hit["length"]))
        if place in taken or hit["key_hex"] in seen_rows or key_identity_hex(hit) in known:
            continue
        taken.add(place)
        seen_rows.add(hit["key_hex"])
        # Not from the run's own candidates.json: the fallback's set found it.
        added.append({**hit, "region_index": -1, "source": HEAP_FALLBACK_HIT_SOURCE})
    if not added:
        return 0, 0
    merged = sorted(hits + added, key=lambda h: (int(h["offset"]),
                                                 int(h.get("region_index", 0)),
                                                 int(h["length"])))
    link_copies(merged)
    payload = {**doc, "hits": merged, "verified_count": len(merged),
               "heap_fallback_count": len(added)}
    Path(out_path).write_text(json.dumps(payload, indent=2))
    return len(added), len(set(key_identities(added)) - known)

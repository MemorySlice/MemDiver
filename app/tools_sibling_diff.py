"""``analysis.sibling_diff``: the differential over sibling processes of ONE image (plan R3).

One call from an image to ranked candidates: pick a sibling group
(:func:`memdiver.app.tools_image.image_siblings_result` finds them), open a process
``.mdview`` per member, align them module_relative (every shape; the shape is reported,
:func:`memdiver.core.image.sibling_diff.choose_regime`), build the consensus
(``frames="private"`` and pointer propagation by default), rank the non-invariant classes
(structural, pointer, key_candidate) with the entropy gate over ALL members, and return
the top candidates with every member's VA and a taxonomy label. A second, small pass ranks
the invariant high-entropy regions that are private in every member
(``per_process_long_term``: per-process material that does not differ between siblings).

The rules (group/member selection, regime, taxonomy) live in
:mod:`memdiver.core.image.sibling_diff`; this module is the orchestration. Errors are
``CapabilityError`` with ``sibling_diff.*`` codes (plus the image/consensus codes of the
steps it reuses). Writes one process ``.mdview`` per member (``case_dir``, default a case
named after the image), like ``image_siblings(open_views=True)``.
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from memdiver.app.tools_image import _image_file, _profiled_context, image_open_view_result
from memdiver.core.image import sibling_diff as rules
from memdiver.core.image.context import ImageContext, file_sha256
from memdiver.core.image.private_frames import FRAMES_PRIVATE, validate_frames_choice
from memdiver.core.service_errors import CapabilityError, ErrorCategory
from memdiver.core.service_result import ServiceResult

#: Candidates returned per list by default.
DEFAULT_TOP = 50


def _validate(top: int, frames: str, align_by: str) -> None:
    if top < 1:
        raise CapabilityError("top must be >= 1", category=ErrorCategory.INVALID_INPUT,
                              code="sibling_diff.invalid_top")
    validate_frames_choice(frames)
    rules.validate_align_by(align_by)


def _require_selector(comm: Optional[str], pids: Optional[Sequence[int]],
                      group: Optional[int]) -> None:
    if not (comm or pids or group is not None):
        raise CapabilityError(
            "name the sibling group: comm=, pids= or group= (an index into image_siblings)",
            category=ErrorCategory.INVALID_INPUT, code="sibling_diff.no_selector")


def _member_rows(group: Any, pids: Sequence[int], views: Sequence[str]) -> List[Dict[str, Any]]:
    by_pid = {m.facts.pid: m for m in group.members}
    return [{"pid": pid, "ppid": by_pid[pid].facts.ppid, "comm": by_pid[pid].facts.comm,
             "role": by_pid[pid].role, "layout": list(rules.layout_signature(by_pid[pid])),
             "view_path": view} for pid, view in zip(pids, views)]


def _group_row(index: int, group: Any) -> Dict[str, Any]:
    return {"index": index, "identity_kind": group.identity_kind, "identity": group.identity,
            "family_root": group.family_root, "shape": group.shape,
            "pair_shapes": dict(group.pair_shapes), "layout_clusters": group.layout_clusters,
            "members": [{"pid": m.facts.pid, "comm": m.facts.comm, "role": m.role,
                         "analysed": m.analysed} for m in group.members]}


def _build(view_paths: Sequence[str], regime: str, frames: str, propagate: bool) -> Any:
    from memdiver.engine.consensus_service import ALLOCATOR_OFF, build_consensus
    return build_consensus(list(view_paths), alignment=regime, frames=frames,
                           propagate=propagate, member_slabs=True, allocator=ALLOCATOR_OFF)


def _rank(cm: Any, classes: Sequence[Any]) -> Any:
    from memdiver.engine.candidate_pipeline import (ENTROPY_FROM_ALL, ORDER_RANK,
                                                    reduce_search_space)
    return reduce_search_space(cm.variance, cm.reference_bytes, cm.num_dumps,
                               classes=list(classes), order=ORDER_RANK,
                               entropy_from=ENTROPY_FROM_ALL, member_data=cm.member_slabs,
                               object_rows=cm.object_rows or None)


def _share_index(image_ctx: ImageContext, pids: Sequence[int],
                 cm: Any = None) -> rules.ShareClassIndex:
    """Frame share classes of the members, classified together (one walk).

    A ``frames="private"`` consensus already classified these pids through the open
    views and carries it as ``cm.frame_classification``: reuse that walk, else classify.
    """
    from memdiver.core.image.page_sharing import classify_processes
    result = (getattr(cm, "frame_classification", None)
              or classify_processes(image_ctx, list(pids)))
    spans: Dict[int, List[rules.ClassSpan]] = {pid: [] for pid in pids}
    for page in result.classification.pages:
        if page.member in spans:
            spans[page.member].append((page.va, page.length, page.share_class))
    return rules.ShareClassIndex([spans[pid] for pid in pids])


def _region_row(region: Any, cm: Any, pids: Sequence[int], index: rules.ShareClassIndex,
                invariant: bool) -> Dict[str, Any]:
    first = [cm.slab_to_va(i, region.offset) for i in range(len(pids))]
    last = [cm.slab_to_va(i, region.offset + region.length - 1) for i in range(len(pids))]
    classes = rules.region_share_classes(index, first, last)
    row = region.to_dict()
    row["slab_offset"] = row.pop("offset")
    row["taxonomy"] = rules.taxonomy_label(classes, invariant)
    row["members"] = [{"pid": pid, "va": va if va >= 0 else None,
                       "va_hex": hex(va) if va >= 0 else None, "share_class": cls,
                       "va_last": end if end >= 0 else None}
                      for pid, va, end, cls in zip(pids, first, last, classes)]
    return row


def _labelled(result: Any, cm: Any, pids: Sequence[int], index: rules.ShareClassIndex,
              invariant: bool) -> List[Dict[str, Any]]:
    return [_region_row(r, cm, pids, index, invariant) for r in result.regions]


def _long_term(cm: Any, pids: Sequence[int], index: rules.ShareClassIndex,
               top: int) -> Dict[str, Any]:
    """The invariant high-entropy regions private in every member (the second pass)."""
    from memdiver.core.variance import ByteClass
    rows = _labelled(_rank(cm, [ByteClass.INVARIANT]), cm, pids, index, invariant=True)
    private = [r for r in rows if r["taxonomy"] == rules.TAXONOMY_LONG_TERM]
    return {"num_regions": len(private), "excluded_not_private": len(rows) - len(private),
            "regions": private[:top]}


def _taxonomy_counts(rows: Sequence[Dict[str, Any]]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for row in rows:
        counts[row["taxonomy"]] = counts.get(row["taxonomy"], 0) + 1
    return counts


def _non_invariant_classes() -> List[Any]:
    from memdiver.core.variance import ByteClass
    return [ByteClass.STRUCTURAL, ByteClass.POINTER, ByteClass.KEY_CANDIDATE]


def _differential(image_ctx: ImageContext, view_paths: Sequence[str], pids: Sequence[int],
                  decision: rules.RegimeDecision, frames: str, propagate: bool,
                  top: int) -> Dict[str, Any]:
    """Consensus + both ranking passes + taxonomy; the payload's analysis half."""
    clock = time.perf_counter()
    cm = _build(view_paths, decision.regime, frames, propagate)
    built = time.perf_counter()
    result = _rank(cm, _non_invariant_classes())
    index = _share_index(image_ctx, pids, cm)
    candidates = _labelled(result, cm, pids, index, invariant=False)
    long_term = _long_term(cm, pids, index, top)
    return {"alignment": cm.alignment_report.to_dict(),
            "class_counts": cm.classification_counts(), "size": cm.size,
            "stages": result.stages.to_dict(), "thresholds": dict(result.thresholds),
            "num_candidates": len(candidates), "candidates": candidates[:top],
            "taxonomy_counts": _taxonomy_counts(candidates),
            "per_process_long_term": long_term,
            "timings": {"consensus_seconds": round(built - clock, 3),
                        "rank_seconds": round(time.perf_counter() - built, 3)}}


def sibling_diff_result(image_path: str, isf: Optional[str] = None,
                        comm: Optional[str] = None, pids: Optional[List[int]] = None,
                        group: Optional[int] = None, include_parent: bool = False,
                        frames: str = FRAMES_PRIVATE, top: int = DEFAULT_TOP,
                        align_by: str = rules.ALIGN_BY_AUTO, propagate: bool = True,
                        case_dir: Optional[str] = None) -> "ServiceResult":
    """Differential over the sibling processes of one image: ranked candidates per member VA.

    Select the group by ``comm`` (the only group of that comm with >= 2 members),
    ``pids`` (members, taken as given) or ``group`` (index into ``image_siblings`` groups
    for the same ``comm`` / ``include_parent``). Members default to sessions/workers; the
    listener and intermediates join with ``include_parent``. The regime is module_relative
    for every shape (``regime`` reports the shape and reason; ``align_by=virtual_address``
    overrides). Returns the group, the alignment report
    (with the propagation/precedence block), the top ``top`` candidates (non-invariant
    classes, entropy over all members) with per-member VA, share class, score, class
    counts, ``propagation`` path/state and a ``taxonomy`` label, and the
    ``per_process_long_term`` regions (invariant, high entropy, private in every member).
    """
    _validate(top, frames, align_by)
    _require_selector(comm, pids, group)
    from memdiver.core.image.siblings import discover_siblings
    started = time.perf_counter()
    image = _image_file(image_path)
    image_ctx, profile = _profiled_context(image, isf)
    found = discover_siblings(image_ctx, comm=comm or None, include_parent=include_parent)
    index, chosen = rules.select_group(found.groups, pids=pids, group=group,
                                       include_parent=include_parent)
    members = rules.select_members(chosen, pids=pids, include_parent=include_parent)
    decision = rules.choose_regime(chosen.shape, rules.layouts_differ(chosen, members),
                                   align_by)
    views = [image_open_view_result(str(image), "process", pid, isf, case_dir)
             .payload["view_path"] for pid in members]
    analysis = _differential(image_ctx, views, members, decision, frames, propagate, top)
    analysis["timings"].update(discover_seconds=round(found.seconds, 3),
                               total_seconds=round(time.perf_counter() - started, 3))
    return ServiceResult.ok({
        "image": str(image), "capture_id": file_sha256(image), "isf": profile.isf,
        "profile_origin": profile.origin,
        "selector": {"comm": comm or None, "pids": list(pids) if pids else None,
                     "group": group, "include_parent": include_parent},
        "group": _group_row(index, chosen), "members": _member_rows(chosen, members, views),
        "regime": decision.to_dict(), "frames": frames, "propagate": propagate,
        "entropy_from": "all", "classes": ["structural", "pointer", "key_candidate"],
        "top": top, **analysis})


__all__ = ["DEFAULT_TOP", "sibling_diff_result"]

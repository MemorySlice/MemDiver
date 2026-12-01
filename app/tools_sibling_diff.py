"""Compare sibling processes in one memory image.

Create a process view for each selected member. Use module-relative
alignment by default. Compare private frames and propagate pointers
by default. Rank non-invariant regions using entropy across all
members. A separate pass reports invariant, high-entropy regions
with private frames in every member.

Ranks and taxonomy labels describe candidates. Inspect the recorded
member addresses and alignment evidence before interpreting them.
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from memdiver.app.tools_image import _image_file, _profiled_context, image_open_view_result
from memdiver.core.image import sibling_diff as rules
from memdiver.core.image.context import ImageContext, file_sha256
from memdiver.core.image.private_frames import FRAMES_PRIVATE, validate_frames_choice
from memdiver.core.service_errors import CapabilityError, ErrorCategory
from memdiver.core.service_result import ServiceResult

#: Candidates returned per list by default.
DEFAULT_TOP = 50
#: Warning code: ``propagate=True`` on members that cannot propagate (a native ``.msl``); the
#: differential ran without propagation (``details.cause`` = the build's refusal code).
PROPAGATION_SKIPPED = "discover.propagation_skipped"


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


def _windows_isf(isf: Optional[str]) -> Optional[Path]:
    """The resolved ISF when it is a Windows kernel profile, else None (the Linux path)."""
    from memdiver.app.tools_image import _isf_file
    from memdiver.core.image.isf_os import is_windows_isf
    path = _isf_file(isf)
    return path if is_windows_isf(path) else None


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


def _build_propagating(view_paths: Sequence[str], regime: str, frames: str,
                       propagate: bool) -> Tuple[Any, Optional[CapabilityError]]:
    """The consensus and, when the members cannot propagate, the build's refusal.

    A ``propagate=True`` build refused with ``consensus.propagation_unavailable`` (a
    native ``.msl`` aligns by module + offset) is rebuilt without propagation rather
    than refusing valid members; any other refusal is raised. The refusal comes from
    the build's own regime check, before any consensus work, so the sources are
    opened a second time only on that fallback.
    """
    from memdiver.engine.consensus_propagation import PROPAGATION_UNAVAILABLE
    if not propagate:
        return _build(view_paths, regime, frames, False), None
    try:
        return _build(view_paths, regime, frames, True), None
    except CapabilityError as refusal:
        if refusal.code != PROPAGATION_UNAVAILABLE:
            raise
        return _build(view_paths, regime, frames, False), refusal


def _propagation_skipped(refusal: CapabilityError, regime: str) -> Dict[str, Any]:
    return {"code": PROPAGATION_SKIPPED, "severity": "warning",
            "message": "pointer propagation skipped, the differential ran without it: %s"
                       % refusal.message,
            "details": {"cause": refusal.code, "align_by": regime}}


def _rank(cm: Any, classes: Sequence[Any]) -> Any:
    from memdiver.engine.candidate_pipeline import (ENTROPY_FROM_ALL, ORDER_RANK,
                                                    reduce_search_space)
    return reduce_search_space(cm.variance, cm.reference_bytes, cm.num_dumps,
                               classes=list(classes), order=ORDER_RANK,
                               entropy_from=ENTROPY_FROM_ALL, member_data=cm.member_slabs,
                               object_rows=cm.object_rows or None)


def _share_index(image_ctx: ImageContext, pids: Sequence[int],
                 cm: Any = None) -> rules.ShareClassIndex:
    """Index frame sharing for the selected members.

    Reuse an existing consensus classification, or classify the members
    together if needed.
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
    """Rank invariant regions with high entropy and private frames in every member."""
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


ShareIndexOf = Callable[[Any], rules.ShareClassIndex]


def _rank_members(paths: Sequence[str], ids: Sequence[int], regime: str, frames: str,
                 propagate: bool, top: int, share_index: Optional[ShareIndexOf] = None,
                 long_term: bool = False) -> Dict[str, Any]:
    """The N-member differential: build, rank, label, and report the payload fields.

    *ids* name the members in the candidate rows (pids, or dump indexes). *share_index*
    maps the consensus to the members' frame-sharing classes (None: unclassified);
    *long_term* adds the invariant private regions (``per_process_long_term``).
    Propagation follows :func:`_build_propagating`; ``propagate_effective`` and a
    :data:`PROPAGATION_SKIPPED` entry in ``warnings`` report a fallback.
    """
    clock = time.perf_counter()
    cm, refusal = _build_propagating(paths, regime, frames, propagate)
    built = time.perf_counter()
    result = _rank(cm, _non_invariant_classes())
    index = share_index(cm) if share_index else rules.ShareClassIndex([[] for _ in ids])
    candidates = _labelled(result, cm, ids, index, invariant=False)
    analysis = {"alignment": cm.alignment_report.to_dict(),
                "class_counts": cm.classification_counts(), "size": cm.size,
                "stages": result.stages.to_dict(), "thresholds": dict(result.thresholds),
                "num_candidates": len(candidates), "candidates": candidates[:top],
                "taxonomy_counts": _taxonomy_counts(candidates),
                "propagate_effective": propagate and refusal is None,
                "warnings": [] if refusal is None else [_propagation_skipped(refusal, regime)]}
    if long_term:
        analysis["per_process_long_term"] = _long_term(cm, ids, index, top)
    analysis["timings"] = {"consensus_seconds": round(built - clock, 3),
                           "rank_seconds": round(time.perf_counter() - built, 3)}
    return analysis


def sibling_diff_result(image_path: str, isf: Optional[str] = None,
                        comm: Optional[str] = None, pids: Optional[List[int]] = None,
                        group: Optional[int] = None, include_parent: bool = False,
                        frames: str = FRAMES_PRIVATE, top: int = DEFAULT_TOP,
                        align_by: str = rules.ALIGN_BY_AUTO, propagate: bool = True,
                        case_dir: Optional[str] = None, symbol_dirs: Sequence[str] = (),
                        threads: bool = False) -> "ServiceResult":
    """Compare one sibling group and return candidates with per-member addresses.

    Select by process name, explicit PIDs, or group index. Include the
    listener and intermediate parents with *include_parent*. Use
    *align_by* to override the default module-relative regime.

    The response includes alignment evidence, candidate scores and
    frame-sharing classes, and a separate list of invariant private
    regions. Each ranked list is limited to *top* entries. Process views
    are saved to the requested case or the default image-named case.

    A Windows kernel ISF (``metadata.windows``) routes to
    :func:`memdiver.app.windows_sibling_diff.windows_sibling_diff_result`:
    the members become ``.msl`` slices written by vol with that ISF plus the
    ``vol -s`` *symbol_dirs*; *threads* also writes each thread's registers into
    the slices (discover's thread-rooted pairing needs them). Linux ignores both.

    Members that cannot propagate run without it (``propagate_effective`` and a
    ``discover.propagation_skipped`` warning say so).
    """
    _validate(top, frames, align_by)
    _require_selector(comm, pids, group)
    windows = _windows_isf(isf)
    if windows is not None:
        from memdiver.app.windows_sibling_diff import windows_sibling_diff_result
        return windows_sibling_diff_result(
            _image_file(image_path), windows, comm=comm, pids=pids, group=group,
            include_parent=include_parent, top=top, align_by=align_by, propagate=propagate,
            case_dir=case_dir, symbol_dirs=symbol_dirs, threads=threads)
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
    analysis = _rank_members(views, members, decision.regime, frames, propagate, top,
                            share_index=lambda cm: _share_index(image_ctx, members, cm),
                            long_term=True)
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


__all__ = ["DEFAULT_TOP", "PROPAGATION_SKIPPED", "sibling_diff_result"]

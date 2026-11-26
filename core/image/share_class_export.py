"""Prepare a process's frame-share classes for Memory Slice export.

Classify pages relative to the selected member set. Keep the most
recent group result so a series of exports from the same image
and profile can reuse it.
"""

from __future__ import annotations

import logging
import threading
from typing import Any, Dict, Hashable, List, NamedTuple, Optional, Sequence, Tuple

from memdiver.core.service_errors import CapabilityError
from memdiver.msl.share_classes import MemberFrameClasses

logger = logging.getLogger(__name__)

_cache_lock = threading.Lock()
_last_group: Dict[Hashable, Any] = {}


class _ClassifiedGroup(NamedTuple):
    """A group classification plus its pages bucketed by member (built once per walk)."""

    result: Any
    pages_by_member: Dict[int, List[Any]]


def member_pid_set(pid: int, share_pids: Optional[Sequence[int]]) -> Tuple[int, ...]:
    """The member set in order: ``share_pids`` with ``pid`` added when missing."""
    members = [int(p) for p in (share_pids or ())]
    if pid not in members:
        members.insert(0, pid)
    return tuple(dict.fromkeys(members))


def member_frame_classes(image_ctx: Any, source: Any, pid: int,
                         share_pids: Optional[Sequence[int]] = None,
                         ) -> Optional[MemberFrameClasses]:
    """``pid``'s classified pages within its member set, or ``None`` without frame data.

    ``None`` when the image has no kernel profile, the walk is refused, or ``pid`` shares
    its address space with an earlier member (its pages are that member's).
    """
    if not getattr(image_ctx, "has_kernel", False):
        return None
    members = member_pid_set(pid, share_pids)
    try:
        result, pages_by_member = _classified_group(image_ctx, members, _adapters(source, pid))
    except CapabilityError as exc:
        logger.warning("share classes of pid %d not recorded: %s", pid, exc)
        return None
    classified = tuple(int(m) for m in result.classification.accounting)
    if pid not in classified:
        logger.warning("pid %d shares its address space with pid %s: no share classes",
                       pid, result.same_address_space.get(pid))
        return None
    return MemberFrameClasses(classified, list(pages_by_member.get(pid, ())))


def _adapters(source: Any, pid: int) -> Dict[int, Any]:
    from memdiver.core.image.adapters import ProcessAdapter
    adapter = getattr(source, "open_adapter", None)
    return {pid: adapter} if isinstance(adapter, ProcessAdapter) else {}


def _group_key(image_ctx: Any, members: Tuple[int, ...]) -> Hashable:
    return (str(getattr(image_ctx, "image_path", "")), str(getattr(image_ctx, "isf_path", "")),
            id(image_ctx), members)


def _classified_group(image_ctx: Any, members: Tuple[int, ...],
                      adapters: Dict[int, Any]) -> _ClassifiedGroup:
    from memdiver.core.image.page_sharing import classify_processes
    key = _group_key(image_ctx, members)
    with _cache_lock:
        if key in _last_group:
            return _last_group[key]
    result = classify_processes(image_ctx, list(members), adapters)
    group = _ClassifiedGroup(result, _pages_by_member(result.classification.pages))
    with _cache_lock:
        _last_group.clear()
        _last_group[key] = group
    return group


def _pages_by_member(pages: Sequence[Any]) -> Dict[int, List[Any]]:
    """``{member pid: its pages, in classification order}``."""
    buckets: Dict[int, List[Any]] = {}
    for page in pages:
        buckets.setdefault(page.member, []).append(page)
    return buckets


def clear_cache() -> None:
    """Drop the kept group classification (tests; memory)."""
    with _cache_lock:
        _last_group.clear()

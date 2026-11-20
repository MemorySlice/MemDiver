"""``frames="private"`` from extracted ``.msl`` files alone, no image needed (plan R14).

An ``.msl`` extracted from a full image (process extraction, the sibling-diff export)
carries the ``memdiver.shareclass/1`` block: each page's frame share class
relative to the member set it was classified with. This module turns that block into the
:data:`~memdiver.core.image.private_frames.ClassSpan` list that
:class:`~memdiver.core.image.private_frames.PrivateFrameSource` takes, so the private-frame
restriction works on the ``.msl`` without reopening the image.

The classes are relative to the block's member set: :func:`classify_msl_sources` refuses
files whose blocks were classified against different sets, or that hold one process twice.
"""

from __future__ import annotations

from typing import Any, List, Sequence

from memdiver.core.image.private_frames import (
    FRAMES_UNAVAILABLE,
    ClassSpan,
    PrivateFrameSource,
)
from memdiver.core.service_errors import CapabilityError, ErrorCategory
from memdiver.msl.share_classes import ShareClassMap, class_spans


def _unavailable(reason: str) -> None:
    from memdiver.core.image import private_frames as _pf
    _pf._unavailable(reason, "these .msl files")


def msl_share_class_map(source: Any) -> ShareClassMap:
    """The share-class block of an open ``.msl`` source (``CapabilityError`` when absent)."""
    get_reader = getattr(source, "get_reader", None)
    share_map = get_reader().share_classes() if get_reader is not None else None
    if share_map is None:
        _unavailable(f"{getattr(source, 'path', source)} has no verified share-class block "
                     f"(extract it from an image with a kernel profile)")
    return share_map


def msl_class_spans(source: Any) -> List[ClassSpan]:
    """``(va, length, share_class)`` spans of an open ``.msl`` source, from its block."""
    return class_spans(msl_share_class_map(source))


def private_frame_source_from_msl(source: Any) -> PrivateFrameSource:
    """``source`` (an open ``.msl``) restricted to its private frames, block only."""
    return PrivateFrameSource(source, msl_class_spans(source))


def single_member_hint(maps: Sequence[ShareClassMap]) -> str:
    """``"; hint: ..."`` when a block names only its own process, else ``""``.

    A block classified against its process alone calls every page that no other process of
    the image maps "private", so it cannot separate private from shared frames within a group.
    """
    lone = sorted(int(m.subject_pid) for m in maps if len(tuple(m.member_pids)) <= 1)
    if not lone:
        return ""
    return (f"; hint: the block of pid(s) {lone} names only its own process, so it cannot "
            f"separate private from shared frames within the group: re-extract the members "
            f"together as one group (a group extract that classifies every member against "
            f"the whole sibling set, or the sibling differential's .msl export)")


def classify_msl_sources(sources: Sequence[Any]) -> List[List[ClassSpan]]:
    """A ``FrameClassifier`` over N extracted ``.msl`` files of one sibling group.

    Every block must name the same member set, and each file a different member of it.
    """
    maps = [msl_share_class_map(src) for src in sources]
    member_sets = {frozenset(m.member_pids) for m in maps}
    if len(member_sets) != 1:
        _unavailable("the .msl files were classified against different member sets: "
                     f"{sorted(sorted(s) for s in member_sets)}"
                     f"{single_member_hint(maps)}")
    subjects = [m.subject_pid for m in maps]
    if len(set(subjects)) != len(subjects) or not set(subjects) <= next(iter(member_sets)):
        _unavailable(f"each .msl must hold a different member of the set; got pids {subjects}")
    return [class_spans(m) for m in maps]

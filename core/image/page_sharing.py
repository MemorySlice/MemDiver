"""Classify frame sharing across process address spaces in one image.

Use the same frame classification logic as the Volatility plugin.
Track which task IDs share one address space. Preserve shared
frames in the classification so callers can inspect group data.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Dict, Mapping, Optional, Sequence, Set

from memdiver.core.image.adapters import ProcessAdapter
from memdiver.core.image.context import ImageContext
from memdiver.vol3plugins.memdiver.frames import (  # noqa: F401 - re-exported API
    PRIVATE_CLASSES,
    SHARE_CLASSES,
    SHARED_CLASSES,
    ClassifiedPage,
    FrameClassification,
    PageFrame,
    account,
    PteRules,
    classify_frames,
    page_frames,
    pages_at,
    private_ratio,
    pte_rules_for_kernel,
    rules_for_image,
    zero_page_pfns,
)


@dataclass
class SiblingFrames:
    """Classification of a set of sibling processes plus how it was obtained."""

    classification: FrameClassification
    walk_seconds: Dict[int, float]
    #: pids dropped because an earlier member has the same ``mm`` (thread / vfork child).
    same_address_space: Dict[int, int] = field(default_factory=dict)

    @property
    def accounting(self) -> Dict[Any, Dict[str, int]]:
        return self.classification.accounting

    def reduction(self, pid: int) -> float:
        """Return the fraction of the process resident bytes classified as private."""
        return private_ratio(self.accounting[pid])


def classify_processes(image_ctx: ImageContext, pids: Sequence[int],
                       adapters: Optional[Mapping[int, ProcessAdapter]] = None
                       ) -> SiblingFrames:
    """Walk and classify ``pids`` of one image as one sibling group.

    Tasks sharing an ``mm`` are one member (the first pid wins): two views of one address
    space would otherwise make every page look shared. ``adapters`` (pid -> an existing
    :class:`ProcessAdapter`) are reused with their cached VMAs and ``page_frames()``; a pid
    without one gets a new adapter.
    """
    adapters = adapters or {}
    members: Dict[Any, Any] = {}
    seconds: Dict[int, float] = {}
    seen: Dict[int, int] = {}
    duplicates: Dict[int, int] = {}
    for pid in pids:
        adapter = adapters.get(pid) or ProcessAdapter(image_ctx, pid)
        mm = adapter.mm_address()
        if mm in seen:
            duplicates[pid] = seen[mm]
            continue
        seen[mm] = pid
        adapter.vmas()  # VMA listing (name resolution) is not part of the page walk
        started = time.perf_counter()
        members[pid] = adapter.page_frames()
        seconds[pid] = time.perf_counter() - started
    return SiblingFrames(classify_frames(members, kernel_zero_pfns(image_ctx),
                                         kernel_pte_rules(image_ctx)), seconds,
                         duplicates)


def kernel_pte_rules(image_ctx: ImageContext) -> PteRules:
    """The PTE rules of the image's kernel (SavedDirty only on 6.6+; unknown kernel: off)."""
    if not image_ctx.has_kernel:
        return pte_rules_for_kernel("")
    with image_ctx.lock:
        return rules_for_image(image_ctx.context, image_ctx.kernel)


def kernel_zero_pfns(image_ctx: ImageContext) -> Set[int]:
    """Frames of the zero page(s) of the image's kernel (empty when there is no profile)."""
    if not image_ctx.has_kernel:
        return set()
    with image_ctx.lock:
        return zero_page_pfns(image_ctx.context, image_ctx.kernel)


"""Select, align, and classify sibling processes from one image.

N sibling processes of ONE image stand in for N captures. This module holds the
decisions that need no image, so they are testable with plain values:

* **Group and member selection** (:func:`select_group`, :func:`select_members`) over the
  groups :func:`memdiver.core.image.siblings.discover_siblings` found. Members default to
  the sessions/workers (roles ``child`` / ``standalone``); the listener and the
  intermediates (e.g. OpenSSH monitors) join only with ``include_parent``.
  An explicit PID list uses its supplied order after duplicates are removed.
* **The alignment regime** (:func:`choose_regime`): ``module_relative`` (+ pointer
  propagation) for EVERY shape (user decision R3: on capture v2b it ranks the forked
  dropbear MAC keys 5/4, against 12/6 under ``virtual_address``). The shape is still
  reported with a reason code: ``forked`` members could also be aligned by VA;
  ``independent`` / ``mixed`` members were exec'd separately, so a common VA is a
  coincidence even when ASLR is off (capture v2c lineage L1). ``align_by`` overrides.
* **The taxonomy of a ranked region** (:class:`ShareClassIndex`, :func:`taxonomy_label`)
  from the members' frame share classes: ``session_secret_candidate`` (private in every
  member, varies), ``per_process_long_term`` (private, invariant across members),
  ``group_tier`` (in a frame shared between members), ``unclassified`` (no VA / class).
"""

from __future__ import annotations

import bisect
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from memdiver.core.region_align import ALIGNMENT_MODULE_RELATIVE, ALIGNMENT_VIRTUAL_ADDRESS
from memdiver.core.service_errors import CapabilityError, ErrorCategory
from memdiver.vol3plugins.memdiver import sibling_shape as rule

#: ``align_by`` values the sibling differential accepts (process views are VA-capable).
ALIGN_BY_AUTO = "auto"
ALIGN_BY_CHOICES = (ALIGN_BY_AUTO, ALIGNMENT_VIRTUAL_ADDRESS, ALIGNMENT_MODULE_RELATIVE)

#: Roles analysed by default: sessions / workers / independent daemons.
DEFAULT_MEMBER_ROLES = frozenset({rule.ROLE_CHILD, rule.ROLE_STANDALONE})

TAXONOMY_SESSION_SECRET = "session_secret_candidate"  # nosec B105 -- taxonomy label, not a credential
TAXONOMY_LONG_TERM = "per_process_long_term"
TAXONOMY_GROUP_TIER = "group_tier"
TAXONOMY_UNCLASSIFIED = "unclassified"

#: Why a regime was chosen (stable codes; ``explanation`` carries the prose).
REASON_FORKED = "forked_module_relative_default"
REASON_SEPARATE_EXEC = "separate_exec"
REASON_SEPARATE_EXEC_SAME_LAYOUT = "separate_exec_identical_layout"
REASON_CONFLICT_TIE_BREAK = "conflict_no_lineage_decision"
REASON_EXPLICIT = "explicit"

#: ``(va, length, share_class)`` of one classified stretch of a member's address space.
ClassSpan = Tuple[int, int, str]


def _error(message: str, code: str,
           category: ErrorCategory = ErrorCategory.INVALID_INPUT) -> CapabilityError:
    return CapabilityError(message, category=category, code=f"sibling_diff.{code}")


# -- group / member selection -----------------------------------------------------------

def _analysed_pids(group: Any) -> List[int]:
    return [m.facts.pid for m in group.members if m.analysed]


def default_member_pids(group: Any, include_parent: bool) -> List[int]:
    """Analysed members, minus listener/intermediates unless ``include_parent``."""
    return [m.facts.pid for m in group.members
            if m.analysed and (include_parent or m.role in DEFAULT_MEMBER_ROLES)]


def _group_summary(index: int, group: Any) -> str:
    return f"#{index} {group.shape} {group.identity[:16]} pids={_analysed_pids(group)}"


def select_group(groups: Sequence[Any], *, pids: Optional[Sequence[int]] = None,
                 group: Optional[int] = None, include_parent: bool = False
                 ) -> Tuple[int, Any]:
    """``(index, group)`` named by a group index, a pid list, or (comm) the only candidate."""
    if group is not None:
        if not 0 <= group < len(groups):
            raise _error(f"group {group} out of range: {len(groups)} sibling group(s) found",
                         "group_out_of_range", ErrorCategory.NOT_FOUND)
        if pids:
            _require_members(groups[group], pids, "pids_not_in_one_group")
        return group, groups[group]
    if pids:
        return _group_of_pids(groups, pids)
    usable = [(i, g) for i, g in enumerate(groups)
              if len(default_member_pids(g, include_parent)) >= 2]
    if not usable:
        raise _error("no sibling group with at least 2 members matches the selection",
                     "no_group", ErrorCategory.NOT_FOUND)
    if len(usable) > 1:
        listed = "; ".join(_group_summary(i, g) for i, g in usable)
        raise _error(f"{len(usable)} sibling groups match; pick one with group= or pids=: "
                     f"{listed}", "ambiguous_group")
    return usable[0]


def _group_of_pids(groups: Sequence[Any], pids: Sequence[int]) -> Tuple[int, Any]:
    wanted = set(pids)
    for index, group in enumerate(groups):
        if wanted <= {m.facts.pid for m in group.members}:
            return index, group
    raise _error(f"pids {sorted(wanted)} are not all members of one sibling group",
                 "pids_not_in_one_group", ErrorCategory.NOT_FOUND)


def _require_members(group: Any, pids: Sequence[int], code: str) -> None:
    """Every pid must be an ANALYSED member of ``group`` (else a coded error, not a KeyError)."""
    analysed = set(_analysed_pids(group))
    missing = sorted(set(pids) - analysed)
    if missing:
        raise _error(f"pids {missing} are not analysed members of the selected sibling "
                     f"group (analysed: {sorted(analysed)})", code, ErrorCategory.NOT_FOUND)


def select_members(group: Any, *, pids: Optional[Sequence[int]] = None,
                   include_parent: bool = False) -> List[int]:
    """Select at least two distinct analyzed PIDs.

    Keep the supplied PID order, or use the members of the default roles
    when the caller supplies no PIDs.
    """
    if pids:
        _require_members(group, pids, "pids_not_in_group")
    chosen = list(dict.fromkeys(pids)) if pids else default_member_pids(group, include_parent)
    if len(chosen) < 2:
        raise _error(f"a differential needs at least 2 members, the selection has "
                     f"{len(chosen)}: {chosen}", "too_few_members", ErrorCategory.PRECONDITION)
    return chosen


def layout_signature(member: Any) -> Tuple[int, ...]:
    """``(start_code, mmap_base, start_stack, start_brk)`` of one member."""
    return (*member.facts.aslr, member.facts.start_brk)


def layouts_differ(group: Any, pids: Sequence[int]) -> bool:
    """Check whether the selected members have more than one address-space layout."""
    by_pid = {m.facts.pid: m for m in group.members}
    return len({layout_signature(by_pid[p]) for p in pids}) > 1


# -- the regime --------------------------------------------------------------------------

@dataclass(frozen=True)
class RegimeDecision:
    """The alignment regime of one differential and why it was chosen."""

    regime: str
    reason: str
    explanation: str
    shape: str
    layouts_differ: bool
    align_by: str = ALIGN_BY_AUTO

    def to_dict(self) -> Dict[str, Any]:
        return {"regime": self.regime, "reason": self.reason,
                "explanation": self.explanation, "shape": self.shape,
                "layouts_differ": self.layouts_differ, "align_by": self.align_by}


#: The default regime for EVERY shape (user decision R3, 2026-11-13): measured on capture
#: v2b, module_relative + propagation ranks the forked dropbear MAC keys 5/4 against 12/6
#: under virtual_address. VA stays available via ``align_by="virtual_address"``.
DEFAULT_REGIME = ALIGNMENT_MODULE_RELATIVE

_DEFAULT_NOTE = ("the default regime is module_relative (+ pointer propagation) for every "
                 "shape; pass align_by=virtual_address to compare raw addresses")


def _shape_note(shape: str, differ: bool) -> Tuple[str, str]:
    """``(reason, what the shape says)`` -- reported, it no longer picks the regime."""
    if shape == rule.FORKED:
        return (REASON_FORKED, "forked members share the parent's layout and its "
                "allocation history up to fork(), so virtual_address would also align them")
    if shape in (rule.INDEPENDENT, rule.MIXED):
        if differ:
            return (REASON_SEPARATE_EXEC, f"{shape} members were exec'd separately and "
                    f"their layouts differ")
        return (REASON_SEPARATE_EXEC_SAME_LAYOUT, f"{shape} members were exec'd separately; "
                f"their layouts are identical (ASLR off?), but equal addresses still hold "
                f"unrelated allocation histories, so virtual_address would be wrong")
    return (REASON_CONFLICT_TIE_BREAK, f"shape {shape}: the lineage evidence does not "
            f"decide (layouts {'differ' if differ else 'identical'})")


def validate_align_by(align_by: str) -> None:
    """Reject an ``align_by`` outside :data:`ALIGN_BY_CHOICES` (``sibling_diff.invalid_align_by``)."""
    if align_by not in ALIGN_BY_CHOICES:
        raise _error(f"align_by={align_by!r} is not one of {ALIGN_BY_CHOICES}",
                     "invalid_align_by")


def choose_regime(shape: str, differ: bool, align_by: str = ALIGN_BY_AUTO) -> RegimeDecision:
    """The regime for a group of ``shape`` (``align_by`` other than auto overrides it)."""
    validate_align_by(align_by)
    reason, note = _shape_note(shape, differ)
    text = f"{_DEFAULT_NOTE}; {note}"
    if align_by != ALIGN_BY_AUTO:
        text = f"align_by={align_by} requested explicitly; the default is {DEFAULT_REGIME} " \
               f"({text})"
        return RegimeDecision(align_by, REASON_EXPLICIT, text, shape, differ, align_by)
    return RegimeDecision(DEFAULT_REGIME, reason, text, shape, differ, align_by)


# -- taxonomy ----------------------------------------------------------------------------

class ShareClassIndex:
    """Share class at a VA, per member (bisect over the member's classified spans)."""

    def __init__(self, spans_per_member: Sequence[Iterable[ClassSpan]]) -> None:
        self._spans = [sorted(spans) for spans in spans_per_member]
        self._starts = [[s[0] for s in spans] for spans in self._spans]

    def share_class(self, member: int, va: int) -> Optional[str]:
        """The share class of ``va`` in member ``member``, or ``None`` (unclassified)."""
        if va < 0:
            return None
        spans, starts = self._spans[member], self._starts[member]
        i = bisect.bisect_right(starts, va) - 1
        if i >= 0 and va < spans[i][0] + spans[i][1]:
            return spans[i][2]
        return None


def region_share_classes(index: ShareClassIndex, first_vas: Sequence[int],
                         last_vas: Sequence[int]) -> List[Optional[str]]:
    """Report a member's class when both endpoint bytes have that class.

    Return ``None`` when the classes differ or are both unknown.
    The check examines the two endpoints of each region.
    """
    out: List[Optional[str]] = []
    for member, (first, last) in enumerate(zip(first_vas, last_vas)):
        head, tail = index.share_class(member, first), index.share_class(member, last)
        out.append(head if head == tail else None)
    return out


def taxonomy_label(share_classes: Sequence[Optional[str]], invariant: bool) -> str:
    """The taxonomy of a region from its per-member share classes."""
    from memdiver.vol3plugins.memdiver.frames import PRIVATE_CLASSES, SHARED_CLASSES
    if any(c in SHARED_CLASSES for c in share_classes):
        return TAXONOMY_GROUP_TIER
    if share_classes and all(c in PRIVATE_CLASSES for c in share_classes):
        return TAXONOMY_LONG_TERM if invariant else TAXONOMY_SESSION_SECRET
    return TAXONOMY_UNCLASSIFIED


__all__ = [
    "ALIGN_BY_AUTO", "ALIGN_BY_CHOICES", "DEFAULT_MEMBER_ROLES", "RegimeDecision",
    "ShareClassIndex", "TAXONOMY_GROUP_TIER", "TAXONOMY_LONG_TERM",
    "TAXONOMY_SESSION_SECRET", "TAXONOMY_UNCLASSIFIED", "choose_regime",
    "default_member_pids", "layout_signature", "layouts_differ", "region_share_classes",
    "select_group", "select_members", "taxonomy_label", "validate_align_by",
]

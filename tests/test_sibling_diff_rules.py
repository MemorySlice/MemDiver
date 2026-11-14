"""Pure rules of the in-image sibling differential (core/image/sibling_diff.py, plan R3).

Group/member selection, the regime chosen from the sibling SHAPE (never VA for a
separately exec'd group, even with identical layouts: capture v2c lineage L1), and the
taxonomy of a region from its members' frame share classes. No image needed.
"""

from types import SimpleNamespace

import pytest

from memdiver.core.image import sibling_diff as R
from memdiver.core.service_errors import CapabilityError, ErrorCategory

LAYOUT_A = (0x5555_0000_0000, 0x7F00_0000_0000, 0x7FFF_0000_0000)
LAYOUT_B = (0x6666_0000_0000, 0x7E00_0000_0000, 0x7FFE_0000_0000)


def member(pid, role="child", analysed=True, layout=LAYOUT_A, brk=0x5555_1000_0000):
    facts = SimpleNamespace(pid=pid, ppid=1, comm="x", aslr=layout, start_brk=brk)
    return SimpleNamespace(facts=facts, role=role, analysed=analysed)


def group(shape, *members, identity="b1d"):
    return SimpleNamespace(shape=shape, members=list(members), identity=identity)


FORKED = group("forked", member(10, "listener", analysed=False), member(11), member(12))
MIXED = group("mixed", member(20, "listener", analysed=False),
              member(21, "intermediate"), member(22, "child", layout=LAYOUT_B),
              member(23, "intermediate"), member(24, "child"))
SINGLE = group("single", member(30, "standalone"))


# -- selection -----------------------------------------------------------------------------

def test_default_members_are_sessions_unless_include_parent():
    assert R.default_member_pids(MIXED, include_parent=False) == [22, 24]
    assert R.default_member_pids(MIXED, include_parent=True) == [21, 22, 23, 24]
    assert R.default_member_pids(FORKED, include_parent=False) == [11, 12]


def test_select_group_by_index_pids_and_unique_comm():
    groups = [SINGLE, FORKED, MIXED]
    assert R.select_group(groups, group=2) == (2, MIXED)
    assert R.select_group(groups, pids=[22, 24]) == (2, MIXED)
    assert R.select_group([SINGLE, FORKED]) == (1, FORKED)


def test_select_group_errors_carry_codes():
    cases = [
        (dict(groups=[FORKED], group=3), "sibling_diff.group_out_of_range", ErrorCategory.NOT_FOUND),
        (dict(groups=[FORKED, MIXED], pids=[11, 22]), "sibling_diff.pids_not_in_one_group",
         ErrorCategory.NOT_FOUND),
        (dict(groups=[SINGLE]), "sibling_diff.no_group", ErrorCategory.NOT_FOUND),
        (dict(groups=[FORKED, MIXED]), "sibling_diff.ambiguous_group", ErrorCategory.INVALID_INPUT),
    ]
    for kwargs, code, category in cases:
        groups = kwargs.pop("groups")
        with pytest.raises(CapabilityError) as err:
            R.select_group(groups, **kwargs)
        assert (err.value.code, err.value.category) == (code, category)
    with pytest.raises(CapabilityError) as err:
        R.select_group([FORKED, MIXED])
    assert "#0 forked" in err.value.message and "#1 mixed" in err.value.message


def test_select_members_explicit_pids_dedup_and_minimum():
    assert R.select_members(MIXED, pids=[24, 21, 24]) == [24, 21]
    assert R.select_members(MIXED) == [22, 24]
    with pytest.raises(CapabilityError) as err:
        R.select_members(SINGLE)
    assert err.value.code == "sibling_diff.too_few_members"
    assert err.value.category == ErrorCategory.PRECONDITION


def test_layouts_differ_over_the_selected_members_only():
    assert R.layouts_differ(MIXED, [22, 24]) is True
    assert R.layouts_differ(MIXED, [21, 24]) is False
    assert R.layout_signature(MIXED.members[2]) == (*LAYOUT_B, 0x5555_1000_0000)


# -- regime --------------------------------------------------------------------------------

@pytest.mark.parametrize("shape,differ,reason", [
    ("forked", False, R.REASON_FORKED),
    ("forked", True, R.REASON_FORKED),
    ("independent", True, R.REASON_SEPARATE_EXEC),
    ("independent", False, R.REASON_SEPARATE_EXEC_SAME_LAYOUT),
    ("mixed", True, R.REASON_SEPARATE_EXEC),
    ("conflict", True, R.REASON_CONFLICT_TIE_BREAK),
    ("conflict", False, R.REASON_CONFLICT_TIE_BREAK),
])
def test_default_regime_is_module_relative_for_every_shape(shape, differ, reason):
    """User decision R3: module_relative (+ propagation) for every shape, forked included;
    the shape and a reason are still reported."""
    decision = R.choose_regime(shape, differ)
    assert (decision.regime, decision.reason) == ("module_relative", reason)
    assert "recommended" not in decision.to_dict()
    assert "default regime is module_relative" in decision.explanation
    assert decision.shape == shape


def test_aslr_off_independent_group_never_silently_gets_va():
    """v2c L1: two separate execs under ``setarch -R`` have identical layouts; auto VA
    would align them by address. The decision stays module_relative and says why."""
    decision = R.choose_regime("independent", False)
    assert decision.regime == "module_relative"
    assert decision.reason == R.REASON_SEPARATE_EXEC_SAME_LAYOUT
    assert "identical" in decision.explanation and "virtual_address would be wrong" in decision.explanation
    assert decision.to_dict()["layouts_differ"] is False


def test_explicit_align_by_overrides_and_keeps_the_recommendation():
    decision = R.choose_regime("forked", False, "virtual_address")
    assert (decision.regime, decision.reason, decision.align_by) == (
        "virtual_address", R.REASON_EXPLICIT, "virtual_address")
    assert "the default is module_relative" in decision.explanation
    with pytest.raises(CapabilityError) as err:
        R.choose_regime("forked", False, "file_offset")
    assert err.value.code == "sibling_diff.invalid_align_by"


# -- taxonomy ------------------------------------------------------------------------------

def test_share_class_index_bisects_per_member():
    index = R.ShareClassIndex([[(0x2000, 0x1000, "shared_file"), (0x1000, 0x1000, "private_dirty")],
                               [(0x1000, 0x2000, "private_clean")]])
    assert index.share_class(0, 0x1800) == "private_dirty"
    assert index.share_class(0, 0x2fff) == "shared_file"
    assert index.share_class(0, 0x3000) is None and index.share_class(0, 0x800) is None
    assert index.share_class(1, 0x2abc) == "private_clean"
    assert index.share_class(1, -1) is None


def test_region_share_classes_reject_a_boundary_crossing():
    index = R.ShareClassIndex([[(0x1000, 0x1000, "private_dirty"),
                                (0x2000, 0x1000, "shared_lineage")]])
    assert R.region_share_classes(index, [0x1100], [0x11ff]) == ["private_dirty"]
    assert R.region_share_classes(index, [0x1f00], [0x2010]) == [None]


@pytest.mark.parametrize("classes,invariant,label", [
    (["private_dirty", "private_clean"], False, R.TAXONOMY_SESSION_SECRET),
    (["private_dirty", "private_file_cow"], True, R.TAXONOMY_LONG_TERM),
    (["private_dirty", "shared_lineage"], False, R.TAXONOMY_GROUP_TIER),
    (["shmem", None], True, R.TAXONOMY_GROUP_TIER),
    (["private_dirty", None], False, R.TAXONOMY_UNCLASSIFIED),
    (["zero", "zero"], False, R.TAXONOMY_UNCLASSIFIED),
    ([], False, R.TAXONOMY_UNCLASSIFIED),
])
def test_taxonomy_label(classes, invariant, label):
    assert R.taxonomy_label(classes, invariant) == label


# -- pid validation (review batch B, finding 1) ----------------------------------------------

def test_group_index_with_pids_of_another_group_is_a_coded_error():
    with pytest.raises(CapabilityError) as err:
        R.select_group([FORKED, MIXED], group=0, pids=[22, 24])
    assert err.value.code == "sibling_diff.pids_not_in_one_group"
    assert R.select_group([FORKED, MIXED], group=1, pids=[22, 24]) == (1, MIXED)


def test_select_members_rejects_foreign_and_unanalysed_pids():
    for pids in ([11, 22], [10, 11], [11, 99]):  # foreign / unanalysed listener / unknown
        with pytest.raises(CapabilityError) as err:
            R.select_members(FORKED, pids=pids)
        assert err.value.code == "sibling_diff.pids_not_in_group"
        assert err.value.category == ErrorCategory.NOT_FOUND

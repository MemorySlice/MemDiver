"""frames.py kernel-gated PTE semantics: SavedDirty (bit 58) only on 6.6+, soft-dirty never dirty."""
import logging

import pytest

pytest.importorskip("volatility3")

from memdiver.vol3plugins.memdiver import frames as F  # noqa: E402

PRESENT_RW = F.PTE_PRESENT | F.PTE_RW


def _classify(entry, rules=None):
    vma = F.VmaInfo(0, 0x2000, 0, False)
    frame = F.PageFrame(0, 4096, 0x42, entry, 4096, F.RESIDENT)
    args = () if rules is None else (set(), rules)
    return F.classify_frames({1: [(vma, frame)]}, *args).pages[0]


@pytest.mark.parametrize("release,expected", [
    ("6.8.0-136-generic", True), ("6.6.0", True), ("6.19.10-arch1-1", True),
    ("6.5.13-1-pve", False), ("5.15.0-173-generic", False), ("4.19.0-27-amd64", False),
    ("3.10.0-1160.el7.x86_64", False), ("", False), ("garbage", False),
])
def test_saved_dirty_gate_by_kernel_release(release, expected):
    assert F.pte_rules_for_kernel(release).saved_dirty is expected


def test_unknown_kernel_names_itself_and_known_names_the_release():
    assert F.pte_rules_for_kernel("").source == "kernel unknown"
    assert F.pte_rules_for_kernel("6.8.0-136-generic").source == "6.8.0-136-generic"


def test_saved_dirty_bit_is_dirty_only_when_the_rule_is_on():
    entry = F.PTE_PRESENT | F.PTE_SAVED_DIRTY
    assert F.entry_is_dirty(entry, saved_dirty=True)
    assert not F.entry_is_dirty(entry, saved_dirty=False)


def test_soft_dirty_is_never_dirty():
    entry = PRESENT_RW | F.PTE_SOFT_DIRTY
    assert not F.entry_is_dirty(entry, True) and not F.entry_is_dirty(entry, False)


def test_hardware_dirty_is_dirty_under_both_rules():
    entry = PRESENT_RW | F.PTE_DIRTY
    assert F.entry_is_dirty(entry, True) and F.entry_is_dirty(entry, False)


def test_classification_follows_the_rules_for_a_saved_dirty_page():
    entry = F.PTE_PRESENT | F.PTE_SAVED_DIRTY
    assert _classify(entry, F.pte_rules_for_kernel("6.8.0")).dirty
    assert not _classify(entry, F.pte_rules_for_kernel("5.15.0")).dirty
    assert _classify(entry, F.LEGACY_RULES).dirty  # the pre-gate rules, only when asked for


def test_omitted_rules_never_apply_saved_dirty():
    """Bit 58 is _PAGE_DEVMAP on 4.x-6.5: a caller that names no kernel must not read it as dirty."""
    entry = F.PTE_PRESENT | F.PTE_SAVED_DIRTY
    assert not _classify(entry).dirty
    assert not F.entry_is_dirty(entry)
    assert F.SAFE_RULES.saved_dirty is False
    assert _classify(F.PTE_PRESENT | F.PTE_DIRTY).dirty  # hardware Dirty still counts


def test_the_applied_rules_are_logged(caplog):
    with caplog.at_level(logging.INFO, logger=F.vollog.name):
        _classify(PRESENT_RW, F.pte_rules_for_kernel("5.4.0-216-generic"))
    assert "saved-dirty(bit58)=off" in caplog.text and "soft-dirty(bit11)=ignored" in caplog.text


class _VoidTypedKernel:
    """A kernel whose ISF has ``huge_zero_pfn`` but no type for it: ``int()`` of a Void object fails."""

    def has_symbol(self, name):
        return name == "huge_zero_pfn"

    def object_from_symbol(self, name):
        return object()  # int(object()) -> TypeError, as int(Void) does


def test_huge_zero_pfn_with_an_untyped_symbol_is_unknown_not_fatal():
    assert F._huge_zero_pfn(_VoidTypedKernel()) is None

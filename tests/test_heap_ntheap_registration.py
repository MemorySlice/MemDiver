"""The Windows NT heap registered beside the segment heap: selection and ranking.

A process with BOTH heap kinds must report the one ``PEB.ProcessHeap`` names;
with the PEB unreachable, a segment heap wins a 1.0 tie on registry priority.
Synthetic data only (see :mod:`tests._heap_winheap_fixtures`).
"""

from __future__ import annotations

import pytest

from memdiver.cli._shared import ALLOCATOR_CHOICES
from memdiver.core.dump_source import open_dump
from memdiver.heap import registry
from memdiver.heap.allocators import ntheap
from memdiver.heap.analyze import parse_allocator_hint
from memdiver.heap.detect import detect_in_context, rank_candidates
from memdiver.heap.model import AllocatorKind
from memdiver.heap.registry import DetectContext, get_allocator, registered_allocators
from tests import _heap_winheap_fixtures as WF
from tests.test_heap_segheap_gating import LINUX_FIXTURES, _write_linux_msl

NT, SEG = AllocatorKind.NTHEAP, AllocatorKind.SEGMENT_HEAP


@pytest.fixture
def restore_registry():
    registered_allocators()
    saved = dict(registry._ALLOCATOR_REGISTRY)  # noqa: SLF001
    yield
    registry._ALLOCATOR_REGISTRY.clear()  # noqa: SLF001
    registry._ALLOCATOR_REGISTRY.update(saved)  # noqa: SLF001


def _scores(ctx):
    return {c.kind: c.score for c in rank_candidates(ctx)}


# -- registration ------------------------------------------------------------------------


def test_nt_heap_value_follows_the_segment_heap_spelling():
    assert NT.value == "nt_heap" and SEG.value == "segment_heap"
    assert ntheap.NTHEAP_ALLOCATOR_KIND is NT
    assert ntheap.DESCRIPTOR_OVERRIDES == {NT: (ntheap.probe_ntheap, ntheap.parse_ntheap)}


def test_nt_heap_is_registered_and_selectable():
    desc = get_allocator(NT)
    assert desc is not None and desc.parse is ntheap.parse_ntheap
    assert not desc.partial and not desc.opt_in and desc.reduce_ready
    assert desc.levels == frozenset({"L0", "L1", "L2", "L3"})
    assert "nt_heap" in ALLOCATOR_CHOICES
    assert parse_allocator_hint("nt_heap") is NT


def test_nt_heap_ranks_below_the_segment_heap_on_priority():
    order = [d.kind for d in registered_allocators()]
    assert get_allocator(NT).priority < get_allocator(SEG).priority
    assert order.index(SEG) < order.index(NT)


# -- ranking a process with both heap kinds ---------------------------------------------------


@pytest.mark.parametrize("nt_size", [WF.SMALL_NT_HEAP, WF.BIG_NT_HEAP], ids=["small", "big"])
def test_segment_process_heap_wins_even_beside_a_big_nt_heap(nt_size):
    ctx = WF.windows_process(nt_size=nt_size, process_heap="segment")
    scores = _scores(ctx)
    assert scores[SEG] == 1.0 and scores[NT] == ntheap.SMALL_HEAPS_WEIGHT
    assert detect_in_context(ctx).best is SEG


@pytest.mark.parametrize("nt_size", [WF.SMALL_NT_HEAP, WF.BIG_NT_HEAP], ids=["small", "big"])
def test_nt_process_heap_wins(nt_size):
    ctx = WF.windows_process(nt_size=nt_size, process_heap="nt")
    scores = _scores(ctx)
    assert scores[NT] == 1.0 and scores[SEG] < 1.0
    assert detect_in_context(ctx).best is NT


def test_unreachable_peb_tie_goes_to_the_segment_heap():
    ctx = WF.windows_process(nt_size=WF.BIG_NT_HEAP, process_heap=None)
    candidates = rank_candidates(ctx)
    assert {c.kind: c.score for c in candidates[:2]} == {SEG: 1.0, NT: 1.0}
    assert candidates[0].kind is SEG
    assert detect_in_context(ctx).best is SEG


def test_unreachable_peb_small_nt_heap_scores_half():
    ctx = WF.windows_process(nt_size=WF.SMALL_NT_HEAP, process_heap=None)
    assert _scores(ctx)[NT] == ntheap.SMALL_HEAPS_WEIGHT


# -- Linux / Android regression -----------------------------------------------------------


@pytest.mark.parametrize("name", sorted(LINUX_FIXTURES))
def test_linux_fixtures_score_zero_and_other_scores_are_unchanged(
        tmp_path, name, restore_registry):
    build, os_type, module = LINUX_FIXTURES[name]
    path = _write_linux_msl(tmp_path / f"{name}.msl", build(), os_type, module)
    with open_dump(path) as src:
        with_nt = _scores(DetectContext(src))
        verdict = detect_in_context(DetectContext(src)).best
    registry.unregister_allocator(NT)
    with open_dump(path) as src:
        without = _scores(DetectContext(src))
        verdict_without = detect_in_context(DetectContext(src)).best
    assert with_nt.pop(NT) == 0.0
    assert with_nt == without and verdict is verdict_without

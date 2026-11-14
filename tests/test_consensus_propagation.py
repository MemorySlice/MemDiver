"""Pointer-propagated object rows in the consensus (R2 step 2), synthetic.

The fake processes are those of ``tests/test_pointer_alignment.py``: a module
with a writable data page (the roots), a ``[heap]`` whose objects sit at
member-specific offsets, at member-specific bases.
"""

from __future__ import annotations

import numpy as np
import pytest

from memdiver.core.module_relative import AlignmentVma, ModuleRelativeKeyer
from memdiver.core.service_errors import CapabilityError
from memdiver.core.variance import classify_variance
from memdiver.engine.consensus import AlignmentReport, ConsensusVector, _drops_heap_keys
from memdiver.engine.consensus_propagation import (
    DEFAULT_DROP_HEAP_KEYS, DEFAULT_PROPAGATION_DEPTH, PROPAGATION_UNAVAILABLE,
    ObjectRowIndex, PropagatedRow, propagate_into)
from memdiver.engine.object_consensus import append_object_rows
from memdiver.core.region_align import AlignedSlice
from tests.test_pointer_alignment import PAGE, _chain, _Proc, _procs


def _base_cm(procs, rows):
    """A positional build of *rows* = ``[(attr, length)]`` per process."""
    cm = ConsensusVector()
    cm.num_dumps = len(procs)
    layout, off = [], 0
    for attr, length in rows:
        layout.append((off, length, [getattr(p, attr) for p in procs]))
        off += length
    cm.msl_layout = layout
    cm.size = off
    cm.variance = np.zeros(off, dtype=np.float32)
    cm.reference_bytes = bytes(off)
    return cm


def _propagate(cm, procs, **kw):
    report = propagate_into(cm, procs, member_factory=lambda p: p.member(), **kw)
    cm.classifications = classify_variance(cm.variance, None)
    return report


def test_paired_objects_are_appended_after_the_positional_slab():
    procs = _procs(3)
    vas = _chain(procs, [64, 32])
    for p, v in zip(procs, vas):
        p.heap[v[1] - p.heap_va + 16:v[1] - p.heap_va + 32] = bytes([p.shift % 251 + 1]) * 16
    cm = _base_cm(procs, [("data_va", PAGE)])
    report = _propagate(cm, procs)
    assert cm.size == PAGE + 96
    assert [(r.slab_offset, r.length, r.depth) for r in cm.object_rows] == [
        (PAGE, 64, 1), (PAGE + 64, 32, 2)]
    assert cm.msl_layout[1:] == [(PAGE, 64, [v[0] for v in vas]),
                                 (PAGE + 64, 32, [v[1] for v in vas])]
    assert report["slab_start"] == PAGE and report["rows"] == 2
    assert cm.alignment_report.propagation is report
    # Each member's own VA of the second object resolves to the appended row.
    for i, v in enumerate(vas):
        classes = cm.class_window_va(i, v[1], 32)
        assert classes[:16] == [0] * 16 and min(classes[16:]) > 0


def test_freed_targets_are_rows_after_the_in_use_ones_and_not_followed():
    procs = _procs()
    for p in procs:
        free = p.obj(0x100, 64, "free")
        p.root(0x10, free)
        p.put(free + 0x8, p.obj(0x300, 32))
        p.root(0x18, p.obj(0x500, 48))
    cm = _base_cm(procs, [("data_va", PAGE)])
    _propagate(cm, procs)
    assert [(r.state, r.length) for r in cm.object_rows] == [("in_use", 48), ("free", 64)]
    assert cm.alignment_report.propagation["stale_rows"] == 1


def test_targets_the_positional_slab_already_pairs_are_skipped():
    procs = [_Proc(i, shift=0) for i in range(2)]
    _chain(procs, [64])
    # heap pages positional: the object sits at one slab offset in both members
    cm = _base_cm(procs, [("data_va", PAGE), ("heap_va", PAGE)])
    report = _propagate(cm, procs)
    assert cm.object_rows == [] and cm.size == 2 * PAGE
    assert report["rejected"]["already_aligned"] == 1


def test_propagation_report_defaults_and_the_report_pin():
    assert DEFAULT_PROPAGATION_DEPTH == 5 and DEFAULT_DROP_HEAP_KEYS is True
    assert "propagation" not in AlignmentReport().to_dict()
    assert AlignmentReport(propagation={"pairs": 1}).to_dict()["propagation"] == {"pairs": 1}
    assert ConsensusVector().object_rows == [] and ConsensusVector().member_slabs is None


def test_heap_keys_are_dropped_only_with_propagation():
    assert _drops_heap_keys(False, None) is False
    assert _drops_heap_keys(False, True) is False
    assert _drops_heap_keys(True, None) is DEFAULT_DROP_HEAP_KEYS
    assert _drops_heap_keys(True, False) is False


def test_keyer_heap_keys_opt_out():
    vmas = [AlignmentVma(0x1000, 0x3000, "[heap]", False, True, "rw-")]
    assert ModuleRelativeKeyer(vmas)(0x1010) == "heap:+0x000000000010"
    assert ModuleRelativeKeyer(vmas, heap_keys=False)(0x1010) is None


def test_propagate_on_a_flat_build_is_refused(tmp_path):
    from memdiver.core.dump_source import open_dump
    paths = []
    for i in range(2):
        path = tmp_path / f"d{i}.dump"
        path.write_bytes(bytes([i]) * 4096)
        paths.append(path)
    sources = [open_dump(p) for p in paths]
    for src in sources:
        src.open()
    with pytest.raises(CapabilityError) as err:
        ConsensusVector().build_from_sources(sources, propagate=True)
    assert err.value.code == PROPAGATION_UNAVAILABLE


def test_append_object_rows_shifts_rows_and_drops_coordinate_caches():
    cm = ConsensusVector()
    cm.size, cm.variance, cm.reference_bytes = 4, np.ones(4, np.float32), b"abcd"
    cm.msl_layout = [(0, 4, [0x10, 0x20])]
    cm._va_index_cache = {0: ["stale"]}
    slc = AlignedSlice(key="k", page_offset=0, page_size=2, source_vaddrs=[0x90, 0xA0],
                       data=[b"\x00\x00", b"\x00\x08"])
    segments = append_object_rows(cm, [slc])
    assert cm.msl_layout[-1] == (4, 2, [0x90, 0xA0]) and segments[0].slab_offset == 4
    assert cm.reference_bytes == b"abcd\x00\x00" and cm.size == 6
    assert cm.variance.tolist() == [1, 1, 1, 1, 0, 16] and cm._va_index_cache == {}


def test_object_row_index_names_every_overlapped_row():
    rows = [PropagatedRow(100, 32, "mod:a -> +0x8", 1, "in_use", "allocator"),
            PropagatedRow(132, 16, "mod:a -> +0x10", 2, "free", "allocator")]
    index = ObjectRowIndex(rows)
    hits = index.annotate(120, 20)
    assert [(h["path"], h["object_offset"], h["overlap"], h["state"]) for h in hits] == [
        ("mod:a -> +0x8", 20, 12, "in_use"), ("mod:a -> +0x10", 0, 8, "free")]
    assert index.annotate(0, 100) is None


def test_new_keyword_defaults_are_pinned_off():
    import inspect

    from memdiver.engine.candidate_pipeline import reduce_search_space
    from memdiver.engine.consensus_service import build_consensus

    def defaults(fn):
        return {k: p.default for k, p in inspect.signature(fn).parameters.items()}
    assert {k: defaults(build_consensus)[k] for k in ("propagate", "drop_heap_keys",
                                                      "member_slabs")} == {
        "propagate": False, "drop_heap_keys": None, "member_slabs": False}
    src = defaults(ConsensusVector.build_from_sources)
    assert (src["propagate"], src["propagation_depth"], src["drop_heap_keys"]) == (
        False, None, None)
    red = defaults(reduce_search_space)
    assert (red["entropy_from"], red["member_data"], red["object_rows"]) == (
        "first", None, None)


def test_the_va_walk_finds_a_positional_row_behind_a_later_starting_object_row():
    # Member 1's object row starts INSIDE its positional page row: the walk
    # must still visit the page row for an address past the object row.
    cm = ConsensusVector()
    cm.num_dumps, cm.size = 2, PAGE + 64
    cm.msl_layout = [(0, PAGE, [0x10000, 0x10000]), (PAGE, 64, [0x50000, 0x10100])]
    cm.variance = np.zeros(cm.size, dtype=np.float32)
    cm.reference_bytes = bytes(cm.size)
    hits = list(cm._walk_va_window(1, 0x10200, 8))
    assert [(n, slab) for _w, n, slab, _r in hits] == [(8, 0x200)]
    both = list(cm._walk_va_window(1, 0x10110, 8))
    assert sorted(slab for _w, _n, slab, _r in both) == [0x110, PAGE + 0x10]

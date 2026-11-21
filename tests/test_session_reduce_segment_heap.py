"""The Windows segment heap feeds the incremental session reduce automatically.

``consensus-begin --size N --allocator auto`` + ``consensus-add`` on a Windows
``.msl`` now records segment-heap projections (it used to record
``unsupported_allocator``: the segment heap was not reduce-ready), and
``search-reduce`` merges them under every heap policy. The NT heap stays out of
the session reduce: no real process whose process heap is an NT heap has been
checked yet.

Synthetic only: four Windows ``.msl`` dumps built from
:mod:`tests._heap_segheap_fixtures` differ only in 48 planted bytes inside one
busy LFH block; the NT-only dumps carry a process-heap-sized NT heap image from
:mod:`tests._heap_winheap_fixtures`. Every VA and byte is invented.
"""

import json
import random
import sys
from types import SimpleNamespace

import numpy as np
import pytest

from memdiver.app import _pipeline_heap
from memdiver.app import welford_heap as wh
from memdiver.cli import _build_parser, main
from memdiver.cli._shared import (CONSENSUS_BEGIN_ALLOCATOR_CHOICES,
                                  SEARCH_REDUCE_ALLOCATOR_CHOICES)
from memdiver.core.dump_source import open_dump
from memdiver.core.service_errors import CapabilityError, ErrorCategory
from memdiver.engine.candidate_heap import user_data_mask
from memdiver.engine.consensus_heap import _flat_map
from memdiver.heap import analyze as heap_analyze
from tests import _heap_segheap_fixtures as F
from tests import _heap_winheap_fixtures as WF
from tests.test_heap_segheap_gating import _write_windows_msl

N_DUMPS = 4
#: The planted block: the fifth block of the first (busy-every-other) LFH subsegment.
PLANT_BLOCK, PLANT_LEN = 4, 48
#: Thresholds at which the planted random bytes form one region.
REDUCE_FLAGS = ["--min-variance", "100", "--entropy-threshold", "3"]


@pytest.fixture(autouse=True)
def _fresh_heap_cache():
    heap_analyze.clear_heap_cache()
    yield
    heap_analyze.clear_heap_cache()


# -- fixtures ---------------------------------------------------------------------------


def _planted_va(heap: F.SegHeapBuilder) -> int:
    sub, size, _count, first_block = heap.placed.lfh[0]
    return sub + first_block + PLANT_BLOCK * size


def _segment_heap_msl(path, seed):
    """A Windows ``.msl`` with the standard segment heap and a planted block."""
    mem = F.SparseMemory()
    heap = F.standard_heap(mem)
    rng = random.Random(seed)
    mem.write(_planted_va(heap), bytes(rng.randrange(256) for _ in range(PLANT_LEN)))
    return _write_windows_msl(path, mem), _planted_va(heap)


def _nt_heap_msl(path):
    """A Windows ``.msl`` whose only heap is a process-heap-sized NT heap."""
    mem = F.SparseMemory()
    WF.copy_into(mem, WF.nt_heap_image(WF.BIG_NT_HEAP))
    return _write_windows_msl(path, mem)


@pytest.fixture
def windows_dumps(tmp_path):
    return [_segment_heap_msl(tmp_path / f"win{i}.msl", i)[0] for i in range(N_DUMPS)]


@pytest.fixture
def plant_offset(tmp_path):
    """Flat-view offset of the planted block (identical in every dump)."""
    path, va = _segment_heap_msl(tmp_path / "probe.msl", 0)
    with open_dump(path) as source:
        smap = _flat_map(source, _view_size(path))
        return int(smap.project_points(np.array([va], dtype=np.uint64))[0])


@pytest.fixture
def nt_dumps(tmp_path):
    return [_nt_heap_msl(tmp_path / f"nt{i}.msl") for i in range(2)]


def _view_size(path) -> int:
    with open_dump(path) as source:
        return len(source.read_all())


# -- helpers ----------------------------------------------------------------------------


def _run(monkeypatch, capsys, argv):
    monkeypatch.setattr(sys, "argv", ["memdiver", *argv])
    with pytest.raises(SystemExit) as exc:
        main()
    return exc.value.code, capsys.readouterr()


def _session(monkeypatch, capsys, tmp_path, dumps, allocator="auto"):
    state = tmp_path / "session" / f"{allocator}.json"
    code, captured = _run(monkeypatch, capsys, [
        "consensus-begin", "--state", str(state), "--size", str(_view_size(dumps[0])),
        "--allocator", allocator])
    assert code == 0, captured.err
    for dump in dumps:
        code, captured = _run(monkeypatch, capsys,
                              ["consensus-add", "--state", str(state), str(dump)])
        assert code == 0, captured.err
    return state


def _reduce(monkeypatch, capsys, state, dumps, out, *extra):
    return _run(monkeypatch, capsys, [
        "search-reduce", "--state", str(state), "--reference-dump", str(dumps[0]),
        "-o", str(out), *REDUCE_FLAGS, *extra])


def _payload(monkeypatch, capsys, state, dumps, out, *extra):
    code, captured = _reduce(monkeypatch, capsys, state, dumps, out, *extra)
    assert code == 0, captured.err
    return json.loads(out.read_text())


def _covers(region, offset, length=PLANT_LEN):
    return region["offset"] <= offset and offset + length <= region["offset"] + region["length"]


# -- registration -----------------------------------------------------------------------


def test_segment_heap_is_reduce_ready_and_a_session_allocator_choice():
    # Was: reduce_ready_allocators() == ("cpython", "ptmalloc2") and neither
    # --allocator list offered segment_heap (WININT, 2026-11-21).
    assert "segment_heap" in _pipeline_heap.reduce_ready_allocators()
    assert "segment_heap" in SEARCH_REDUCE_ALLOCATOR_CHOICES
    assert "segment_heap" in CONSENSUS_BEGIN_ALLOCATOR_CHOICES
    parser = _build_parser()
    assert parser.parse_args(["search-reduce", "--state", "s", "--reference-dump", "r",
                              "-o", "o", "--allocator", "segment_heap"]
                             ).allocator == "segment_heap"
    assert parser.parse_args(["consensus-begin", "--state", "s", "--size", "16",
                              "--allocator", "segment_heap"]).allocator == "segment_heap"


def test_auto_resolves_a_windows_msl_to_segment_heap(windows_dumps):
    with open_dump(windows_dumps[0]) as source:
        kind, info = wh.resolve_allocator(source, "auto")
    assert kind == "segment_heap"
    assert info["detected"]["best"] == "segment_heap"
    assert "status" not in info


def test_explicit_segment_heap_is_accepted_without_a_warning(windows_dumps):
    with open_dump(windows_dumps[0]) as source:
        kind, info = wh.resolve_allocator(source, "segment_heap")
    assert kind == "segment_heap" and "warning" not in info


# -- session path -----------------------------------------------------------------------


def test_session_records_segment_heap_projections(windows_dumps, tmp_path,
                                                  monkeypatch, capsys):
    state = _session(monkeypatch, capsys, tmp_path, windows_dumps)
    records = json.loads(state.read_text())["heap"]["dumps"]
    assert [r["status"] for r in records] == ["ok"] * N_DUMPS
    assert {r["allocator"] for r in records} == {"segment_heap"}
    assert {r["detected"]["best"] for r in records} == {"segment_heap"}
    assert all(r["chunk_count"] > 0 and r["file"] for r in records)
    out = tmp_path / "final.json"
    code, captured = _run(monkeypatch, capsys,
                          ["consensus-finalize", "--state", str(state), "-o", str(out)])
    assert code == 0, captured.err
    assert json.loads(out.read_text())["heap"]["status_counts"] == {"ok": N_DUMPS}


@pytest.mark.parametrize("policy", ["annotate", "mask", "user_data"])
def test_search_reduce_uses_the_session_segment_heap(policy, windows_dumps, plant_offset,
                                                     tmp_path, monkeypatch, capsys):
    state = _session(monkeypatch, capsys, tmp_path, windows_dumps)
    payload = _payload(monkeypatch, capsys, state, windows_dumps, tmp_path / "c.json",
                       "--heap-policy", policy)
    heap = payload["heap"]
    assert payload["heap_status"] == heap["status"] == "ok"
    assert heap["source"] == "session" and heap["allocator"] == "segment_heap"
    assert {r["allocator"] for r in heap["per_dump"]} == {"segment_heap"}
    assert any(_covers(r, plant_offset) for r in payload["regions"])


def test_user_data_keeps_the_planted_block_and_counts_the_dropped_bytes(
        windows_dumps, plant_offset, tmp_path, monkeypatch, capsys):
    state = _session(monkeypatch, capsys, tmp_path, windows_dumps)
    payload = _payload(monkeypatch, capsys, state, windows_dumps, tmp_path / "c.json",
                       "--heap-policy", "user_data")
    assert "heap_outside_user_data" in payload["stages"]
    planted = [r for r in payload["regions"] if _covers(r, plant_offset)]
    assert planted and all(r["heap"]["chunk"] for r in planted)


def test_explicit_segment_heap_session_matches_auto(windows_dumps, tmp_path,
                                                   monkeypatch, capsys):
    regions = {}
    for allocator in ("auto", "segment_heap"):
        state = _session(monkeypatch, capsys, tmp_path, windows_dumps, allocator)
        payload = _payload(monkeypatch, capsys, state, windows_dumps,
                           tmp_path / f"{allocator}.json", "--allocator", allocator,
                           "--heap-policy", "user_data")
        assert payload["heap"]["allocator"] == "segment_heap"
        regions[allocator] = [(r["offset"], r["length"]) for r in payload["regions"]]
    assert regions["auto"] == regions["segment_heap"]


def test_heap_inputs_from_consensus_accepts_the_merged_segment_heap(
        windows_dumps, plant_offset, tmp_path, monkeypatch, capsys):
    state_path = _session(monkeypatch, capsys, tmp_path, windows_dumps)
    heap = wh.load_session_heap(json.loads(state_path.read_text()), state_path)
    assert heap.status == "ok" and heap.report["allocator"] == "segment_heap"
    runs, chunks = _pipeline_heap.heap_inputs_from_consensus(SimpleNamespace(heap=heap),
                                                             "user_data")
    assert runs is heap.runs and chunks is heap.chunks
    mask = user_data_mask(runs, _view_size(windows_dumps[0]))
    assert mask[plant_offset:plant_offset + PLANT_LEN].all()


# -- the NT heap stays out of the session reduce -------------------------------------------


def test_nt_heap_is_not_reduce_ready():
    assert "nt_heap" not in _pipeline_heap.reduce_ready_allocators()
    assert "nt_heap" not in SEARCH_REDUCE_ALLOCATOR_CHOICES
    assert "nt_heap" not in CONSENSUS_BEGIN_ALLOCATOR_CHOICES
    # user_data alone is enabled for it (an explicit batch / analyze opt-in).
    assert "nt_heap" in _pipeline_heap.USER_DATA_ALLOCATORS


@pytest.mark.parametrize("command", [
    ["search-reduce", "--state", "s", "--reference-dump", "r", "-o", "o"],
    ["consensus-begin", "--state", "s", "--size", "16"],
])
def test_parser_refuses_nt_heap_for_the_session(command, capsys):
    with pytest.raises(SystemExit):
        _build_parser().parse_args([*command, "--allocator", "nt_heap"])
    capsys.readouterr()


def test_explicit_nt_heap_is_refused_with_the_named_reason():
    with pytest.raises(CapabilityError) as exc:
        wh.begin_session_heap({}, "nt_heap")
    assert exc.value.category == ErrorCategory.INVALID_INPUT
    assert "allocator='nt_heap' cannot feed a candidate reduction" in str(exc.value)
    assert "segment_heap" in str(exc.value)


def test_auto_on_an_nt_heap_process_is_unsupported(nt_dumps):
    with open_dump(nt_dumps[0]) as source:
        kind, info = wh.resolve_allocator(source, "auto")
    assert kind is None
    assert info == {"status": "unsupported_allocator",
                    "detected": {"best": "nt_heap", "confidence": 1.0}}


def test_nt_heap_session_mask_names_the_unsupported_allocator(nt_dumps, tmp_path,
                                                              monkeypatch, capsys):
    state = _session(monkeypatch, capsys, tmp_path, nt_dumps)
    records = json.loads(state.read_text())["heap"]["dumps"]
    assert {r["status"] for r in records} == {"unsupported_allocator"}
    code, captured = _reduce(monkeypatch, capsys, state, nt_dumps, tmp_path / "c.json",
                             "--heap-policy", "mask")
    assert code != 0
    assert "unsupported_allocator: detected nt_heap" in captured.err
    assert "the reduction supports cpython, ptmalloc2, segment_heap" in captured.err
    assert not (tmp_path / "c.json").exists()
    payload = _payload(monkeypatch, capsys, state, nt_dumps, tmp_path / "a.json")
    assert payload["heap"]["status"] == "unsupported_allocator"

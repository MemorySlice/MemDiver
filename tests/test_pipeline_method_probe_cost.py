"""The pipeline-method probe stays cheap and is shared (``app.pipeline_method``).

* the per-dump probe is memoized per ``(path, size, mtime)``: a hit, and a
  miss once the size or the mtime changes; the cache is bounded;
* Go detection never runs the reachability walk (the walk raises here);
* Windows detection reads no heap block byte (only heap metadata) and counts
  exactly the blocks :func:`extract_blocks` would return;
* :meth:`VaMemory.captured` answers exactly what :meth:`VaMemory.read` would.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import List

import pytest

from memdiver.app import pipeline_method as pm
from memdiver.core.dump_source import open_dump
from memdiver.engine import winheap_block_consensus as wbc
from memdiver.heap.memory import VaMemory
from tests.fixtures.generate_winheap_msl_fixtures import write_winheap_msl_runs
from tests.test_goheap_reduce import write_go_runs


@pytest.fixture(scope="module")
def win_runs(tmp_path_factory) -> List[str]:
    return [str(p) for p in write_winheap_msl_runs(tmp_path_factory.mktemp("win"), 2)]


@pytest.fixture(scope="module")
def go_runs(tmp_path_factory) -> List[str]:
    return write_go_runs(tmp_path_factory.mktemp("go"))


@pytest.fixture
def counted_probe(monkeypatch):
    calls: List[str] = []
    real = pm._probe_dump

    def counting(path, *, full):
        calls.append(path)
        return real(path, full=full)

    monkeypatch.setattr(pm, "_probe_dump", counting)
    return calls


# -- memo ------------------------------------------------------------------------------


def test_a_second_probe_of_an_unchanged_dump_is_a_memo_hit(tmp_path, counted_probe):
    dump = tmp_path / "a.bin"
    dump.write_bytes(b"\0" * 4096)
    first = pm._dump_probe(str(dump), full=True)
    second = pm._dump_probe(str(dump), full=True)
    assert first == second and len(counted_probe) == 1
    second["format"] = "changed"  # the caller's own copy
    assert pm._dump_probe(str(dump), full=True)["format"] == first["format"]


def test_the_suggestion_and_the_run_share_one_probe(go_runs, counted_probe):
    suggested = pm.detect_pipeline_method(go_runs)
    record = pm.resolve_pipeline_method(None, go_runs)
    assert record == pm.auto_method_record(suggested)
    assert len(counted_probe) == len(go_runs)


def test_a_changed_mtime_or_size_is_a_memo_miss(tmp_path, counted_probe):
    dump = tmp_path / "a.bin"
    dump.write_bytes(b"\0" * 4096)
    pm._dump_probe(str(dump), full=False)
    stat = dump.stat()
    os.utime(dump, ns=(stat.st_atime_ns, stat.st_mtime_ns + 1_000_000_000))
    pm._dump_probe(str(dump), full=False)
    assert len(counted_probe) == 2
    with dump.open("ab") as handle:
        handle.write(b"\0")
    os.utime(dump, ns=(stat.st_atime_ns, stat.st_mtime_ns + 1_000_000_000))
    pm._dump_probe(str(dump), full=False)
    assert len(counted_probe) == 3


def test_full_and_quick_probes_are_memoized_apart(tmp_path, counted_probe):
    dump = tmp_path / "a.bin"
    dump.write_bytes(b"\0" * 64)
    assert pm._dump_probe(str(dump), full=True)["probe"] == "full"
    assert pm._dump_probe(str(dump), full=False)["probe"] == "quick"
    assert len(counted_probe) == 2


def test_a_hit_names_the_path_as_given(tmp_path, monkeypatch, counted_probe):
    dump = tmp_path / "a.bin"
    dump.write_bytes(b"\0" * 64)
    pm._dump_probe(str(dump), full=False)
    monkeypatch.chdir(tmp_path)
    assert pm._dump_probe("a.bin", full=False)["path"] == "a.bin"
    assert len(counted_probe) == 1


def test_the_memo_is_bounded(tmp_path, counted_probe):
    assert pm._probe_cached.cache_info().maxsize == 64
    for i in range(65):
        dump = tmp_path / f"d{i}.bin"
        dump.write_bytes(b"\0" * 64)
        pm._dump_probe(str(dump), full=False)
    assert pm._probe_cached.cache_info().currsize == 64
    pm._dump_probe(str(tmp_path / "d0.bin"), full=False)  # evicted: probed again
    assert len(counted_probe) == 66


def test_a_missing_dump_is_not_memoized(tmp_path, counted_probe):
    missing = str(tmp_path / "gone.msl")
    assert "error" in pm._dump_probe(missing, full=False)
    pm._dump_probe(missing, full=False)
    assert len(counted_probe) == 2 and pm._probe_cached.cache_info().currsize == 0


# -- Go: no reachability walk ------------------------------------------------------------


def test_go_detection_never_runs_the_reachability_walk(go_runs, monkeypatch):
    from memdiver.heap.allocators import golang_semantics

    def boom(*_a, **_k):
        raise AssertionError("the probe ran the Go reachability walk")

    monkeypatch.setattr(golang_semantics, "walk_from_globals", boom)
    monkeypatch.setattr(golang_semantics, "build_go_semantics", boom)
    found = pm.detect_pipeline_method(go_runs)
    assert found["method"] == pm.METHOD_GO_HEAP
    assert found["reason_code"] == pm.REASON_GO_HEAP
    assert found["dumps"][0]["runtime_metadata"] is True
    assert "error" not in found["dumps"][0]


# -- Windows: no block bytes ---------------------------------------------------------------


def _block_ranges(path: str):
    with open_dump(Path(path)) as source:
        blocks, scan = wbc.extract_blocks(source)
    return {(b.user_va, len(b.data)) for b in blocks}, scan


def test_windows_detection_reads_no_block_bytes(win_runs, monkeypatch):
    expected = {p: _block_ranges(p) for p in win_runs}
    reads = []
    real_read = VaMemory.read

    def recording(self, va, n):
        reads.append((va, n))
        return real_read(self, va, n)

    def boom(*_a, **_k):
        raise AssertionError("the probe extracted the block bytes")

    monkeypatch.setattr(VaMemory, "read", recording)
    monkeypatch.setattr(wbc, "extract_blocks", boom)
    monkeypatch.setattr(wbc, "blocks_from_layout", boom)
    found = pm.detect_pipeline_method(win_runs)
    assert found["method"] == pm.METHOD_WINDOWS_HEAP
    block_ranges = set().union(*(ranges for ranges, _scan in expected.values()))
    assert not block_ranges & set(reads)
    for row in found["dumps"]:
        _ranges, scan = expected[row["path"]]
        assert row["blocks"] == scan.blocks > 0
        assert row["heap_kinds"] == scan.heap_kinds
        assert row["allocator"] == scan.allocator
        assert "probe" not in row


def test_scan_blocks_equals_the_extract_blocks_scan(win_runs):
    for path in win_runs:
        _ranges, extracted = _block_ranges(path)
        with open_dump(Path(path)) as source:
            assert wbc.scan_blocks(source).to_dict() == extracted.to_dict()


def test_scan_from_layout_counts_an_uncaptured_block_like_blocks_from_layout(win_runs):
    from memdiver.heap.analyze import analyze_heap

    with open_dump(Path(win_runs[0])) as source:
        layout = analyze_heap(source, "auto")
        memory = VaMemory(source)
        blocks, _scan = wbc.blocks_from_layout(layout, memory.read)
        hole = blocks[0].user_va

        def read(va, n):
            return None if va == hole else memory.read(va, n)

        def captured(va, n):
            return va != hole and memory.captured(va, n)

        _blocks, by_read = wbc.blocks_from_layout(layout, read)
        assert wbc.scan_from_layout(layout, captured).to_dict() == by_read.to_dict()
        assert by_read.uncaptured_blocks >= 1


# -- VaMemory.captured -----------------------------------------------------------------------


@pytest.mark.parametrize("which", ["win", "go"])
def test_captured_answers_what_read_would(which, win_runs, go_runs):
    path = (win_runs if which == "win" else go_runs)[0]
    with open_dump(Path(path)) as source:
        memory = VaMemory(source)
        for _offset, va, length in memory._vas_runs():
            for edge in (va, va + length):
                for delta in (-4096, -16, -1, 0, 1):
                    for n in (0, 1, 8, 4096, 65536):
                        expected = memory.read(edge + delta, n) is not None
                        assert memory.captured(edge + delta, n) == expected
        assert memory.captured(-1, 8) is False
        assert memory.captured(0, -1) is False

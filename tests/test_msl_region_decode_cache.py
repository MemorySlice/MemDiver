"""A MEMORY_REGION's PageStateMap is decoded once per reader.

``decode_memory_region`` used to decode the map twice (intervals, then the
per-page list), and ``iter_region_headers`` re-read and re-decoded every
region on every pass. Now the per-page list is expanded from the intervals,
decoded regions are cached per block and shared with ``collect_regions``,
and captured-page counts come from the intervals. These tests pin both the
"decoded once" property and that every derived answer is unchanged.
"""

from __future__ import annotations

import random
from pathlib import Path
from types import SimpleNamespace

import pytest

import memdiver.msl.decoders as decoders_mod
import memdiver.msl.page_map as page_map_mod
import memdiver.msl.reader as reader_mod
from memdiver.msl.enums import CompAlgo, PageState
from memdiver.msl.page_map import PageInterval, count_captured_pages
from memdiver.msl.reader import MslReader, _captured_page_runs
from memdiver.msl.session_extract import extract_session_report
from memdiver.msl.writer import MslWriter

C, F, U, N = (PageState.CAPTURED, PageState.FAILED, PageState.UNMAPPED,
              PageState.NOT_RESIDENT)
PAGE_LOG2 = 10
PAGE = 1 << PAGE_LOG2


def _states(rng: random.Random, total: int):
    out = []
    while len(out) < total:
        out += [rng.choice((C, F, U, N))] * rng.randint(1, 12)
    return out[:total]


@pytest.fixture
def mixed_msl(tmp_path) -> Path:
    """Regions with mixed 4-state maps, odd page counts and one compressed."""
    rng = random.Random(5)
    path = tmp_path / "mixed.msl"
    writer = MslWriter(path)
    base = 0x100000
    for i, pages in enumerate((1, 3, 7, 64, 65, 301)):
        states = _states(rng, pages)
        captured = sum(1 for s in states if s == C)
        writer.add_memory_region(
            base, rng.randbytes(captured * PAGE), page_states=states,
            page_size_log2=PAGE_LOG2,
            compression=CompAlgo.ZSTD if i == 4 else CompAlgo.NONE)
        base += (pages + 4) * PAGE
    writer.add_end_of_capture()
    writer.write()
    return path


def _per_page_runs(states):
    """CAPTURED runs from the per-page list, the pre-change way."""
    runs, start = [], 0
    for i in range(1, len(states) + 1):
        if i < len(states) and states[i] == states[start]:
            continue
        if states[start] == C:
            runs.append((start, i - start))
        start = i
    return runs


def test_decode_memory_region_decodes_the_map_once(mixed_msl, monkeypatch):
    """Counted in BOTH modules: the old per-page list re-decoded via page_map."""
    calls = []
    real = page_map_mod.decode_page_intervals

    def counting(data, n):
        calls.append(n)
        return real(data, n)

    monkeypatch.setattr(decoders_mod, "decode_page_intervals", counting)
    monkeypatch.setattr(page_map_mod, "decode_page_intervals", counting)
    with MslReader(mixed_msl) as reader:
        regions = reader.collect_regions()
    assert len(calls) == len(regions) == 6
    for region in regions:
        expanded = [iv.state for iv in region.page_intervals for _ in range(iv.count)]
        assert region.page_states == expanded
        assert len(region.page_states) == region.num_pages


def test_iteration_and_collect_share_one_decode_per_region(mixed_msl, monkeypatch):
    calls = []
    real = reader_mod.decode_memory_region
    monkeypatch.setattr(reader_mod, "decode_memory_region",
                        lambda hdr, head, bo: calls.append(hdr.file_offset)
                        or real(hdr, head, bo))
    with MslReader(mixed_msl) as reader:
        first = list(reader.iter_region_headers())
        second = list(reader.iter_region_headers())
        collected = reader.collect_regions()
        third = list(reader.iter_region_headers())
    assert len(calls) == len(set(calls)) == 6
    assert first == second == third
    assert sorted(r.base_addr for r in collected) == sorted(r.base_addr for r in first)


def test_close_drops_the_decoded_region_cache(mixed_msl):
    reader = MslReader(mixed_msl)
    reader.open()
    list(reader.iter_region_headers())
    assert reader._decoded_regions
    reader.close()
    assert reader._decoded_regions == {}


def test_iteration_output_matches_a_fresh_decode(mixed_msl):
    """The cached regions equal what decoding each block afresh produces."""
    with MslReader(mixed_msl) as reader:
        cached = list(reader.iter_region_headers())
        fresh = [decoders_mod.decode_memory_region(r.block_header,
                                                   reader._region_head(r.block_header),
                                                   reader._byte_order)
                 for r in cached]
    assert cached == fresh


def test_captured_runs_and_counts_match_the_per_page_walk(mixed_msl):
    with MslReader(mixed_msl) as reader:
        regions = reader.collect_regions()
        report = extract_session_report(reader)
        index = reader.captured_run_index()
    expected_runs = [_per_page_runs(r.page_states) for r in regions]
    assert [_captured_page_runs(r) for r in regions] == expected_runs
    assert report.captured_page_count == sum(
        sum(1 for s in r.page_states if s == C) for r in regions)
    by_base = sorted(regions, key=lambda r: r.base_addr)
    assert len(index.runs) == sum(len(_per_page_runs(r.page_states)) for r in by_base)
    assert sum(run.length for run in index.runs) == PAGE * sum(
        count_captured_pages(r.page_states) for r in regions)


def test_captured_page_runs_prefers_intervals_and_falls_back_to_states():
    intervals = [PageInterval(0, 2, C), PageInterval(2, 1, F), PageInterval(3, 4, C)]
    states = [C, C, F, C, C, C, C]
    both = SimpleNamespace(page_intervals=intervals, page_states=states)
    states_only = SimpleNamespace(page_intervals=[], page_states=states)
    intervals_only = SimpleNamespace(page_intervals=intervals, page_states=[])
    assert (_captured_page_runs(both) == _captured_page_runs(states_only)
            == _captured_page_runs(intervals_only) == [(0, 2), (3, 4)])

"""``app.pipeline.heap_policy_auto``: the pipeline's effective heap policy and its fallback set."""

import json

import pytest

from memdiver.app import tools_pipeline as tp
from memdiver.app._pipeline_heap import auto_user_data_allocators
from memdiver.app.pipeline import heap_policy_auto as hpa
from memdiver.app.pipeline.run_summary import HEAP_POLICY_FIELDS, record_summary
from memdiver.engine.candidate_grid import count_region_grid
from memdiver.heap import analyze as heap_analyze
from memdiver.heap.registry import registered_allocators
from tests.test_candidate_pipeline_heap import write_corpus


@pytest.fixture(autouse=True)
def _fresh_heap_cache():
    heap_analyze.clear_heap_cache()
    yield
    heap_analyze.clear_heap_cache()


@pytest.fixture
def heap_consensus(tmp_path):
    paths, _heap = write_corpus(tmp_path / "dumps")
    return tp.consensus(dump_paths=paths, output_dir=str(tmp_path / "c"), persist_welford=True)


# -- allocator set -------------------------------------------------------------------


def test_auto_allocators_come_from_the_registry_flags():
    expected = {d.kind.value for d in registered_allocators()
                if d.reduce_ready and d.user_data_ready}
    assert set(auto_user_data_allocators()) == expected
    assert {"ptmalloc2", "golang", "cpython", "segment_heap", "nt_heap"} <= expected


def test_consensus_allocator_is_off_only_for_an_explicit_off():
    assert hpa.consensus_allocator(None) == "auto"
    assert hpa.consensus_allocator("annotate") == "auto"
    assert hpa.consensus_allocator("off") == "off"


# -- policy resolution ------------------------------------------------------------------


@pytest.mark.parametrize("n, kwargs, expected", [
    (4, {}, ("user_data", "auto_floor0")),
    (5, {}, ("user_data", "auto_floor0")),
    (10, {"min_variance": 0}, ("user_data", "auto_floor0")),
    (4, {"order": "variance"}, ("user_data", "auto_floor0")),
    (4, {"min_variance": 1.0}, ("annotate", "default")),
    (10, {}, ("annotate", "default")),
])
def test_floor_zero_on_a_user_data_heap_picks_user_data(heap_consensus, n, kwargs, expected):
    assert hpa.resolve_heap_policy(None, kwargs, n, heap_consensus["variance_path"]) == expected


@pytest.mark.parametrize("policy", ["annotate", "mask", "user_data", "off"])
def test_an_explicit_policy_always_wins(heap_consensus, policy):
    assert hpa.resolve_heap_policy(policy, {}, 4, heap_consensus["variance_path"]) == (
        policy, "explicit")


def test_no_heap_roles_stays_annotate(tmp_path):
    assert hpa.resolve_heap_policy(None, {}, 3, str(tmp_path / "variance.npy")) == (
        "annotate", "default")


def test_an_allocator_outside_the_auto_set_stays_annotate(heap_consensus, tmp_path):
    sidecar = tmp_path / "c" / "heap.json"
    block = json.loads(sidecar.read_text())
    block["per_dump"][0]["allocator"] = "jemalloc"
    sidecar.write_text(json.dumps(block))
    assert not hpa.user_data_usable(heap_consensus["variance_path"])


# -- the removed candidate set -------------------------------------------------------------


def _region(offset, length, score=1.0):
    return {"offset": offset, "length": length, "score": score}


def test_removed_set_subtracts_tested_regions_and_widens_by_the_key_size():
    regions, stats = hpa.removed_candidate_regions(
        [_region(0, 1000)], [_region(200, 300)], key_sizes=[32], stride=1,
        dump_len=1000, budget=None)
    assert [(r["offset"], r["length"]) for r in regions] == [(0, 231), (469, 531)]
    assert stats["candidates"] == count_region_grid(0, 231, [32], 1, 1000) + count_region_grid(
        469, 1000, [32], 1, 1000)
    assert stats["truncated"] is False and stats["budget"] is None


def test_removed_set_is_empty_when_everything_was_tested():
    regions, stats = hpa.removed_candidate_regions(
        [_region(100, 64)], [_region(0, 1000)], key_sizes=[32], stride=1,
        dump_len=1000, budget=None)
    assert regions == [] and stats["candidates"] == 0


def test_removed_set_goes_strongest_first_and_stops_at_the_budget():
    regions, stats = hpa.removed_candidate_regions(
        [_region(0, 100, score=0.1), _region(500, 100, score=0.9)], [],
        key_sizes=[32], stride=1, dump_len=1000, budget=80)
    assert regions[0]["offset"] == 500 and regions[0]["length"] == 100
    assert stats["candidates"] == 80 and stats["truncated"] is True
    assert regions[1]["offset"] == 0
    assert count_region_grid(0, regions[1]["length"], [32], 1, 1000) == 80 - 69


# -- merging --------------------------------------------------------------------------------


def _hit(offset, key_hex):
    return {"offset": offset, "length": 16, "key_hex": key_hex, "region_index": 0}


def test_merge_adds_only_new_keys_with_their_source(tmp_path):
    out = tmp_path / "hits.json"
    doc = {"hits": [_hit(10, "aa" * 16)], "verified_count": 1}
    fallback = {"hits": [_hit(10, "aa" * 16), _hit(500, "bb" * 16)]}
    assert hpa.merge_fallback_hits(doc, fallback, out) == (1, 1)
    merged = json.loads(out.read_text())
    assert merged["verified_count"] == 2 and merged["heap_fallback_count"] == 1
    added = [h for h in merged["hits"] if h.get("source") == "heap_fallback"]
    assert [(h["offset"], h["region_index"]) for h in added] == [(500, -1)]


def test_merge_writes_nothing_without_a_new_key(tmp_path):
    out = tmp_path / "hits.json"
    assert hpa.merge_fallback_hits({"hits": [_hit(10, "aa" * 16)]},
                                   {"hits": [_hit(40, "aa" * 16)]}, out) == (0, 0)
    assert not out.exists()


# -- persisted summary ----------------------------------------------------------------------


def test_record_summary_keeps_the_heap_policy_fields():
    summary = {"heap_policy_effective": "user_data", "heap_policy_source": "auto_floor0",
               "heap_fallback": hpa.fallback_record(True)}
    assert record_summary(summary) == {k: summary[k] for k in HEAP_POLICY_FIELDS}
    assert record_summary({}) is None

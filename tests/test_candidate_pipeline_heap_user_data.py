"""Check the user-data filter on synthetic ptmalloc2 captures.

Keep the live payload and mark the freed payload as residual.
Exclude the top-chunk span, report overlapping chunks, and
count the filter stage without changing the candidate scores.
Also check the policy refusal for an unsupported allocator.
"""

import json
import typing
from types import SimpleNamespace

import numpy as np
import pytest

from memdiver.app import _pipeline_heap, tools_keyfinders
from memdiver.core.service_errors import CapabilityError, ErrorCategory
from memdiver.engine import candidate_heap
from memdiver.engine.candidate_pipeline import (
    HEAP_POLICIES,
    HEAP_POLICY_USER_DATA,
    StageCounts,
    reduce_search_space,
)
from memdiver.engine.consensus_heap import HeapChunkIndex, HeapRoleRuns
from memdiver.heap.model import ChunkState, HeapRole
from tests.test_candidate_pipeline_heap import (  # noqa: F401 - fixtures
    STALE_LEN,
    WILD_LEN,
    _covering,
    _fresh_heap_cache,
    _reduce,
    corpus,
)

_STATE_CODES = {s: i for i, s in enumerate(ChunkState)}


def _chunks(*rows):
    """``HeapChunkIndex`` from ``(start, size, state)`` rows (sorted)."""
    return HeapChunkIndex(
        np.array([r[0] for r in rows], dtype=np.int64),
        np.array([r[1] for r in rows], dtype=np.int64),
        np.array([_STATE_CODES[r[2]] for r in rows], dtype=np.uint8),
        np.full(len(rows), 3, dtype=np.uint16))


def _runs(*rows):
    """``HeapRoleRuns`` from ``(start, length, role)`` rows (sorted, disjoint)."""
    return HeapRoleRuns(
        np.array([r[0] for r in rows], dtype=np.int64),
        np.array([r[1] for r in rows], dtype=np.int64),
        np.array([int(r[2]) for r in rows], dtype=np.uint8),
        np.full(len(rows), 3, dtype=np.uint16))


# -- the policy on the planted corpus ---------------------------------------------


def test_user_data_is_a_registered_policy():
    assert HEAP_POLICY_USER_DATA == "user_data"
    assert HEAP_POLICIES[:3] == ("off", "annotate", "mask")   # order kept
    assert HEAP_POLICIES[3] == "user_data"


def test_user_data_drops_top_keeps_key_and_stale(corpus):
    cm, spans = corpus
    result = _reduce(cm, "user_data")
    assert not _covering(result, spans["wild"])
    assert _covering(result, spans["key"])
    assert _covering(result, spans["stale"])
    kept = candidate_heap.user_data_mask(cm.heap.runs, cm.size)
    for region in result.regions:
        assert kept[region.offset:region.offset + region.length].all()
    assert result.thresholds["heap_policy"] == "user_data"


def test_user_data_stage_counter(corpus):
    cm, _spans_ = corpus
    result = _reduce(cm, "user_data")
    stages = result.to_dict()["stages"]
    assert stages["heap_outside_user_data"] == result.stages.heap_outside_user_data
    assert stages["heap_outside_user_data"] >= WILD_LEN
    assert "heap_masked" not in stages
    assert "heap_outside_user_data" not in _reduce(cm, "mask").to_dict()["stages"]
    assert "heap_outside_user_data" not in _reduce(cm, "annotate").to_dict()["stages"]


def test_user_data_flags_freed_and_lists_chunks(corpus):
    cm, spans = corpus
    result = _reduce(cm, "user_data")
    (stale,) = _covering(result, spans["stale"])
    assert stale.heap["freed"] is True
    assert stale.heap["role_counts"].get("free_data", 0) >= STALE_LEN
    assert any(c["freed"] and c["state"] == ChunkState.CACHED.value
               for c in stale.heap["chunks"])
    (key,) = _covering(result, spans["key"])
    assert key.heap["freed"] is False
    (chunk,) = key.heap["chunks"]
    assert chunk["state"] == ChunkState.IN_USE.value and chunk["freed"] is False
    assert chunk["start"] <= key.offset < chunk["start"] + chunk["size"]
    assert chunk["overlap"] == key.length
    assert "chunks" in key.to_dict()["heap"]


def test_user_data_leaves_scores_untouched(corpus):
    cm, spans = corpus
    (key,) = _covering(_reduce(cm, "user_data"), spans["key"])
    (ref,) = _covering(_reduce(cm, "annotate"), spans["key"])
    assert key.score_components.heap is None
    assert key.score == pytest.approx(ref.score)
    assert "heap" not in key.to_dict()["score_components"]


def test_other_policies_carry_no_user_data_fields(corpus):
    cm, _spans_ = corpus
    for policy in ("annotate", "mask"):
        for region in _reduce(cm, policy).regions:
            assert "chunks" not in region.heap and "freed" not in region.heap


def test_stage_counts_default_payload_unchanged():
    assert StageCounts().to_dict() == {"total_bytes": 0, "variance": 0,
                                       "byte_class": 0, "aligned": 0,
                                       "high_entropy": 0}


# -- synthetic arrays -------------------------------------------------------------


def test_user_data_mask_keeps_user_free_and_mixed_only():
    runs = _runs((0, 16, HeapRole.CHUNK_HEADER), (16, 16, HeapRole.USER_DATA),
                 (32, 16, HeapRole.FREE_LINK), (48, 16, HeapRole.FREE_DATA),
                 (64, 16, HeapRole.MIXED), (80, 16, HeapRole.TOP),
                 (96, 16, HeapRole.SLACK))
    mask = candidate_heap.user_data_mask(runs, 128)
    expected = np.zeros(128, dtype=bool)
    expected[16:32] = expected[48:80] = True
    assert np.array_equal(mask, expected)   # bytes past the runs (NONE) dropped


def test_user_data_on_random_arrays_only_user_bytes_survive():
    rng = np.random.default_rng(11)
    size = 4096
    variance = rng.uniform(4000, 6000, size).astype(np.float32)
    reference = rng.integers(0, 256, size, dtype=np.uint8).tobytes()
    runs = _runs((0, 512, HeapRole.ALLOCATOR_META), (512, 1024, HeapRole.USER_DATA),
                 (1536, 512, HeapRole.FREE_DATA), (2048, 2048, HeapRole.TOP))
    chunks = _chunks((496, 1040, ChunkState.IN_USE), (1536, 512, ChunkState.FREE))
    kwargs = dict(min_variance=0.0, density_threshold=0.1, min_region=16)
    base = reduce_search_space(variance, reference, 4, **kwargs)
    got = reduce_search_space(variance, reference, 4, heap_runs=runs,
                              heap_chunks=chunks, heap_policy="user_data", **kwargs)
    assert got.stages.variance == base.stages.variance == size
    assert got.stages.heap_outside_user_data == size - 1536
    assert got.regions and all(512 <= r.offset and r.offset + r.length <= 2048
                               for r in got.regions)
    spanning = [r for r in got.regions if r.offset < 1536 < r.offset + r.length]
    for region in spanning:
        assert [c["state"] for c in region.heap["chunks"]] == ["in_use", "free"]
        assert region.heap["freed"] is True


def test_chunks_in_is_a_range_lookup():
    index = _chunks((0, 32, ChunkState.IN_USE), (32, 64, ChunkState.CACHED),
                    (200, 16, ChunkState.FREE))
    got = index.chunks_in(20, 40)
    assert [(c["start"], c["overlap"], c["freed"]) for c in got] == [
        (0, 12, False), (32, 28, True)]
    assert index.chunks_in(100, 50) == []            # in the gap
    assert [c["start"] for c in index.chunks_in(150, 100)] == [200]
    assert index.chunks_in(500, 8) == [] and index.chunks_in(0, 0) == []
    assert HeapChunkIndex.empty().chunks_in(0, 64) == []
    assert set(got[0]) == {"start", "size", "state", "agree", "freed", "overlap"}


def test_annotation_without_chunk_index():
    runs = _runs((0, 32, HeapRole.FREE_DATA))
    ann = candidate_heap.user_data_annotation(runs, None, 0, 32)
    assert ann["chunks"] == [] and ann["freed"] is True and ann["chunk"] is None


# -- allocator gate (allocators not proven on real dumps stay off) ----------------


_USER_RUNS = _runs((0, 64, HeapRole.USER_DATA))


def _heap(per_dump, status="ok", runs=_USER_RUNS):
    return SimpleNamespace(status=status, runs=runs, chunks="chunks",
                           per_dump=per_dump, report={"status": status})


def test_user_data_allocators_are_ptmalloc2_and_cpython():
    # Was ("ptmalloc2",): cpython validated on capture v2b's Paramiko processes.
    # Was ("ptmalloc2", "cpython"): segment_heap and nt_heap validated on Windows
    # ssh client processes (every key inside kept user data, metadata dropped).
    # golang validated 2026-11-29 on gocryptfs + wireguard-go (user_data == off).
    assert _pipeline_heap.USER_DATA_ALLOCATORS == ("ptmalloc2", "golang", "cpython",
                                                   "segment_heap", "nt_heap")


def test_user_data_accepts_a_cpython_heap():
    cm = SimpleNamespace(heap=_heap([{"allocator": "cpython"}, {"allocator": "ptmalloc2"}]))
    assert _pipeline_heap.heap_inputs_from_consensus(cm, "user_data") == (_USER_RUNS, "chunks")
    _pipeline_heap.require_heap_for_mask(cm.heap, "user_data")


@pytest.mark.parametrize("allocator", ["mallocng", "scudo", "jemalloc"])
def test_user_data_refuses_other_allocators(allocator):
    cm = SimpleNamespace(heap=_heap([{"allocator": "ptmalloc2"},
                                     {"allocator": allocator}]))
    with pytest.raises(CapabilityError) as exc:
        _pipeline_heap.heap_inputs_from_consensus(cm, "user_data")
    assert exc.value.category == ErrorCategory.PRECONDITION
    assert allocator in str(exc.value) and "user_data" in str(exc.value)
    # mask / annotate on the same heap are unaffected.
    assert _pipeline_heap.heap_inputs_from_consensus(cm, "mask") == (_USER_RUNS, "chunks")
    with pytest.raises(CapabilityError):
        _pipeline_heap.require_heap_for_mask(cm.heap, "user_data")
    _pipeline_heap.require_heap_for_mask(cm.heap, "mask")


def test_user_data_accepts_ptmalloc2_and_unprojected_records():
    cm = SimpleNamespace(heap=_heap([{"allocator": "ptmalloc2"},
                                     {"projected": False, "reason": "no_va_map"}]))
    assert _pipeline_heap.heap_inputs_from_consensus(cm, "user_data") == (_USER_RUNS, "chunks")


@pytest.mark.parametrize("runs", [
    HeapRoleRuns.empty(fill=int(HeapRole.NONE)),
    _runs((0, 64, HeapRole.CHUNK_HEADER), (64, 64, HeapRole.TOP)),
])
def test_user_data_refuses_a_map_without_user_data(runs):
    """Refuse the user-data filter when the parsed heap lacks user-data coverage."""
    cm = SimpleNamespace(heap=_heap([{"allocator": "ptmalloc2"}], runs=runs))
    with pytest.raises(CapabilityError, match="drop every byte") as exc:
        _pipeline_heap.heap_inputs_from_consensus(cm, "user_data")
    assert exc.value.category == ErrorCategory.PRECONDITION
    with pytest.raises(CapabilityError, match="drop every byte"):
        _pipeline_heap.require_heap_for_mask(cm.heap, "user_data")
    assert _pipeline_heap.heap_inputs_from_consensus(cm, "mask")[0] is runs


def test_user_data_without_heap_is_a_precondition(tmp_path):
    with pytest.raises(CapabilityError) as exc:
        _pipeline_heap.heap_inputs_from_consensus(SimpleNamespace(heap=None), "user_data")
    assert exc.value.category == ErrorCategory.PRECONDITION
    assert "heap_policy='user_data'" in str(exc.value)
    with pytest.raises(CapabilityError, match="heap_policy='user_data'"):
        _pipeline_heap.load_heap_beside(str(tmp_path / "variance.npy"), "user_data")
    with pytest.raises(CapabilityError, match="heap_policy='user_data'"):
        _pipeline_heap.require_heap_for_mask(None, "user_data")


def test_mask_message_unchanged(tmp_path):
    with pytest.raises(CapabilityError) as exc:
        _pipeline_heap.load_heap_beside(str(tmp_path / "variance.npy"), "mask")
    assert str(exc.value).startswith("heap_policy='mask' needs consensus heap roles")
    assert "Masking needs dumps" in str(exc.value)


def test_load_heap_beside_reads_the_recorded_allocator(corpus, tmp_path):
    from memdiver.engine.consensus_heap import save_heap_npz

    cm, _spans_ = corpus
    save_heap_npz(cm.heap, tmp_path / _pipeline_heap.HEAP_ROLES_FILENAME)
    variance = str(tmp_path / "variance.npy")
    runs, chunks = _pipeline_heap.load_heap_beside(variance, "user_data")
    assert len(runs) == len(cm.heap.runs) and len(chunks) == len(cm.heap.chunks)
    (tmp_path / "consensus.json").write_text(json.dumps(
        {"heap": {"per_dump": [{"allocator": "jemalloc"}]}}))
    with pytest.raises(CapabilityError, match="jemalloc"):
        _pipeline_heap.load_heap_beside(variance, "user_data")
    _pipeline_heap.load_heap_beside(variance, "mask")   # mask unaffected


# -- enum mirrors -----------------------------------------------------------------


def test_backend_enum_mirrors_in_sync():
    from memdiver.api.routers.pipeline import ReduceParams
    from memdiver.cli._shared import HEAP_POLICY_CHOICES

    assert HEAP_POLICY_CHOICES == HEAP_POLICIES
    assert tools_keyfinders.HEAP_POLICIES == HEAP_POLICIES
    # Optional[HeapPolicyName]: None (not given) lets the run choose
    # (app.pipeline.heap_policy_auto).
    (literal,) = [a for a in typing.get_args(ReduceParams.model_fields["heap_policy"].annotation)
                  if a is not type(None)]
    assert set(typing.get_args(literal)) == set(HEAP_POLICIES)
    assert ReduceParams().heap_policy is None


def test_cli_parses_user_data():
    from memdiver.cli import _build_parser

    args = _build_parser().parse_args(["analyze-candidates", "a", "b",
                                       "--heap-policy", "user_data"])
    assert args.heap_policy == "user_data"


def test_cli_refuses_user_data_with_allocator_off():
    import argparse

    from memdiver.cli._search_reduce_heap import effective_allocator

    args = argparse.Namespace(allocator="off", heap_policy="user_data")
    with pytest.raises(CapabilityError, match="user_data"):
        effective_allocator(args)


# -- keyfinders --------------------------------------------------------------------


def _hit(role, state, allocator="ptmalloc2", spans=False):
    heap = {"allocator": allocator, "role": role, "state": state,
            "spans_chunks": spans, "chunk_va": 0x1000, "chunk_size": 64}
    return tools_keyfinders._Hit({"va": 0x1010, "heap": heap}, {})


@pytest.fixture
def no_annotate(monkeypatch):
    monkeypatch.setattr(tools_keyfinders, "_annotate_heap", lambda plan, hits: None)
    return SimpleNamespace(at=lambda va: None)


def test_keyfinders_user_data_keeps_freed_flagged(no_annotate):
    hits = [_hit("user_data", "in_use"), _hit("free_data", "cached"),
            _hit("chunk_header", "in_use"), _hit("user_data", "in_use", spans=True)]
    kept, dropped = tools_keyfinders._enrich(None, list(hits), no_annotate, "user_data")
    assert dropped == 2
    assert [(h.row["heap"]["role"], h.row["heap"]["freed"]) for h in kept] == [
        ("user_data", False), ("free_data", True)]


def test_keyfinders_mask_unchanged(no_annotate):
    hits = [_hit("user_data", "in_use"), _hit("free_data", "cached")]
    kept, dropped = tools_keyfinders._enrich(None, list(hits), no_annotate, "mask")
    assert dropped == 1 and "freed" not in kept[0].row["heap"]


def test_keyfinders_user_data_refuses_jemalloc(no_annotate):
    hits = [_hit("user_data", "in_use", allocator="jemalloc")]
    with pytest.raises(CapabilityError, match="jemalloc"):
        tools_keyfinders._enrich(None, hits, no_annotate, "user_data")

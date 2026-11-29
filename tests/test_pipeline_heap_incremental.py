"""Heap roles of the incremental (``persist_welford``) consensus a pipeline run uses.

Before, ``_consensus_incremental`` never wrote ``heap_roles.npz``: under
``heap_policy="annotate"`` a pipeline run was silently un-annotated and
``mask`` / ``user_data`` failed with PRECONDITION. Now the reference dump's
roles are written beside the variance, in the batch path's coordinates.
"""

import json

import numpy as np
import pytest

from memdiver.app import tools_pipeline as tp
from memdiver.app._pipeline_heap import HEAP_BLOCK_FILENAME, HEAP_ROLES_FILENAME
from memdiver.engine.consensus_heap import load_heap_npz
from memdiver.heap import analyze as heap_analyze
from tests.test_candidate_pipeline_heap import _spans, write_corpus


@pytest.fixture(autouse=True)
def _fresh_heap_cache():
    heap_analyze.clear_heap_cache()
    yield
    heap_analyze.clear_heap_cache()


@pytest.fixture
def corpus(tmp_path):
    paths, heap = write_corpus(tmp_path / "dumps")
    return paths, heap, tmp_path


def _incremental(paths, out, **kwargs):
    return tp.consensus(dump_paths=paths, output_dir=str(out), persist_welford=True, **kwargs)


def _reduce(meta, out, policy):
    return tp.search_reduce(variance_path=meta["variance_path"],
                            reference_path=meta["reference_path"],
                            num_dumps=meta["num_dumps"], output_dir=str(out),
                            heap_policy=policy, max_returned=0)


def _covers(regions, start, length):
    return any(r["offset"] <= start and start + length <= r["offset"] + r["length"]
               for r in regions)


def test_incremental_consensus_writes_reference_heap_roles(corpus):
    paths, _heap, tmp = corpus
    meta = _incremental(paths, tmp / "inc")
    block = meta["heap"]
    assert block["status"] == "ok"
    assert block["report"]["source"] == "reference"
    assert block["report"]["seconds"] >= 0
    assert block["per_dump"][0]["allocator"] == "ptmalloc2"
    assert (tmp / "inc" / HEAP_ROLES_FILENAME).is_file()
    sidecar = json.loads((tmp / "inc" / HEAP_BLOCK_FILENAME).read_text())
    assert sidecar["per_dump"] == block["per_dump"]


def test_incremental_roles_match_the_batch_roles(corpus):
    """Same slab coordinates and roles as the batch path (identical layouts here,
    so the reference-only roles equal the N-dump merge; only ``agree`` differs)."""
    paths, _heap, tmp = corpus
    tp.consensus(dump_paths=paths, output_dir=str(tmp / "batch"))
    _incremental(paths, tmp / "inc")
    batch_runs, _ = load_heap_npz(tmp / "batch" / HEAP_ROLES_FILENAME)
    inc_runs, _ = load_heap_npz(tmp / "inc" / HEAP_ROLES_FILENAME)
    np.testing.assert_array_equal(inc_runs.starts, batch_runs.starts)
    np.testing.assert_array_equal(inc_runs.lengths, batch_runs.lengths)
    np.testing.assert_array_equal(inc_runs.roles, batch_runs.roles)


@pytest.mark.parametrize("policy", ["annotate", "mask", "user_data"])
def test_every_heap_policy_runs_on_the_incremental_consensus(corpus, policy):
    paths, _heap, tmp = corpus
    meta = _incremental(paths, tmp / "inc")
    result = _reduce(meta, tmp / f"reduce_{policy}", policy)
    candidates = json.loads((tmp / f"reduce_{policy}" / "candidates.json").read_text())
    assert candidates["thresholds"]["heap_policy"] == policy
    if policy == "annotate":
        assert all("heap" in r for r in candidates["regions"])
    assert result["num_regions"] > 0


def test_user_data_keeps_the_key_and_drops_the_top_chunk(corpus):
    paths, heap, tmp = corpus
    meta = _incremental(paths, tmp / "inc")
    _reduce(meta, tmp / "ud", "user_data")
    _reduce(meta, tmp / "off", "off")
    reference = (tmp / "inc" / "reference.bin").read_bytes()
    kept = json.loads((tmp / "ud" / "candidates.json").read_text())["regions"]
    unfiltered = json.loads((tmp / "off" / "candidates.json").read_text())["regions"]
    spans = _spans(heap)
    offsets = {}
    for name, (va, length) in spans.items():
        planted = heap.data[va - heap.base_va: va - heap.base_va + length]
        offsets[name] = (reference.index(planted), length)
    assert _covers(kept, *offsets["key"]) and _covers(unfiltered, *offsets["key"])
    assert _covers(unfiltered, *offsets["wild"]) and not _covers(kept, *offsets["wild"])


def test_allocator_off_writes_no_roles_and_drops_stale_sidecars(corpus):
    paths, _heap, tmp = corpus
    _incremental(paths, tmp / "inc")
    meta = _incremental(paths, tmp / "inc", allocator="off")
    assert "heap" not in meta
    assert not (tmp / "inc" / HEAP_ROLES_FILENAME).exists()
    assert not (tmp / "inc" / HEAP_BLOCK_FILENAME).exists()


def test_raw_dumps_record_no_va_and_user_data_is_refused(tmp_path):
    from memdiver.core.service_errors import CapabilityError, ErrorCategory

    paths = []
    for i in range(3):
        p = tmp_path / f"d{i}.bin"
        p.write_bytes(bytes([i]) * 4096)
        paths.append(str(p))
    meta = _incremental(paths, tmp_path / "inc")
    assert meta["heap"]["status"] == "no_va_coordinate"
    assert not (tmp_path / "inc" / HEAP_ROLES_FILENAME).exists()
    with pytest.raises(CapabilityError) as info:
        _reduce(meta, tmp_path / "ud", "user_data")
    assert info.value.category is ErrorCategory.PRECONDITION

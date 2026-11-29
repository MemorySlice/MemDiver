"""``search_reduce_go_heap`` end to end on synthetic Go ``.msl`` runs.

Every run is the go1.22 process of ``tests/test_heap_golang_metadata.py``
(module data, types, a global reaching an ``iface`` -> ``main.gcm`` -> its key
slot), with a different key per run. The producer must write a
``candidates.json`` whose regions are the reference's own bytes, ranked, and
holding the planted key; and refuse bad input with the ``goheap.*`` codes.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import List

import pytest

from memdiver.app import goheap_reduce as gr
from memdiver.core.dump_source import open_dump
from memdiver.core.service_errors import CapabilityError, ErrorCategory
from tests import test_heap_golang_metadata as gometa
from tests.test_heap_golang import SynthGoProcess

N_RUNS = 3
KEY_SIZE = 32


def run_key(run: int) -> bytes:
    """32 distinct bytes, different per run."""
    return bytes((0x40 + 7 * j + 31 * run) % 256 for j in range(KEY_SIZE))


def write_go_runs(root: Path, n: int = N_RUNS, *, with_module: bool = True) -> List[str]:
    """*n* Go process ``.msl`` dumps that differ only in the key slot's bytes."""
    paths = []
    with pytest.MonkeyPatch.context() as mp:
        for run in range(n):
            mp.setattr(gometa, "KEY", run_key(run))
            run_dir = root / f"run_{run}"
            run_dir.mkdir(parents=True)
            paths.append(str(gometa.build(run_dir, with_module=with_module)))
    return paths


def write_spanless_linux(path: Path) -> str:
    """A Linux process ``.msl`` with a Go arena mapping but no Go heap span."""
    path.parent.mkdir(parents=True, exist_ok=True)
    return str(SynthGoProcess().write(path))


@pytest.fixture(scope="module")
def go_runs(tmp_path_factory) -> List[str]:
    return write_go_runs(tmp_path_factory.mktemp("goruns"))


@pytest.fixture(scope="module")
def reduced(go_runs, tmp_path_factory):
    out = tmp_path_factory.mktemp("goreduce")
    result = gr.search_reduce_go_heap(dump_paths=go_runs, reference_path=go_runs[0],
                                      output_dir=str(out))
    return result, json.loads(Path(result["candidates_path"]).read_text())


def _key_regions(candidates, key_va: int):
    return [r for r in candidates["regions"]
            if int(r["va"], 16) <= key_va and key_va + KEY_SIZE <= int(r["va"], 16) + r["length"]]


# -- the artifact --------------------------------------------------------------------------


def test_candidates_hold_the_reference_key_as_a_reachable_live_slot(reduced):
    result, candidates = reduced
    assert candidates["source"] == gr.GOHEAP_SOURCE
    assert candidates["method"] == gr.GO_HEAP_METHOD
    assert result["num_regions"] == len(candidates["regions"]) > 0
    (region,) = _key_regions(candidates, gometa.KEY_SLOT)
    assert region["slot_va"] == hex(gometa.KEY_SLOT)
    assert (region["slot_state"], region["reachable"]) == ("live", True)
    assert region["pairing"] == "span"
    assert region["rank"] == 1  # a reachable live slot ranks first
    assert candidates["go_heap"]["rows"]["span"] > 0
    assert candidates["region_scope"]["typed"] is True


def test_every_region_is_the_reference_bytes_brute_force_reads(reduced, go_runs):
    _result, candidates = reduced
    with open_dump(Path(go_runs[0])) as source:
        flat = source.read_all()
        for region in candidates["regions"]:
            offset, length = region["offset"], region["length"]
            assert source.va_to_vas_offset(int(region["va"], 16)) == offset
            assert source.read_range(offset, length) == flat[offset:offset + length]
    (region,) = _key_regions(candidates, gometa.KEY_SLOT)
    lo = gometa.KEY_SLOT - int(region["va"], 16)
    assert flat[region["offset"] + lo:region["offset"] + lo + KEY_SIZE] == run_key(0)


def test_regions_are_ranked_and_carry_their_slot_facts(reduced):
    _result, candidates = reduced
    regions = candidates["regions"]
    assert [r["rank"] for r in regions] == list(range(1, len(regions) + 1))
    tiers = [0 if r["slot_state"] == "live" and r["reachable"] else
             1 if r["slot_state"] == "live" else 2 for r in regions]
    assert tiers == sorted(tiers)
    for r in regions:
        assert {"rank", "score", "pairing", "slot_va", "slot_state", "reachable"} <= set(r)
        assert r["pairing"] in ("span", "anchor_span", "anchor", "block")
        assert int(r["slot_va"], 16) <= int(r["va"], 16)


def test_another_reference_finds_its_own_key(go_runs, tmp_path):
    result = gr.search_reduce_go_heap(dump_paths=go_runs, reference_path=go_runs[2],
                                      output_dir=str(tmp_path))
    candidates = json.loads(Path(result["candidates_path"]).read_text())
    assert candidates["reference_index"] == 2
    (region,) = _key_regions(candidates, gometa.KEY_SLOT)
    with open_dump(Path(go_runs[2])) as source:
        lo = gometa.KEY_SLOT - int(region["va"], 16)
        assert source.read_range(region["offset"] + lo, KEY_SIZE) == run_key(2)


# -- refusals ---------------------------------------------------------------------------


def _refused(**kwargs) -> CapabilityError:
    with pytest.raises(CapabilityError) as exc_info:
        gr.search_reduce_go_heap(**kwargs)
    return exc_info.value


def test_too_few_dumps_are_refused(go_runs, tmp_path):
    err = _refused(dump_paths=go_runs[:1], reference_path=go_runs[0],
                   output_dir=str(tmp_path / "out"))
    assert err.code == "goheap.too_few_dumps"
    assert not (tmp_path / "out").exists()


def test_a_non_msl_dump_is_refused(go_runs, tmp_path):
    raw = tmp_path / "raw.bin"
    raw.write_bytes(b"\0" * 4096)
    err = _refused(dump_paths=[go_runs[0], str(raw)], reference_path=go_runs[0],
                   output_dir=str(tmp_path / "out"))
    assert err.code == "goheap.not_msl"


def test_a_dump_without_a_go_heap_is_the_wrong_allocator(go_runs, tmp_path):
    plain = write_spanless_linux(tmp_path / "plain" / "nogo.msl")
    err = _refused(dump_paths=[*go_runs[:2], plain], reference_path=go_runs[0],
                   output_dir=str(tmp_path / "out"))
    assert err.code == gr.WRONG_ALLOCATOR_CODE
    assert err.category is ErrorCategory.PRECONDITION
    assert err.details == {"dumps": [plain]}
    assert "nogo.msl" in err.message
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize("allocator", ["ptmalloc2", "segment_heap", "scudo"])
def test_a_non_go_allocator_is_refused(go_runs, tmp_path, allocator):
    err = _refused(dump_paths=go_runs, reference_path=go_runs[0],
                   output_dir=str(tmp_path / "out"), allocator=allocator)
    assert err.code == gr.WRONG_ALLOCATOR_CODE
    assert err.category is ErrorCategory.INVALID_INPUT


@pytest.mark.parametrize("allocator", ["auto", "golang", " GOLANG "])
def test_the_go_allocators_are_accepted(go_runs, tmp_path, allocator):
    result = gr.search_reduce_go_heap(dump_paths=go_runs[:2], reference_path=go_runs[0],
                                      output_dir=str(tmp_path), allocator=allocator)
    assert result["method"] == gr.GO_HEAP_METHOD


def test_validate_go_heap_dumps_needs_no_heap_read(go_runs, tmp_path):
    sizes, ref_index, _cohort = gr.validate_go_heap_dumps(go_runs, go_runs[1], [32, 16, 32])
    assert (sizes, ref_index) == ((16, 32), 1)
    with pytest.raises(CapabilityError) as exc_info:
        gr.validate_go_heap_dumps(go_runs, str(tmp_path / "elsewhere.msl"), [32])
    assert exc_info.value.code == "goheap.reference_not_in_dumps"
    with pytest.raises(CapabilityError) as exc_info:
        gr.validate_go_heap_dumps([go_runs[0], go_runs[0]], go_runs[0], [32])
    assert exc_info.value.code == "goheap.duplicate_dumps"
    with pytest.raises(CapabilityError) as exc_info:
        gr.validate_go_heap_dumps(go_runs, go_runs[0], [0])
    assert exc_info.value.code == "goheap.invalid_key_sizes"


# -- a short captured run cuts the regions instead of refusing the reference ------


def test_truncation_cutoff_is_the_first_short_run():
    from types import SimpleNamespace

    from memdiver.app.heap_block_reduce import truncation_cutoff

    runs = [SimpleNamespace(vas_offset=0, length=0x1000),
            SimpleNamespace(vas_offset=0x3000, length=0x1000),
            SimpleNamespace(vas_offset=0x2000, length=0x1000)]
    spans = {0: 0x1000, 0x3000: 0x58, 0x2000: 0x1000}
    reader = SimpleNamespace(
        captured_run_index=lambda: SimpleNamespace(runs=runs),
        run_span=lambda run: spans[run.vas_offset])
    assert truncation_cutoff(SimpleNamespace(get_reader=lambda: reader)) == 0x3000
    spans[0x3000] = 0x1000
    assert truncation_cutoff(SimpleNamespace(get_reader=lambda: reader)) is None


def test_regions_reaching_the_cutoff_are_left_out_and_counted(monkeypatch):
    from collections import Counter
    from types import SimpleNamespace

    from memdiver.app import goheap_reduce

    def piece(va, length):
        verdict = SimpleNamespace(va=va, length=length)
        return SimpleNamespace(verdict=verdict, tier=0, score=1.0, pairing="span",
                               slot_va=va, slot_state="live", reachable=True,
                               type_name=None)

    slices = [piece(0x100, 32), piece(0x200, 32)]
    rows = [{"offset": 0x10, "length": 32, "va": hex(0x100)},
            {"offset": 0x90, "length": 32, "va": hex(0x200)}]
    monkeypatch.setattr(goheap_reduce, "translate_regions",
                        lambda _source, _verdicts: ([dict(r) for r in rows], Counter()))
    kept, skipped = goheap_reduce._region_rows(None, slices, 0x80)
    assert [r["offset"] for r in kept] == [0x10]
    assert skipped[goheap_reduce.SKIP_BEHIND_TRUNCATED] == 1
    kept, skipped = goheap_reduce._region_rows(None, slices, None)
    assert len(kept) == 2 and not sum(skipped.values())

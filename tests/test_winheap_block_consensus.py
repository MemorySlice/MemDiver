"""Windows heap-block consensus: signatures, layout splitting, the reduce producer.

The pure helpers run on hand-made layouts; everything else runs the real heap
parsers over the synthetic segment-heap ``.msl`` runs of
:mod:`tests.fixtures.generate_winheap_msl_fixtures` (one secret per run, at a
different LFH slot and heap base each time). Assertions never print key bytes:
secrets are compared, not formatted.
"""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from memdiver.app.tools_pipeline_windows import (  # noqa: E402
    WINDOWS_HEAP_METHOD,
    WINHEAP_SOURCE,
    WRONG_ALLOCATOR_CODE,
    search_reduce_windows_heap,
    suggest_pipeline_method,
)
from memdiver.core.dump_source import open_dump  # noqa: E402
from memdiver.core.service_errors import CapabilityError  # noqa: E402
from memdiver.engine.heap_block_verdicts import (  # noqa: E402
    KEEP_VERDICTS,
    VERDICT_CONTENT_INVARIANT,
    VERDICT_SIGNATURE_INVARIANT,
)
from memdiver.engine.winheap_block_consensus import (  # noqa: E402
    OPAQUE_LFH_SUBSEGMENT,
    OPAQUE_RANGE,
    OPAQUE_STATE_UNKNOWN,
    block_signature,
    blocks_from_layout,
    build_winheap_consensus,
    extract_blocks,
    parse_block_signature,
)
from memdiver.engine.winheap_candidates import classify_winheap_blocks  # noqa: E402
from memdiver.heap.analyze import analyze_heap  # noqa: E402
from memdiver.heap.model import AllocatorKind, ChunkState  # noqa: E402
from tests.fixtures import generate_winheap_msl_fixtures as W  # noqa: E402
from tests.fixtures.generate_scudo_msl_fixtures import (  # noqa: E402
    write_scudo_msl_fixtures,
)

N_RUNS = 3


# -- signatures ------------------------------------------------------------------------


@pytest.mark.parametrize("kind,role,component,block_size,user_len,expected", [
    ("segment_heap", "process", "lfh", 32, 32, "win:segment_heap:process:lfh:b32:s32"),
    ("segment_heap", "process", "vs", 0x40, 48, "win:segment_heap:process:vs:vs:s48"),
    ("nt_heap", None, "backend", 0x80, 100, "win:nt_heap:heap:backend:backend:s100"),
    ("segment_heap", "unlisted", "lfh", None, 8, "win:segment_heap:unlisted:lfh:b?:s8"),
])
def test_signature_round_trip(kind, role, component, block_size, user_len, expected):
    sig = block_signature(kind, role, component, block_size, user_len)
    assert sig == expected
    fields = parse_block_signature(sig)
    assert fields == {"heap_kind": kind, "role": role or "heap", "component": component,
                      "bucket": expected.split(":")[4], "size": user_len}
    assert parse_block_signature(sig + "#content:abcd") == fields


@pytest.mark.parametrize("bad", ["scudo:c3:o0:s40", "win:a:b:c:d", "win:a:b:c:d:40"])
def test_parse_block_signature_refuses_foreign(bad):
    with pytest.raises(ValueError):
        parse_block_signature(bad)


def test_fixture_secret_signature_matches_builder():
    assert W.SECRET_SIG == block_signature("segment_heap", "process", "lfh",
                                           W.LFH_BLOCK, W.SECRET_SIZE)


# -- blocks_from_layout on a hand-made layout ------------------------------------------


def _chunk(va, user_len, *, state=ChunkState.IN_USE, component="lfh", bin_name="seg_lfh_32",
           size=None, header=0, **extra):
    return SimpleNamespace(
        va=va, size=size or user_len + header, state=state, header_len=header,
        user_va=va + header, user_len=user_len, bin=bin_name,
        extra={"allocator": "segment_heap", "component": component,
               "heap_role": "process", "block_size": 32, **extra})


def _layout(chunks, allocator=AllocatorKind.SEGMENT_HEAP, diagnostics=()):
    return SimpleNamespace(allocator=allocator, chunks=chunks, diagnostics=diagnostics)


def _reader(uncaptured=()):
    def read(va, n):
        if va in uncaptured:
            return None
        return bytes((va + i) & 0xFF for i in range(n))
    return read


def test_blocks_from_layout_splits_every_kind_of_chunk():
    chunks = [
        _chunk(0x1000, 32),                                            # block
        _chunk(0x1020, 32, state=ChunkState.FREE),                     # free
        _chunk(0x1040, 0, component="meta", size=0x40, meta=True),     # metadata
        _chunk(0x1080, 32, meta=True),                                 # metadata heap
        _chunk(0x2000, 0x100, component="vs", opaque=True, bin_name="unknown"),
        _chunk(0x3000, 0, size=0x1000, bin_name="nt_lfh_subsegment_opaque",
               allocator="nt_heap", component="lfh"),
        _chunk(0x4000, 32, state=ChunkState.UNKNOWN),                  # busy bitmap unread
        _chunk(0x5000, 32),                                            # uncaptured
        _chunk(0x6000, 48, component="vs", bin_name="seg_vs", header=16),
        _chunk(0x7000, 16, allocator="ptmalloc2"),                     # not a Windows kind
    ]
    blocks, scan = blocks_from_layout(_layout(chunks), _reader(uncaptured={0x5000}))

    assert [(b.user_va, b.component, len(b.data)) for b in blocks] == [
        (0x1000, "lfh", 32), (0x6010, "vs", 48)]
    assert blocks[0].sig == "win:segment_heap:process:lfh:b32:s32"
    assert blocks[0].data == _reader()(0x1000, 32)
    assert scan.windows_heap and scan.allocator == "segment_heap"
    assert scan.blocks == 2 and scan.block_bytes == 80
    assert scan.by_component == {"lfh": 1, "vs": 1}
    assert scan.free_blocks == 1
    assert scan.uncaptured_blocks == 1
    assert scan.heap_kinds == ["nt_heap", "segment_heap"]
    reasons = {(a.va, a.length): a.reason for a in scan.opaque}
    assert reasons == {(0x2000, 0x100): OPAQUE_RANGE,
                       (0x3000, 0x1000): OPAQUE_LFH_SUBSEGMENT,
                       (0x4000, 32): OPAQUE_STATE_UNKNOWN}
    summary = scan.opaque_summary()
    assert summary["areas"] == 3 and summary["bytes"] == 0x100 + 0x1000 + 32
    assert not scan.truncated


def test_blocks_from_layout_non_windows_layout_yields_nothing():
    blocks, scan = blocks_from_layout(
        _layout([_chunk(0x1000, 32)], allocator=AllocatorKind.SCUDO), _reader())
    assert blocks == [] and not scan.windows_heap and scan.allocator == "scudo"


def test_blocks_from_layout_reports_truncation():
    _blocks, scan = blocks_from_layout(
        _layout([], diagnostics=("segment_heap: stopped after 10 chunks",)), _reader())
    assert scan.truncated


# -- the synthetic .msl runs: parsers ---------------------------------------------------


@pytest.fixture(scope="module")
def runs(tmp_path_factory):
    return [str(p) for p in W.write_winheap_msl_runs(
        tmp_path_factory.mktemp("winheap"), N_RUNS)]


@pytest.fixture(scope="module")
def consensus(runs):
    return build_winheap_consensus(runs, content_alignment=True)


def test_fixture_is_a_windows_segment_heap(runs):
    with open_dump(Path(runs[0])) as source:
        layout = analyze_heap(source, "auto")
    assert layout.allocator is AllocatorKind.SEGMENT_HEAP
    busy_lfh = [c for c in layout.chunks if c.extra.get("component") == "lfh"
                and c.state is ChunkState.IN_USE]
    assert busy_lfh
    assert {c.extra.get("heap_role") for c in layout.chunks} == {"process"}


def test_fixture_runs_move_the_heap_and_the_secret():
    vas = {W.secret_user_va(run) for run in range(1, N_RUNS + 1)}
    slots = {W.secret_slot(run) for run in range(1, N_RUNS + 1)}
    secrets = {W.secret_value(run) for run in range(1, N_RUNS + 1)}
    assert len(vas) == len(slots) == len(secrets) == N_RUNS


def test_extract_blocks_reads_the_secret(runs):
    with open_dump(Path(runs[0])) as source:
        blocks, scan = extract_blocks(source)
    assert scan.windows_heap and scan.heap_kinds == ["segment_heap"]
    assert scan.opaque == [] and scan.uncaptured_blocks == 0
    secret = [b for b in blocks if b.user_va == W.secret_user_va(1)]
    assert len(secret) == 1
    assert secret[0].sig == W.SECRET_SIG
    assert secret[0].data == W.secret_value(1)


def test_suggests_windows_heap_method(runs):
    assert suggest_pipeline_method(runs)["method"] == WINDOWS_HEAP_METHOD


# -- verdicts -------------------------------------------------------------------------


@pytest.mark.parametrize("dump_index", range(N_RUNS))
def test_verdicts_partition_and_keep_only_the_secret(consensus, dump_index):
    run = dump_index + 1
    verdicts = classify_winheap_blocks(consensus, dump_index)
    assert len(verdicts) == len(consensus.per_dump_chunks[dump_index])
    by_va = {v.va: v for v in verdicts}
    assert len(by_va) == len(verdicts)

    kept = [v for v in verdicts if v.kept]
    assert [v.va for v in kept] == [W.secret_user_va(run)]
    assert kept[0].chunk.data == W.secret_value(run)
    assert kept[0].verdict in KEEP_VERDICTS

    for k in range(W.CONSTANT_COUNT):
        assert by_va[W.constant_user_va(run, k)].verdict == VERDICT_CONTENT_INVARIANT
    assert by_va[W.vs_const_user_va(run)].verdict == VERDICT_SIGNATURE_INVARIANT


def test_pointer_masking_makes_pointer_block_invariant(consensus):
    raw = [W.pointer_block_value(run) for run in range(1, N_RUNS + 1)]
    assert len(set(raw)) == N_RUNS          # the raw pointer word moves with ASLR
    for dump_index in range(N_RUNS):
        verdicts = {v.va: v for v in classify_winheap_blocks(consensus, dump_index)}
        block = verdicts[W.pointer_block_user_va(dump_index + 1)]
        assert block.verdict == VERDICT_CONTENT_INVARIANT
    row = next(r for r in consensus.signatures
               if W.pointer_block_user_va(1) == r.user_vas[0])
    assert row.content_class == "content_invariant"
    assert row.masked_word_offsets == (0,)


# -- the producer -----------------------------------------------------------------------


@pytest.fixture(scope="module")
def reduced(runs, tmp_path_factory):
    out = tmp_path_factory.mktemp("winheap_out")
    result = search_reduce_windows_heap(
        dump_paths=runs, reference_path=runs[0], output_dir=str(out))
    return result, json.loads(Path(result["candidates_path"]).read_text())


def test_candidates_json_shape(reduced):
    result, doc = reduced
    assert doc["source"] == WINHEAP_SOURCE
    assert doc["method"] == WINDOWS_HEAP_METHOD
    assert doc["opaque"] == {"areas": 0, "bytes": 0, "by_reason": {}}
    assert result["num_regions"] == len(doc["regions"]) == 1
    region = doc["regions"][0]
    assert {"offset", "length", "va", "signature", "selected_as"} <= set(region)
    assert int(region["va"], 16) == W.secret_user_va(1)
    assert region["length"] == W.SECRET_SIZE
    assert region["signature"] == W.SECRET_SIG
    assert region["selected_as"] in KEEP_VERDICTS
    funnel = doc["funnel"]
    assert sum(f["chunks"] for f in funnel.values()) == doc["region_scope"]["blocks"]


def test_candidate_regions_read_back_from_reference(reduced, runs):
    _result, doc = reduced
    with open_dump(Path(runs[0])) as source:
        for region in doc["regions"]:
            data = source.read_range(region["offset"], region["length"])
            assert data == W.secret_value(1), "region bytes differ from the block"


def _refusal(**kwargs):
    with pytest.raises(CapabilityError) as refused:
        search_reduce_windows_heap(**kwargs)
    return refused.value.code


def test_refuses_non_windows_dump(runs, tmp_path):
    scudo = [str(p) for p in write_scudo_msl_fixtures(tmp_path / "scudo", 2)]
    with open_dump(Path(scudo[0])) as source:
        _blocks, scan = extract_blocks(source)
    assert not scan.windows_heap
    code = _refusal(dump_paths=[runs[0], scudo[0]], reference_path=runs[0],
                    output_dir=str(tmp_path / "out"))
    assert code == WRONG_ALLOCATOR_CODE


def test_refuses_one_dump(runs, tmp_path):
    assert _refusal(dump_paths=runs[:1], reference_path=runs[0],
                    output_dir=str(tmp_path)) == "winheap.too_few_dumps"


def test_refuses_duplicate_dump(runs, tmp_path):
    assert _refusal(dump_paths=[runs[0], runs[0]], reference_path=runs[0],
                    output_dir=str(tmp_path)) == "winheap.duplicate_dumps"


def test_refuses_reference_outside_dumps(runs, tmp_path):
    outside = tmp_path / "other.msl"
    shutil.copy(runs[2], outside)
    assert _refusal(dump_paths=runs[:2], reference_path=str(outside),
                    output_dir=str(tmp_path)) == "winheap.reference_not_in_dumps"


def test_refuses_unknown_allocator_hint(runs, tmp_path):
    assert _refusal(dump_paths=runs, reference_path=runs[0], output_dir=str(tmp_path),
                    allocator="scudo") == WRONG_ALLOCATOR_CODE

"""The stdlib Scudo header codec shared by the engine and the emitted plugin.

``heap/allocators/scudo_header.py`` packs and reads the ``UnpackedHeader`` word
(AOSP ``chunk.h``) and finds blocks by their 6 cookie-free header bytes. The
same source is inlined into every ``scudo_block`` plugin, so it must agree with
the fixture writer and with the engine's vectorised header test bit for bit,
and stay Python 3.8 / stdlib only.
"""

from __future__ import annotations

import ast

import numpy as np
import pytest

from memdiver.heap.allocators import scudo_header as sh
from tests.fixtures.generate_scudo_msl_fixtures import scudo_header


@pytest.mark.parametrize("class_id, size, origin, state, offset", [
    (3, 40, 0, 1, 0), (16, 960, 0, 1, 0), (26, 12736, 0, 1, 0),
    (1, 8, 2, 2, 0), (38, 0xFFFFF, 3, 0, 0xFFFF),
])
def test_pack_matches_the_fixture_writer_and_round_trips(class_id, size, origin, state, offset):
    packed = sh.scudo_pack_header(class_id, size, origin, state, offset, checksum=0xABCD)
    if offset == 0:
        assert packed == scudo_header(class_id, size, origin=origin, state=state)
    assert sh.scudo_unpack_header(packed) == {
        "class_id": class_id, "state": state, "origin": origin, "size": size,
        "offset": offset, "checksum": 0xABCD}


def test_the_needle_is_the_cookie_free_prefix_the_engine_reads():
    """Bits 0-47 decide the engine's header test; the checksum (48-63) never does."""
    from memdiver.engine.scudo_chunk_consensus import _plausible

    needle = sh.scudo_header_needle(16, 0, 960)
    assert len(needle) == sh.SCUDO_NEEDLE_LENGTH
    for checksum in (0, 0x1234, 0xFFFF):
        word = sh.scudo_pack_header(16, 960, checksum=checksum)
        assert word[:6] == needle
        ok, cls, size = _plausible(np.frombuffer(word, "<u8"))
        assert (bool(ok[0]), int(cls[0]), int(size[0])) == (True, 16, 960)
    freed = sh.scudo_header_needle(16, 0, 960, state=sh.SCUDO_STATE_AVAILABLE)
    assert freed != needle


@pytest.mark.parametrize("signature, expected", [
    ("scudo:c15:o0:s608", (15, 0, 608)),
    ("scudo:c2:o1:s32#content:abcd", (2, 1, 32)),
    ("scudo:c26:o0:s12736#dynamic", (26, 0, 12736)),
])
def test_parse_signature_agrees_with_the_engine(signature, expected):
    from memdiver.engine.scudo_chunk_consensus import _parse_signature

    assert sh.scudo_parse_signature(signature) == expected == _parse_signature(signature)
    assert sh.scudo_signature(*expected) == signature.split("#")[0]


@pytest.mark.parametrize("bad", ["c15:o0:s608", "scudo:c15:s608", "scudo:cX:o0:s608",
                                 "jemalloc:c1:o0:s8"])
def test_parse_signature_refuses_what_it_cannot_read(bad):
    with pytest.raises(ValueError):
        sh.scudo_parse_signature(bad)


def test_block_starts_keeps_16_byte_aligned_headers_only():
    needle = sh.scudo_header_needle(3, 0, 40)
    data = bytearray(0x100)
    for offset in (0x20, 0x48, 0x80):  # 0x48 is off the grid
        data[offset:offset + 6] = needle
    base = 0x7F0000001000
    assert sh.scudo_block_starts(bytes(data), base, needle) == [base + 0x20, base + 0x80]
    # A base off the grid moves the grid with it.
    assert sh.scudo_block_starts(bytes(data), base + 8, needle) == [base + 8 + 0x48]


def test_mask_literals_score_and_rank_only():
    assert sh.scudo_mask_literals(None) == []
    literals = sh.scudo_mask_literals("aa ?? 00 ??")
    assert literals == [(0, 0xAA), (2, 0)]
    assert sh.scudo_mask_score(literals, b"\xaa\x01\x00\x02") == 1.0
    assert sh.scudo_mask_score(literals, b"\xab\x01\x00\x02") == 0.5
    assert sh.scudo_mask_score([], b"anything") is None
    site = sh.ScudoSite({"signature": "scudo:c3:o0:s4", "class_id": 3, "origin": 0,
                         "size": 4, "keys": [], "mask": "aa ?? 00 ??"})
    assert site.needle == sh.scudo_header_needle(3, 0, 4)
    assert site.score(b"\x00\x00\x00\x00") == 0.5


def test_split_runs_cuts_the_runs_at_the_intervals():
    runs = [(0x1000, 0x3000), (0x8000, 0x1000)]
    intervals = [(0x2000, 0x2800), (0x8800, 0x9000)]
    inside, outside = sh.scudo_split_runs(runs, intervals)
    assert inside == [(0x2000, 0x800), (0x8800, 0x800)]
    assert outside == [(0x1000, 0x1000), (0x2800, 0x1800), (0x8000, 0x800)]
    covered = sum(length for _start, length in inside + outside)
    assert covered == sum(length for _start, length in runs)


def test_tiered_runs_read_each_tier_in_turn():
    runs = [(0x1000, 0x4000)]
    tiers = [[(0x4000, 0x5000)], [(0x2000, 0x3000)], []]
    assert sh.scudo_tiered_runs(runs, tiers) == [
        (0x4000, 0x1000), (0x2000, 0x1000), (0x1000, 0x1000), (0x3000, 0x1000)]
    assert sh.scudo_tiered_runs(runs, []) == runs
    assert sh.scudo_split_runs(runs, []) == ([], runs)


def test_read_tiers_put_the_scudo_heap_first_and_files_last():
    """Proof mappings, then every Scudo mapping, then other anonymous memory, files last."""
    maps = [(0x1000, 0x2000, "/data/app/base.apk", True),
            (0x2000, 0x3000, "[anon:dalvik-main space]", False),
            (0x3000, 0x4000, "[anon:scudo:primary]", False),
            (0x4000, 0x5000, "[anon:scudo:secondary]", False),
            (0x5000, 0x6000, "[anon:cipher_state]", False)]
    proof, heap, anon = sh.scudo_read_tiers(maps, {"[anon:cipher_state]"},
                                            {"[anon:scudo:primary]"})
    assert proof == [(0x5000, 0x6000)]
    assert heap == [(0x3000, 0x4000), (0x4000, 0x5000)]
    assert anon == [(0x2000, 0x3000)]
    order = sh.scudo_tiered_runs([(0x1000, 0x5000)], [proof, heap, anon])
    assert [start for start, _length in order] == [0x5000, 0x3000, 0x4000, 0x2000, 0x1000]


def test_block_mapping_names_default_to_the_primary():
    recipe = {"locators": [{"kind": "scudo_block", "params": {"mapping_names": ["[anon:x]"]}},
                           {"kind": "scudo_block", "params": {}},
                           {"kind": "entropy", "params": {}}]}
    assert sh.scudo_block_mapping_names(recipe) == {"[anon:x]", "[anon:scudo:primary]"}


def test_proof_mapping_names_collects_every_site():
    recipe = {"locators": [{"kind": "anchor_regex", "params": {}},
                           {"kind": "scudo_block", "params": {"sites": [
                               {"proof_mappings": ["[anon:scudo:primary]"]},
                               {"proof_mappings": ["[anon:.bss]", "[anon:scudo:primary]"]}]}}]}
    assert sh.proof_mapping_names(recipe) == {"[anon:scudo:primary]", "[anon:.bss]"}


def test_the_inlined_runtime_is_py38_and_stdlib_only():
    source = sh.runtime_source()
    module_text = open(sh.__file__, encoding="utf-8").read()
    assert sh.RUNTIME_BEGIN + source + sh.RUNTIME_END in module_text
    tree = ast.parse(source, feature_version=(3, 8))
    imports = [n for n in ast.walk(tree) if isinstance(n, (ast.Import, ast.ImportFrom))]
    assert not imports, "the inlined block must need no import"
    namespace: dict = {}
    exec(compile(source, "<scudo-runtime>", "exec"), namespace)  # noqa: S102 - own source
    assert namespace["scudo_header_needle"](3, 0, 40) == sh.scudo_header_needle(3, 0, 40)

"""NT heap LFH front end and front-end profile selection (synthetic).

The fixtures follow the Win10 19045 x64 layout measured on real ssh.exe
minidumps (see ``tests/test_heap_ntheap_lfh_win10.py`` for the block-header,
state cross-check and key-free fallback cases).
"""

from __future__ import annotations

from memdiver.heap.allocators import ntheap
from memdiver.heap.allocators import ntheap_layouts as L
from memdiver.heap.model import ChunkState
from memdiver.heap.registry import ParseOptions
from tests.test_heap_ntheap_synth import (PROFILE_1507, NtHeapImage, open_image)

__all__ = ["open_image"]  # the fixture is used by name

SUBS = [(0x30, 20, (0, 3, 5)), (0x50, 10, (1,))]


def _lfh_image(**lfh_kw) -> NtHeapImage:
    image = NtHeapImage()
    image.entry(0x40)
    image.lfh(lfh_kw.pop("subs", SUBS), **lfh_kw)
    image.entry(0x60)
    return image.finish()


def _parse(ctx):
    return ntheap.parse_ntheap(ctx.memory, ctx, ParseOptions())


def _lfh_blocks(layout):
    return [c for c in layout.chunks if c.extra.get("component") == "lfh"
            and not c.extra.get("meta")]


def _assert_blocks_match(layout, image):
    blocks = _lfh_blocks(layout)
    want = []
    for sub, (_stride, _count, busy) in zip(image.subsegments, SUBS):
        start = sub["user"] + sub["fao"]
        want += [(start + i * sub["stride"] + 8, sub["stride"],
                  ChunkState.IN_USE if i in busy else ChunkState.FREE)
                 for i in range(sub["count"])]
    assert [(c.va, c.size, c.state) for c in blocks] == want


def _no_overlap(layout):
    chunks = layout.chunks
    return all(a.end <= b.va for a, b in zip(chunks, chunks[1:]))


def test_encoded_offsets_recover_the_key_and_place_every_block(open_image):
    image = _lfh_image()
    layout = _parse(open_image(image.synth()))
    lfh = layout.coverage["ntheap"]["heaps"][0]["lfh"]
    assert lfh["offsets_mode"] == "key"
    assert (lfh["subsegments"], lfh["placed"], lfh["blocks"], lfh["busy"]) == (2, 2, 30, 4)
    _assert_blocks_match(layout, image)
    assert _no_overlap(layout)
    assert layout.coverage["ntheap"]["heaps"][0]["frontend_profile"] == "nt_1903plus"
    assert ntheap.probe_ntheap(open_image(image.synth())).score == 1.0


def test_lfh_block_shape_and_userdata_header_meta(open_image):
    image = _lfh_image()
    layout = _parse(open_image(image.synth()))
    sub = image.subsegments[0]
    header = layout.chunk_at(sub["user"])
    assert header.extra["meta"] and header.bin == "nt_lfh_userdata_header"
    block = layout.chunk_at(sub["user"] + sub["fao"] + 3 * sub["stride"] + 0x10)
    assert (block.header_len, block.user_len, block.bin) == (8, 0x28, "nt_lfh_48")
    assert block.extra["index"] == 3 and block.state is ChunkState.IN_USE
    free = layout.chunk_at(sub["user"] + sub["fao"] + sub["stride"] + 8)
    assert free.state is ChunkState.FREE and free.extra["residue"] is True


def test_plain_offsets_need_no_key(open_image):
    image = _lfh_image(plain=True)
    layout = _parse(open_image(image.synth()))
    assert layout.coverage["ntheap"]["heaps"][0]["lfh"]["offsets_mode"] == "plain"
    _assert_blocks_match(layout, image)


def test_1507_front_end_offsets_are_selected_by_self_check(open_image):
    image = _lfh_image(profile=PROFILE_1507)
    layout = _parse(open_image(image.synth()))
    stats = layout.coverage["ntheap"]["heaps"][0]
    assert stats["frontend_profile"] == "nt_1507" and stats["lfh"]["placed"] == 2
    _assert_blocks_match(layout, image)


def test_lfh_heap_not_pointing_back_is_refused_but_backend_stays(open_image):
    image = _lfh_image(back_pointer=0xDEAD_0000)
    layout = _parse(open_image(image.synth()))
    stats = layout.coverage["ntheap"]["heaps"][0]
    assert "lfh" not in stats and stats["frontend_refusal"].startswith("_LFH_HEAP.Heap != heap")
    assert not _lfh_blocks(layout)
    assert stats["entries"] == stats["checksum_ok"] == 5  # 2 + 2 UserBlocks hosts + filler
    assert any("LFH refused" in d for d in layout.diagnostics)


def test_ambiguous_single_subsegment_is_emitted_opaque(open_image):
    image = _lfh_image(subs=[(0x30, 20, (0,))], host_slack=0x20, block_headers=False)
    layout = _parse(open_image(image.synth()))
    lfh = layout.coverage["ntheap"]["heaps"][0]["lfh"]
    assert (lfh["offsets_mode"], lfh["placed"], lfh["opaque"]) == ("per-subsegment", 0, 1)
    opaque = layout.chunk_at(image.subsegments[0]["user"] + 0x100)
    assert opaque.bin == "nt_lfh_subsegment_opaque" and opaque.extra["meta"]
    assert any("RtlpLFHKey not derived" in d for d in layout.diagnostics)


def test_bitmap_size_mismatch_leaves_states_unknown(open_image):
    image = _lfh_image()
    image.put(image.subsegments[0]["user"] + L.UD_BITMAP_SIZE, "<Q", 999)
    layout = _parse(open_image(image.synth()))
    first = [c for c in _lfh_blocks(layout)
             if c.extra["subsegment_va"] == image.subsegments[0]["va"]]
    assert first and all(c.state is ChunkState.UNKNOWN for c in first)


def test_broken_userblocks_back_pointer_drops_that_subsegment(open_image):
    image = _lfh_image()
    image.put(image.subsegments[1]["user"] + L.UD_SUBSEGMENT, "<Q", 0x1234_0000)
    layout = _parse(open_image(image.synth()))
    lfh = layout.coverage["ntheap"]["heaps"][0]["lfh"]
    assert lfh["subsegments"] == 1 and lfh["refused_subsegments"] == 1

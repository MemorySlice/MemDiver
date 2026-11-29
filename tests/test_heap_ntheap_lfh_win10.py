"""Win10 19045 x64 LFH details: block headers, state cross-check, key-free fallback.

The synthetic subsegments follow the layout measured on real Win10 22H2 x64
ssh.exe minidumps: ``FirstAllocationOffset`` = align16(0x38 + bitmap bytes),
an encoded ``SubSegmentCode`` and a plain ``UnusedBytes`` in every block's
``_HEAP_ENTRY``, and up to one whole spare stride after the last block. Every
VA and key here is invented.
"""

from __future__ import annotations

import pytest

from memdiver.heap.allocators import ntheap
from memdiver.heap.allocators import ntheap_layouts as L
from memdiver.heap.allocators import ntheap_lfh as F
from memdiver.heap.allocators import winheap_common as W
from memdiver.heap.model import ChunkState
from memdiver.heap.platform import MappedRegion
from memdiver.heap.registry import ParseOptions
from tests.test_heap_ntheap_synth import LFH_KEY, NtHeapImage, open_image

__all__ = ["open_image"]  # the fixture is used by name

SUBS = [(0x50, 24, (0, 4, 5, 23)), (0x30, 19, (1, 2)), (0x40, 100, (0, 70, 99))]


def _image(subs=SUBS, **kw) -> NtHeapImage:
    image = NtHeapImage(size=0x20000)
    image.entry(0x40)
    image.lfh(subs, **kw)
    image.entry(0x60)
    return image.finish()


def _layout(ctx):
    return ntheap.parse_ntheap(ctx.memory, ctx, ParseOptions())


def _lfh_stats(layout):
    return layout.coverage["ntheap"]["heaps"][0]["lfh"]


def _blocks(layout, sub=None):
    return [c for c in layout.chunks if c.extra.get("component") == "lfh"
            and not c.extra.get("meta")
            and (sub is None or c.extra["subsegment_va"] == sub["va"])]


def _entry(sub, index):
    return sub["user"] + sub["fao"] + index * sub["stride"]


# -- pure helpers -------------------------------------------------------------------------


@pytest.mark.parametrize("count, fao", [(1, 0x40), (64, 0x40), (65, 0x50), (192, 0x50),
                                        (193, 0x60), (256, 0x60)])
def test_expected_first_offset_follows_the_bitmap_size(count, fao):
    assert F.expected_first_offset(count) == fao


def test_header_code_decodes_to_the_block_offset_in_user_blocks():
    user, heap, key = 0x1_0000_1000, 0x1_0000_0000, 0x1234_5678
    entry = user + 0x40 + 3 * 0x50
    code = L.lfh_header_code(key, heap, entry, user)
    plain = code ^ key ^ heap ^ (entry >> 4)
    assert plain & 0xFFFF_FFFF == ((entry - user) >> 4) << 16


# -- placement and headers ---------------------------------------------------------------


def test_every_block_header_decodes_and_states_agree(open_image):
    image = _image()
    layout = _layout(open_image(image.synth()))
    stats = _lfh_stats(layout)
    assert stats["offsets_mode"] == "key" and stats["placed"] == 3
    assert stats["headers_checked"] == stats["headers_ok"] == 24 + 19 + 100
    assert stats["state_conflicts"] == 0 and stats["busy"] == 4 + 2 + 3
    third = image.subsegments[2]
    assert third["fao"] == 0x50  # 100 blocks -> 16 bitmap bytes
    assert [c.va for c in _blocks(layout, third)][:2] == [_entry(third, 0) + 8,
                                                         _entry(third, 1) + 8]


def test_busy_block_reports_requested_size_and_user_range(open_image):
    image = _image()
    layout = _layout(open_image(image.synth()))
    sub = image.subsegments[0]
    key_va = _entry(sub, 4) + 0x10
    block = layout.chunk_at(key_va)
    assert block.state is ChunkState.IN_USE and block.user_va == key_va
    assert (block.va, block.size, block.header_len, block.user_len) == (
        _entry(sub, 4) + 8, 0x50, 8, 0x48)
    assert block.extra["requested_size"] == 0x50 - 0x10
    assert block.extra["header_ok"] is True and block.extra["unused_bytes_raw"] == 0x90
    free = layout.chunk_at(_entry(sub, 1) + 0x10)
    assert free.state is ChunkState.FREE and "requested_size" not in free.extra


def test_subsegment_chunks_tile_the_host_entry_exactly(open_image):
    image = _image(host_slack=0x40)  # > one whole 0x30 stride, < two of any
    layout = _layout(open_image(image.synth()))
    for sub in image.subsegments:
        host_lo = sub["host"] + 8
        chunks = sorted((c for c in layout.chunks
                         if c.extra.get("subsegment_va") == sub["va"]), key=lambda c: c.va)
        assert chunks[0].va == host_lo and chunks[0].bin == "nt_lfh_userdata_header"
        assert all(a.end == b.va for a, b in zip(chunks, chunks[1:]))
        assert chunks[-1].bin == "nt_lfh_tail"
    assert all(a.end <= b.va for a, b in zip(layout.chunks, layout.chunks[1:]))
    explained = layout.coverage["ntheap"]["explained_bytes"]
    assert explained == layout.coverage["ntheap"]["owned_committed_bytes"]


def test_spare_stride_tail_still_yields_the_key(open_image):
    image = _image(subs=[(0x30, 19, (0,)), (0x50, 24, (3,))], host_slack=0x30)
    stats = _lfh_stats(_layout(open_image(image.synth())))
    assert (stats["offsets_mode"], stats["placed"], stats["opaque"]) == ("key", 2, 0)


def test_block_headers_break_a_key_tie(open_image):
    image = _image(subs=[(0x30, 20, (0, 7))], host_slack=0x20)
    subs = F.walk_lfh(_reader(open_image, image), image.va + 0x20_0000, image.mask).subsegments
    candidates = {s.va: F.offset_candidates(s) for s in subs}
    assert len(F.key_candidates(subs, image.va + 0x20_0000, candidates)[0]) > 1
    layout = _layout(open_image(image.synth()))
    stats = _lfh_stats(layout)
    assert (stats["offsets_mode"], stats["placed"]) == ("key", 1)
    assert stats["headers_ok"] == 20
    assert [c.va for c in _blocks(layout)][0] == _entry(image.subsegments[0], 0) + 8


def _reader(open_image, image):
    return W.reader_in_context(open_image(image.synth()))


# -- cross-checks and refusals ------------------------------------------------------------


def test_bitmap_contradicting_unused_bytes_leaves_the_state_unknown(open_image):
    image = _image()
    sub = image.subsegments[0]
    image.put(sub["user"] + L.UD_BITMAP_DATA, "<B", 0b0011_0000)  # clears bit 0 (busy)
    layout = _layout(open_image(image.synth()))
    assert _lfh_stats(layout)["state_conflicts"] == 1
    assert layout.chunk_at(_entry(sub, 0) + 0x10).state is ChunkState.UNKNOWN
    assert layout.chunk_at(_entry(sub, 4) + 0x10).state is ChunkState.IN_USE
    assert any("UnusedBytes contradicts BusyBitmap" in d for d in layout.diagnostics)


def test_a_corrupt_header_code_is_reported_not_hidden(open_image):
    image = _image()
    sub = image.subsegments[1]
    image.put(_entry(sub, 2) + L.LFH_HDR_CODE, "<I", 0xDEAD_BEEF)
    layout = _layout(open_image(image.synth()))
    stats = _lfh_stats(layout)
    assert stats["headers_checked"] - stats["headers_ok"] == 1
    assert layout.chunk_at(_entry(sub, 2) + 0x10).extra["header_ok"] is False
    assert any("block headers do not decode" in d for d in layout.diagnostics)


def test_key_free_fallback_places_by_unused_bytes(open_image):
    image = _image(subs=[(0x30, 20, (0, 7)), (0x50, 24, (3,))], host_slack=0x20)
    first = image.subsegments[0]
    image.put(first["user"] + L.UD_ENCODED_OFFSETS, "<I", 0x0BAD_F00D)  # no key survives
    layout = _layout(open_image(image.synth()))
    stats = _lfh_stats(layout)
    assert (stats["offsets_mode"], stats["placed"], stats["opaque"]) == ("per-subsegment", 2, 0)
    assert stats["headers_checked"] == 0
    assert [c.va for c in _blocks(layout, first)][0] == _entry(first, 0) + 8
    assert layout.chunk_at(_entry(first, 7) + 0x10).state is ChunkState.IN_USE
    assert any("RtlpLFHKey not derived" in d for d in layout.diagnostics)


def test_key_free_fallback_without_headers_stays_opaque(open_image):
    image = _image(subs=[(0x30, 20, (0,))], host_slack=0x20, block_headers=False)
    stats = _lfh_stats(_layout(open_image(image.synth())))
    assert (stats["offsets_mode"], stats["placed"], stats["opaque"]) == ("per-subsegment", 0, 1)


# -- the key in ntdll's data --------------------------------------------------------------


def test_recovered_key_is_counted_in_the_given_data_spans(open_image):
    image = _image()
    spot = image.va + 0x1_8000
    image.put(spot, "<I", LFH_KEY)
    reader = _reader(open_image, image)
    lfh = image.va + 0x20_0000
    walk = F.walk_lfh(reader, lfh, image.mask, [(spot - 0x100, spot + 0x100)])
    assert walk.offsets_mode == "key" and walk.key_in_ntdll == 1
    assert F.walk_lfh(reader, lfh, image.mask).key_in_ntdll is None


def test_ntdll_data_spans_keep_captured_writable_ntdll_maps_only():
    ntdll = "C:\\Windows\\System32\\ntdll.dll"
    regions = [MappedRegion(0x7000_0000, 0x1000, "r-x", "ntdll", ntdll, True),
               MappedRegion(0x7000_1000, 0x2000, "rw-", "ntdll", ntdll, True),
               MappedRegion(0x7000_3000, 0x1000, "rw-", "ntdll", ntdll, False),
               MappedRegion(0x7100_0000, 0x1000, "rw-", "k32", "kernel32.dll", True)]

    class _Ctx:
        pass

    ctx = _Ctx()
    ctx.regions = regions
    assert ntheap._ntdll_data_spans(ctx) == [(0x7000_1000, 0x7000_3000)]

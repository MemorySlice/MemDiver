"""Windows minidump members bounded by their parsed segment / NT heap (synthetic only).

``windows_heap_bounded_member`` of a minidump ``.msl`` whose Windows heap parses pairs
and follows pointers through the heap's BLOCKS
(:class:`~memdiver.engine.pointer_alignment.HeapLayoutObjects`); for one whose heap does
not parse it is ``None`` and the :data:`UNPARSED_HEAP_WINDOW` window member, which is also
``member_from_source``'s default, takes its place. The
dumps are the pointer-chain minidumps of ``test_minidump_alignment_windows``
(``ssh.exe`` slot -> H, H+0x400 -> O, O+0x20 -> key); the heap layouts are either
parsed from the synthetic segment + NT heap process (``_heap_winheap_fixtures``)
or hand-built over those VAs. Every VA and key is invented.
"""

from __future__ import annotations

import random
from pathlib import Path
from typing import Dict, Sequence, Tuple

import pytest

from memdiver.engine import pointer_alignment as PA
from memdiver.engine.pointer_alignment import (
    EXTENT_ALLOCATOR, STATE_IN_USE, UNPARSED_HEAP_WINDOW, WINDOWS_HEAP_KINDS,
    HeapLayoutObjects, ObjectExtent, member_from_source, module_slot_runs, propagate)
from memdiver.engine.pointer_paths import learn_paths_from_sources
from memdiver.heap import analyze as heap_analyze
from memdiver.heap.allocators import segheap
from memdiver.heap.model import AllocatorKind, ChunkState, HeapChunk, HeapLayout
from memdiver.heap.registry import ParseOptions
from tests import _heap_winheap_fixtures as WF
from tests.test_minidump_alignment_windows import (
    HEAP_HOP, KEY_LEN, OBJECT_HOP, ROOT_OFFSET, _layout_msl, _pointer_chain_msl, opened)

__all__ = ["opened"]  # the fixture, re-exported for pytest

HEADER = 0x10
#: User sizes of the blocks holding H and O: neither equals the 0x800 window.
H_BLOCK = 0x480
O_BLOCK = 0x40
LAYOUTS = [(0x7FF6_0000_0000, 0x2000_0000, 0x2400_0000, 0x2800_0000),
           (0x7FF7_5550_0000, 0x3100_0000, 0x3580_0000, 0x3A00_0000)]
CHAIN_SIGNATURE = ("ssh.exe", ROOT_OFFSET, (HEAP_HOP, OBJECT_HOP), 0, KEY_LEN)


# --------------------------------------------------------------------- builders


def _block(user_va: int, user_len: int, state: ChunkState = ChunkState.IN_USE,
           kind: str = "segment_heap") -> HeapChunk:
    """A heap block whose user data starts at *user_va* (its header just before)."""
    return HeapChunk(va=user_va - HEADER, size=user_len + HEADER, state=state,
                     header_len=HEADER, user_va=user_va, user_len=user_len,
                     bin="seg_vs", extra={"allocator": kind})


def _chain_layout(heap: int, obj: int, key_va: int, *, h_len: int = H_BLOCK,
                  o_state: ChunkState = ChunkState.IN_USE,
                  kind: AllocatorKind = AllocatorKind.SEGMENT_HEAP) -> HeapLayout:
    """Blocks over one chain dump's H / O / key (O as an NT heap chunk, composed in)."""
    return HeapLayout(allocator=kind, chunks=(
        _block(heap, h_len), _block(obj, O_BLOCK, o_state, "nt_heap"),
        _block(key_va, KEY_LEN)))


def _chain_dumps(tmp_path: Path):
    rng = random.Random(4321)
    keys = [rng.randbytes(KEY_LEN) for _ in LAYOUTS]
    paths = [_pointer_chain_msl(tmp_path, f"chain{i}", *layout, key)
             for i, (layout, key) in enumerate(zip(LAYOUTS, keys))]
    return paths, keys


def _serve_layouts(monkeypatch, by_path: Dict[str, HeapLayout]) -> None:
    """``analyze_heap_in_context`` answers each dump with its hand-built layout."""
    def fake(source, allocator="auto"):
        return by_path[Path(source.path).name], None
    monkeypatch.setattr(heap_analyze, "analyze_heap_in_context", fake)


def _bounded(source):
    """Windows heap blocks bound the member's objects, else the window member."""
    return PA.windows_heap_bounded_member(source) or PA._unparsed_heap_member(source)


def _parsed_chain(tmp_path, opened, monkeypatch, **layout_kw) -> Tuple[Sequence, Sequence]:
    paths, keys = _chain_dumps(tmp_path)
    _serve_layouts(monkeypatch, {p.name: _chain_layout(*layout[1:], **layout_kw)
                                 for p, layout in zip(paths, LAYOUTS)})
    return opened(*paths), keys


# --------------------------------------------------------------------- member_from_source


def test_windows_heap_kinds_are_the_segment_and_nt_heap():
    assert WINDOWS_HEAP_KINDS == {AllocatorKind.SEGMENT_HEAP.value, AllocatorKind.NTHEAP.value}


def test_parsed_windows_heap_bounds_a_target_by_its_busy_block(tmp_path, opened, monkeypatch):
    sources, _keys = _parsed_chain(tmp_path, opened, monkeypatch)
    member = _bounded(sources[0])
    heap = LAYOUTS[0][1]
    assert isinstance(member.objects, HeapLayoutObjects)
    assert member.pointer_window is None
    assert member.objects.object_at(heap + HEAP_HOP) == ObjectExtent(heap, H_BLOCK, STATE_IN_USE)


def test_freed_and_header_bytes_are_not_busy_extents(tmp_path, opened, monkeypatch):
    sources, _keys = _parsed_chain(tmp_path, opened, monkeypatch, o_state=ChunkState.FREE)
    objects = _bounded(sources[0]).objects
    _exe, heap, obj, _key = LAYOUTS[0]
    assert objects.object_at(obj).state == "free"
    assert objects.object_at(heap - 4).state == "header"
    assert objects.object_at(0x7000_0000) is None


def test_real_segment_and_nt_heap_parse_bounds_member_targets(tmp_path, opened, monkeypatch):
    """The composed layout of the synthetic process: both kinds' blocks bound targets."""
    ctx = WF.windows_process(process_heap="segment")
    layout = segheap.parse_segment_heap(ctx.memory, ctx, ParseOptions())
    monkeypatch.setattr(heap_analyze, "analyze_heap_in_context", lambda s, a="auto": (layout, ctx))
    (src,) = opened(_layout_msl(tmp_path, "a", 0x7FF6_0000_0000))
    objects = _bounded(src).objects
    for kind in WINDOWS_HEAP_KINDS:
        busy = next(c for c in layout.chunks if c.extra.get("allocator") == kind
                    and c.state is ChunkState.IN_USE and c.user_len > 8)
        extent = objects.object_at(busy.user_va + 8)
        assert extent == ObjectExtent(busy.user_va, busy.user_len, STATE_IN_USE)
        assert extent.size != UNPARSED_HEAP_WINDOW


@pytest.mark.parametrize("layout", [
    HeapLayout(allocator=AllocatorKind.SEGMENT_HEAP),                     # parsed, 0 chunks
    HeapLayout(allocator=AllocatorKind.NTHEAP),
    HeapLayout(allocator=AllocatorKind.GENERIC, chunks=(_block(0x2000_0100, 0x40),)),
], ids=["segment-0-chunks", "nt-0-chunks", "generic"])
def test_unparsed_windows_heap_falls_back_to_the_window(tmp_path, opened, monkeypatch, layout):
    monkeypatch.setattr(heap_analyze, "analyze_heap_in_context", lambda s, a="auto": (layout, None))
    (src,) = opened(_layout_msl(tmp_path, "a", 0x7FF6_0000_0000))
    member = _bounded(src)
    assert member.pointer_window == UNPARSED_HEAP_WINDOW
    assert member.objects.object_at(0x2000_0100) is None


def test_synthetic_minidump_without_a_heap_keeps_the_window(tmp_path, opened):
    (src,) = opened(_layout_msl(tmp_path, "a", 0x7FF6_0000_0000))
    assert _bounded(src).pointer_window == UNPARSED_HEAP_WINDOW


def test_default_minidump_member_stays_the_window_even_when_the_heap_parses(
        tmp_path, opened, monkeypatch):
    sources, _keys = _parsed_chain(tmp_path, opened, monkeypatch)
    member = member_from_source(sources[0])
    assert member.pointer_window == UNPARSED_HEAP_WINDOW
    assert member.objects.object_at(LAYOUTS[0][1]) is None


def test_non_minidump_member_never_consults_the_windows_heap(tmp_path, opened, monkeypatch):
    """The Linux / Android / CPython / Go branch is untouched: ``_objects_of`` as before."""
    layout = _chain_layout(*LAYOUTS[0][1:], kind=AllocatorKind.PTMALLOC2)
    monkeypatch.setattr(heap_analyze, "analyze_heap_in_context", lambda s, a="auto": (layout, None))
    monkeypatch.setattr("memdiver.core.module_relative.is_minidump_module_msl", lambda s: False)
    monkeypatch.setattr(PA, "_windows_heap_layout", _must_not_run)
    (src,) = opened(_layout_msl(tmp_path, "a", 0x7FF6_0000_0000))
    assert PA.windows_heap_bounded_member(src) is None
    member = member_from_source(src)
    assert type(member.objects) is HeapLayoutObjects
    assert member.pointer_window is None


def test_explicit_allocator_bypasses_the_minidump_branch(tmp_path, opened, monkeypatch):
    layout = _chain_layout(*LAYOUTS[0][1:])
    monkeypatch.setattr(heap_analyze, "analyze_heap_in_context", lambda s, a="auto": (layout, None))
    monkeypatch.setattr(PA, "_unparsed_heap_member", _must_not_run)
    (src,) = opened(_layout_msl(tmp_path, "a", 0x7FF6_0000_0000))
    member = member_from_source(src, "segment_heap")
    assert member.pointer_window is None


def _must_not_run(source):
    raise AssertionError("the minidump branch ran")


# --------------------------------------------------------------------- propagation / paths


def test_propagated_pair_gets_the_block_extent_not_the_window(tmp_path, opened, monkeypatch):
    sources, _keys = _parsed_chain(tmp_path, opened, monkeypatch)
    members = [_bounded(s) for s in sources]
    result = propagate(members, module_slot_runs(members))
    by_start = {o.member_vas: o for o in result.objects}
    heap_pair = by_start[tuple(layout[1] for layout in LAYOUTS)]
    obj_pair = by_start[tuple(layout[2] for layout in LAYOUTS)]
    assert (heap_pair.length, heap_pair.extent_source) == (H_BLOCK, EXTENT_ALLOCATOR)
    assert (obj_pair.length, obj_pair.extent_source) == (O_BLOCK, EXTENT_ALLOCATOR)


def test_window_member_pairs_the_same_heap_slot_by_window(tmp_path, opened):
    """Control: without a parsed heap the same pair is a window, not the block."""
    paths, _keys = _chain_dumps(tmp_path)
    members = [_bounded(s) for s in opened(*paths)]
    result = propagate(members, module_slot_runs(members))
    heap_pair = next(o for o in result.objects
                     if o.member_vas == tuple(layout[1] for layout in LAYOUTS))
    assert heap_pair.extent_source == "window"
    assert heap_pair.length != H_BLOCK


def test_learns_the_chain_through_busy_blocks(tmp_path, opened, monkeypatch):
    sources, keys = _parsed_chain(tmp_path, opened, monkeypatch)
    learned = learn_paths_from_sources(sources, keys, member_factory=_bounded)
    assert learned.reason is None, learned.summary()
    assert CHAIN_SIGNATURE in {p.signature for p in learned.paths}


def test_hop_beyond_the_busy_block_is_not_a_path(tmp_path, opened, monkeypatch):
    """H's block ends before H+0x400: the window member's path is not an object path."""
    sources, keys = _parsed_chain(tmp_path, opened, monkeypatch, h_len=0x100)
    learned = learn_paths_from_sources(sources, keys, member_factory=_bounded)
    assert CHAIN_SIGNATURE not in {p.signature for p in learned.paths}


def test_freed_intermediate_block_is_not_followed(tmp_path, opened, monkeypatch):
    sources, keys = _parsed_chain(tmp_path, opened, monkeypatch, o_state=ChunkState.FREE)
    learned = learn_paths_from_sources(sources, keys, member_factory=_bounded)
    assert CHAIN_SIGNATURE not in {p.signature for p in learned.paths}

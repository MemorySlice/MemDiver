"""``heap_policy="user_data"`` on the Windows heaps (segment heap + NT heap).

Synthetic only. Busy and freed block payloads are user data (freed ones as
FREE_DATA, i.e. flagged ``freed``); every allocator-metadata class -- segment
heap header, page-segment header (page-range descriptors), VS / LFH subsegment
headers, VS chunk headers and free links, the metadata heap, the NT ``_HEAP``
header, HEAP_ENTRY headers, NT free links and LFH UserBlocks headers -- is
dropped. Both kinds pass the ``user_data`` allocator gate; jemalloc stays refused;
the segment heap is reduce-ready (since 2026-11-21), the NT heap is not.
"""

from __future__ import annotations

from types import SimpleNamespace

import numpy as np
import pytest

from memdiver.app import _pipeline_heap
from memdiver.core.service_errors import CapabilityError, ErrorCategory
from memdiver.engine.candidate_heap import USER_DATA_ROLES, user_data_mask
from memdiver.engine.candidate_pipeline import reduce_search_space
from memdiver.engine.consensus_heap import HeapRoleRuns
from memdiver.heap.allocators import ntheap, segheap, segheap_layouts as SL
from memdiver.heap.model import ChunkState, HeapRole
from memdiver.heap.registry import ParseOptions
from tests import _heap_segheap_fixtures as F
from tests import _heap_winheap_fixtures as WF
from tests.test_heap_ntheap_synth import NtHeapImage, open_image

__all__ = ["open_image"]  # the fixture is used by name

PARSERS = {"segment": segheap.parse_segment_heap, "nt": ntheap.parse_ntheap}
SEGMENT_METADATA_BINS = ("seg_heap_header", "seg_page_segment_header",
                         "seg_vs_subsegment_header", "seg_lfh_subsegment_header")


# -- helpers ------------------------------------------------------------------------------


def _composite(process_heap: str):
    ctx = WF.windows_process(process_heap=process_heap)
    return PARSERS[process_heap](ctx.memory, ctx, ParseOptions())


def _roles(layout, va: int, n: int):
    return {role for _va, _n, role in layout.role_runs(va, va + n)}


def _covered(layout, va: int, n: int) -> int:
    return sum(length for _va, length, _role in layout.role_runs(va, va + n))


def _kept(layout, va: int, n: int) -> bool:
    """Every byte of ``[va, va + n)`` is chunk user data."""
    return _covered(layout, va, n) == n and _roles(layout, va, n) <= USER_DATA_ROLES


def _kept_bytes(layout, va: int, n: int) -> int:
    return sum(length for _va, length, role in layout.role_runs(va, va + n)
               if role in USER_DATA_ROLES)


def _chunks(layout, *, allocator: str, bin_prefix: str, state=None):
    """Block chunks (never the ``meta`` header chunks) of one allocator / bin family."""
    return [c for c in layout.chunks
            if c.extra.get("allocator") == allocator and (c.bin or "").startswith(bin_prefix)
            and not c.extra.get("meta") and (state is None or c.state is state)]


def _segment_part(layout, role: HeapRole, *, allocator: str, bin_prefix: str):
    """``(va, len)`` of every *role* segment of the matching chunks."""
    return [(lo, hi - lo)
            for chunk in _chunks(layout, allocator=allocator, bin_prefix=bin_prefix)
            for lo, hi, seg_role in chunk.role_segments() if seg_role is role]


# -- busy and freed payloads are kept ------------------------------------------------------


@pytest.mark.parametrize("process_heap", ["segment", "nt"])
@pytest.mark.parametrize("allocator,bin_prefix", [
    ("segment_heap", "seg_lfh_"), ("segment_heap", "seg_vs"),
    ("segment_heap", "seg_backend"), ("nt_heap", "nt_backend")])
def test_busy_block_payload_is_kept(process_heap, allocator, bin_prefix):
    layout = _composite(process_heap)
    busy = _chunks(layout, allocator=allocator, bin_prefix=bin_prefix,
                   state=ChunkState.IN_USE)
    assert busy
    for chunk in busy:
        assert _kept(layout, chunk.user_va, chunk.user_len)
        assert _roles(layout, chunk.user_va, chunk.user_len) == {HeapRole.USER_DATA}


@pytest.mark.parametrize("process_heap", ["segment", "nt"])
@pytest.mark.parametrize("allocator,bin_prefix", [
    ("segment_heap", "seg_lfh_"), ("segment_heap", "seg_vs"),
    ("segment_heap", "seg_free_range"), ("nt_heap", "nt_backend")])
def test_freed_block_payload_is_kept_as_free_data(process_heap, allocator, bin_prefix):
    layout = _composite(process_heap)
    freed = _chunks(layout, allocator=allocator, bin_prefix=bin_prefix,
                    state=ChunkState.FREE)
    assert freed
    for chunk in freed:
        assert chunk.extra["residue"] is True
        assert _kept_bytes(layout, chunk.va, chunk.size) > 0
    payload = _segment_part(layout, HeapRole.FREE_DATA, allocator=allocator,
                            bin_prefix=bin_prefix)
    assert payload and all(_kept(layout, va, n) for va, n in payload)


def test_segment_heap_large_allocation_payload_is_kept_and_its_tail_dropped():
    mem = F.SparseMemory()
    heap = F.standard_heap(mem)
    heap.large(F.HEAP_VA + 0x900, 0x0000_0300_0000_0000, pages=1, unused=0x123)
    layout = segheap.parse_segment_heap(mem, F.context(mem), ParseOptions())
    chunk = layout.chunk_at(0x0000_0300_0000_0000)
    assert chunk.bin == "seg_large"
    assert _kept(layout, chunk.user_va, chunk.user_len)
    assert _kept_bytes(layout, chunk.user_va + chunk.user_len, 0x123) == 0


# -- every metadata class is dropped -------------------------------------------------------


@pytest.mark.parametrize("process_heap", ["segment", "nt"])
@pytest.mark.parametrize("bin_name", SEGMENT_METADATA_BINS + ("nt_heap_header",))
def test_allocator_header_classes_are_dropped(process_heap, bin_name):
    layout = _composite(process_heap)
    headers = [c for c in layout.chunks if c.bin == bin_name]
    assert headers
    for chunk in headers:
        assert _covered(layout, chunk.va, chunk.size) == chunk.size
        assert _kept_bytes(layout, chunk.va, chunk.size) == 0
        assert _roles(layout, chunk.va, chunk.size) == {HeapRole.ALLOCATOR_META}


@pytest.mark.parametrize("process_heap", ["segment", "nt"])
@pytest.mark.parametrize("allocator,bin_prefix,role", [
    ("segment_heap", "seg_vs", HeapRole.CHUNK_HEADER),
    ("segment_heap", "seg_vs", HeapRole.FREE_LINK),
    ("nt_heap", "nt_backend", HeapRole.CHUNK_HEADER),
    ("nt_heap", "nt_backend", HeapRole.FREE_LINK)])
def test_block_headers_and_free_links_are_dropped(process_heap, allocator, bin_prefix, role):
    layout = _composite(process_heap)
    parts = _segment_part(layout, role, allocator=allocator, bin_prefix=bin_prefix)
    assert parts
    assert all(_kept_bytes(layout, va, n) == 0 for va, n in parts)


def test_metadata_heap_is_dropped_entirely():
    mem = F.SparseMemory()
    F.standard_heap(mem, global_flags=SL.METADATA_HEAP_GLOBAL_FLAGS)
    layout = segheap.parse_segment_heap(mem, F.context(mem), ParseOptions())
    lo, hi = min(c.va for c in layout.chunks), max(c.end for c in layout.chunks)
    assert _covered(layout, lo, hi - lo) > 0
    assert _kept_bytes(layout, lo, hi - lo) == 0


def _nt_lfh_layout(open_image):
    image = NtHeapImage()
    image.entry(0x40)
    image.lfh([(0x30, 20, (0, 3, 5))])
    image.entry(0x60)
    image = image.finish()
    ctx = open_image(image.synth())
    return ntheap.parse_ntheap(ctx.memory, ctx, ParseOptions()), image.subsegments[0]


def test_nt_lfh_userblocks_header_and_block_headers_are_dropped(open_image):
    layout, sub = _nt_lfh_layout(open_image)
    header = layout.chunk_at(sub["user"])
    assert header.bin == "nt_lfh_userdata_header"
    assert _kept_bytes(layout, header.va, header.size) == 0
    busy = layout.chunk_at(sub["user"] + sub["fao"] + 3 * sub["stride"] + 8)
    assert busy.state is ChunkState.IN_USE
    assert _kept_bytes(layout, busy.va, busy.header_len) == 0
    assert _kept(layout, busy.user_va, busy.user_len)


def test_nt_lfh_freed_block_payload_is_kept_as_free_data(open_image):
    layout, sub = _nt_lfh_layout(open_image)
    free = layout.chunk_at(sub["user"] + sub["fao"] + sub["stride"] + 8)
    assert free.state is ChunkState.FREE
    assert _roles(layout, free.user_va, free.user_len) == {HeapRole.FREE_DATA}


# -- the user_data filter on a projected slab ---------------------------------------------


def _slab_runs(layout, lo: int, hi: int) -> HeapRoleRuns:
    rows = list(layout.role_runs(lo, hi))
    return HeapRoleRuns(
        np.array([va - lo for va, _n, _r in rows], dtype=np.int64),
        np.array([n for _va, n, _r in rows], dtype=np.int64),
        np.array([int(r) for _va, _n, r in rows], dtype=np.uint8),
        np.full(len(rows), 3, dtype=np.uint16))


def test_reduce_keeps_only_the_segment_heap_user_data():
    layout = _composite("segment")
    seg = [c for c in layout.chunks if c.extra["allocator"] == "segment_heap"
           and c.bin != "seg_large"]
    lo, hi = min(c.va for c in seg), max(c.end for c in seg)
    runs = _slab_runs(layout, lo, hi)
    size = hi - lo
    variance = np.full(size, 1e6, dtype=np.float32)
    reference = np.random.default_rng(7).integers(0, 256, size, dtype=np.uint8).tobytes()
    result = reduce_search_space(variance, reference, num_dumps=3, heap_runs=runs,
                                 heap_policy="user_data")
    kept = int(user_data_mask(runs, size).sum())
    assert kept == _kept_bytes(layout, lo, size)
    assert result.stages.heap_outside_user_data == size - kept
    for region in result.regions:
        assert user_data_mask(runs, size)[region.offset:region.offset + region.length].all()


# -- the allocator gate --------------------------------------------------------------------


_USER_RUNS = HeapRoleRuns(np.array([0], dtype=np.int64), np.array([64], dtype=np.int64),
                          np.array([int(HeapRole.USER_DATA)], dtype=np.uint8),
                          np.array([3], dtype=np.uint16))


def _cm(*allocators):
    heap = SimpleNamespace(status="ok", runs=_USER_RUNS, chunks="chunks",
                           per_dump=[{"allocator": a} for a in allocators],
                           report={"status": "ok"})
    return SimpleNamespace(heap=heap)


@pytest.mark.parametrize("allocators", [
    ("segment_heap",), ("nt_heap",), ("segment_heap", "nt_heap", "segment_heap")])
def test_user_data_policy_is_accepted_for_the_windows_heaps(allocators):
    assert set(allocators) <= set(_pipeline_heap.USER_DATA_ALLOCATORS)
    cm = _cm(*allocators)
    assert _pipeline_heap.heap_inputs_from_consensus(cm, "user_data") == (_USER_RUNS, "chunks")


def test_jemalloc_is_still_refused_next_to_a_windows_heap():
    # Was golang, which became user_data-ready on 2026-11-29.
    assert "jemalloc" not in _pipeline_heap.USER_DATA_ALLOCATORS
    with pytest.raises(CapabilityError) as exc:
        _pipeline_heap.heap_inputs_from_consensus(_cm("segment_heap", "jemalloc"), "user_data")
    assert exc.value.category == ErrorCategory.PRECONDITION
    assert "jemalloc" in str(exc.value)


def test_both_windows_heaps_are_reduce_ready():
    # user_data is an explicit opt-in; a session reduce ("auto") still only
    # resolves to the reduce-ready allocators.
    # Was ("cpython", "ptmalloc2") with neither Windows kind reduce-ready: the
    # segment heap became reduce-ready on 2026-11-21, nt_heap on 2026-11-29
    # once four real NT-primary ssh.exe processes were checked (8/8 keys kept).
    ready = _pipeline_heap.reduce_ready_allocators()
    # golang (priority 60, first) is reduce-ready since 2026-11-29 too.
    assert ready == ("golang", "cpython", "ptmalloc2", "segment_heap", "nt_heap")

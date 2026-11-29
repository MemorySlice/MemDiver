"""Span-less Go arena pages and span tables found via ``mheap_.arenas``.

Real-data motivation (G1, 2026-11-29): on one gocryptfs dump the second
heapArena's ``spans`` table got no votes (its ``mspan`` records sit in a
mapping the capture attributes to libc), so the content key's span was
missing; on wireguard-go, key copies sat in freed page-heap pages whose
table entries point at dead ``mspan`` records. Both are modelled here.
"""

from __future__ import annotations

import struct
from pathlib import Path
from typing import Dict, Optional, Tuple

import pytest

from memdiver.core.dump_source import open_dump
from memdiver.heap.allocators import golang_pages as gp
from memdiver.heap.allocators import golang_runtime as rt
from memdiver.heap.allocators.golang import SPANLESS_BIN, parse_go_heap
from memdiver.heap.allocators.golang_runtime import PAGE_SIZE, GoSpan
from memdiver.heap.memory import VaMemory
from memdiver.heap.model import ChunkState, HeapRole
from memdiver.heap.platform import memory_map_of
from memdiver.msl.enums import ArchType, OSType
from memdiver.msl.types import MslVasEntry
from memdiver.msl.writer import ModuleEntrySpec, MslWriter
from tests.test_heap_golang import (
    ARENA, ARENA_SIZE, DECOYS, EXE_PATH, META, META_SIZE, TABLE, encode_mspan, parse,
    small, standard_process)


def _span(start: int, npages: int = 1, state: int = rt.SPAN_IN_USE) -> GoSpan:
    return GoSpan(va=0x1000, start=start, npages=npages, spanclass=21, state=state,
                  elemsize=128, nelems=64, freeindex=0, alloc_count=0, alloc_bits_va=0,
                  limit=start + npages * PAGE_SIZE)


def _lookup(records: Dict[int, Tuple[Optional[GoSpan], bool]]):
    return lambda va: records.get(va, (None, False))


# -- pure rules ----------------------------------------------------------------------


@pytest.mark.parametrize("tabled,entry,record,expected", [
    (False, None, None, gp.NO_SPAN_TABLE),
    (True, None, None, gp.ENTRY_NOT_CAPTURED),
    (True, 0, None, gp.NO_SPAN_ENTRY),
    (True, 0x1000, None, gp.RECORD_NOT_CAPTURED),
    (True, 0x1000, (_span(ARENA + PAGE_SIZE), True), gp.STALE_ENTRY),
    (True, 0x1000, (_span(ARENA, state=rt.SPAN_DEAD), False), gp.FREED_SPAN),
    (True, 0x1000, (_span(ARENA), False), gp.INVALID_SPAN),
])
def test_page_reason(tabled, entry, record, expected):
    records = {0x1000: record} if record else {}
    assert gp.page_reason(ARENA, tabled, entry, _lookup(records)) == expected


def test_only_table_evidence_counts_as_free():
    assert gp.FREE_REASONS == {gp.FREED_SPAN, gp.STALE_ENTRY, gp.NO_SPAN_ENTRY}
    assert gp.GoPageRun(ARENA, 2, gp.FREED_SPAN).free
    assert not gp.GoPageRun(ARENA, 2, gp.NO_SPAN_TABLE).free


def test_classify_pages_merges_runs_by_reason():
    pages = {ARENA + i * PAGE_SIZE for i in range(6)}
    entries = {ARENA + i * PAGE_SIZE: 0 for i in range(6)}
    entries[ARENA + 3 * PAGE_SIZE] = 0x1000
    runs = gp.classify_pages(
        pages, covered=lambda p: p == ARENA + PAGE_SIZE, tabled=lambda p: True,
        entries=entries, lookup=_lookup({0x1000: (_span(ARENA + 3 * PAGE_SIZE, 1, rt.SPAN_DEAD),
                                                  False)}))
    assert [(r.va - ARENA) // PAGE_SIZE for r in runs] == [0, 2, 3, 4]
    assert [(r.npages, r.reason) for r in runs] == [
        (1, gp.NO_SPAN_ENTRY), (1, gp.NO_SPAN_ENTRY), (1, gp.FREED_SPAN), (2, gp.NO_SPAN_ENTRY)]
    assert gp.page_counts(runs) == {gp.NO_SPAN_ENTRY: 4, gp.FREED_SPAN: 1}


def test_tables_via_arena_map_reads_the_neighbouring_l2_slot():
    l2 = 0x7000_0000_0000
    words = {l2 + 8: 0x5000_0000, l2 + 16: 0x6000_0000}
    piece = (l2, bytes(8) + struct.pack("<Q", 0x5000_0000))
    found = gp.tables_via_arena_map([piece], words.get, {0x10: (0x5000_0000, 9)},
                                    [0x11, 0x10], spans_offset=0, little=True)
    assert found == {0x11: 0x6000_0000}
    assert gp.tables_via_arena_map([piece], words.get, {}, [0x11], 0, True) == {}


def test_spans_field_offset_by_release():
    assert gp.spans_field_offset(None, "go1.22.1") == 0
    assert gp.spans_field_offset(None, "go1.20.14") == 1064960
    assert gp.spans_field_offset(rt.PROFILES[0], None) is None     # 1.18-1.20 differ


# -- the synthetic process -------------------------------------------------------------


def test_standard_process_classifies_its_spanless_pages(tmp_path):
    heap = parse(standard_process().write(tmp_path / "go.msl"))
    dead = DECOYS[rt.BAD_STATE]
    reasons = {r.reason for r in heap.spanless_pages}
    assert reasons == {gp.NO_SPAN_ENTRY, gp.FREED_SPAN}
    freed = next(r for r in heap.spanless_pages if r.reason == gp.FREED_SPAN)
    assert (freed.va, freed.npages) == (dead.start, dead.npages)
    assert heap.coverage["resident_pages_without_span"] == ARENA_SIZE // PAGE_SIZE - 12
    assert heap.coverage["spanless_pages_by_reason"][gp.FREED_SPAN] == 1


def test_spanless_runs_become_free_data_chunks(tmp_path):
    heap = parse(standard_process().write(tmp_path / "go.msl"))
    layout = heap.to_heap_layout()
    dead = DECOYS[rt.BAD_STATE]
    chunk = layout.chunk_at(dead.start + 100)
    assert chunk.bin == SPANLESS_BIN and chunk.state is ChunkState.FREE
    assert chunk.extra["page_state"] == gp.FREED_SPAN and chunk.extra["span_kind"] == "none"
    roles = {role for _lo, _hi, role in chunk.role_segments()}
    assert roles == {HeapRole.FREE_DATA}
    assert {c.arena_id for c in layout.chunks} == {0}


# -- a heapArena reachable only through mheap_.arenas ---------------------------------------

ARENA2 = ARENA + (64 << 20)
META2, META2_SIZE = 0x7F00_0040_0000, 0x1_1000
MOD_RW = 0x42_0000
L2_SLOT = META + 0x2_1000


def _two_arena_process(tmp_path: Path, with_l2: bool = True) -> Path:
    """A second, unhinted arena whose two spans' records sit in a module mapping
    (never scanned), so its table gets no vote."""
    proc = standard_process()
    module, table2 = bytearray(0x1000), bytearray(META2_SIZE)
    for page in (0, 1):
        hidden = small(ARENA2 + page * PAGE_SIZE, 10, freeindex=1, va=MOD_RW + 0x100 * (page + 1))
        module[0x100 * (page + 1):0x100 * (page + 1) + 160] = encode_mspan(hidden)
        table2[8 * page:8 * page + 8] = struct.pack("<Q", hidden.va)   # spans[page]
    table2[0x1_0000] = 0b11                                       # pageInUse
    if with_l2:
        proc._put(L2_SLOT, struct.pack("<QQ", TABLE, META2))      # arenas[k], arenas[k+1]
    arena2 = bytearray(0x1_0000)
    arena2[:4] = b"KEY!"
    path = tmp_path / "two.msl"
    writer = MslWriter(path, os_type=OSType.LINUX, arch_type=ArchType.X86_64)
    writer.add_memory_region(ARENA, bytes(proc.arena), protection=0x03)
    writer.add_memory_region(ARENA2, bytes(arena2), protection=0x03)
    writer.add_memory_region(META, bytes(proc.meta), protection=0x03)
    writer.add_memory_region(META2, bytes(table2), protection=0x03)
    writer.add_memory_region(MOD_RW, bytes(module), protection=0x03)
    writer.add_vas_map([MslVasEntry(ARENA, ARENA_SIZE, 0x03, 0, ""),
                        MslVasEntry(ARENA2, 0x1_0000, 0x03, 0, ""),
                        MslVasEntry(META, META_SIZE, 0x03, 0, ""),
                        MslVasEntry(META2, META2_SIZE, 0x03, 0, ""),
                        MslVasEntry(MOD_RW, 0x1000, 0x03, 0, EXE_PATH)])
    writer.add_module_list_index([ModuleEntrySpec(MOD_RW, 0x1000, EXE_PATH)])
    writer.write()
    return path


def _parse(path: Path):
    with open_dump(path) as src:
        return parse_go_heap(VaMemory(src), memory_map_of(src))


def test_span_table_recovered_through_mheap_arenas(tmp_path):
    heap = _parse(_two_arena_process(tmp_path))
    key2 = ARENA2 // (64 << 20)
    assert heap.span_tables[key2] == (META2, 2)
    assert heap.coverage["span_tables_via_arena_map"] == 1
    span = heap.span_at(ARENA2)
    assert span is not None and span.source == "table" and span.va == MOD_RW + 0x100
    assert any("found via mheap_.arenas" in d for d in heap.diagnostics)
    assert heap.object_at(ARENA2).alloc_state == rt.ALLOCATED


def test_without_the_l2_map_the_arena_is_not_found(tmp_path):
    heap = _parse(_two_arena_process(tmp_path, with_l2=False))
    assert heap.span_at(ARENA2) is None and heap.coverage["span_tables_via_arena_map"] == 0
    assert all(a.va != ARENA2 for a in heap.arenas)          # unhinted, no validated span


def test_untabled_pages_are_kept_as_unknown(tmp_path):
    """Scan-only spans (no table located): span-less pages cannot be proven free."""
    heap = parse(standard_process(indexed=False).write(tmp_path / "go.msl"))
    assert heap.span_tables == {}
    assert {r.reason for r in heap.spanless_pages} == {gp.NO_SPAN_TABLE}
    chunk = heap.to_heap_layout().chunk_at(ARENA + 0x2_2000)
    assert chunk.state is ChunkState.UNKNOWN and chunk.extra["page_state"] == gp.NO_SPAN_TABLE
    assert {role for _lo, _hi, role in chunk.role_segments()} == {HeapRole.USER_DATA}

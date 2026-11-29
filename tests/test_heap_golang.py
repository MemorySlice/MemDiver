"""Symbol-free Go runtime heap parser (``heap/allocators/golang*.py``).

Synthetic ``.msl`` processes carry hand-built ``mspan`` records in an
anonymous metadata mapping, a ``heapArena.spans`` table, ``allocBits`` and
a ``.go.buildinfo`` header; decoys break exactly one validation rule each.
The in-repo Go samples are arena-only slices: they must parse to an empty,
clean result. Real-data acceptance lives in ``test_heap_golang_corpus.py``.
"""

from __future__ import annotations

import gzip
import shutil
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Dict, List, Optional, Sequence

import pytest

from memdiver.core.dump_source import open_dump
from memdiver.heap.allocators import golang_runtime as rt
from memdiver.heap.allocators.golang import (
    GO_ALLOCATOR_KIND, NO_ARENA_DIAGNOSTIC, UNSUPPORTED_POINTER_DIAGNOSTIC,
    find_go_version, parse_go_heap, parse_golang, probe_golang)
from memdiver.heap.allocators.golang_runtime import (
    CLASS_TO_ALLOCNPAGES, CLASS_TO_SIZE, LAYOUT_GO121, LAYOUT_GO122, PAGE_SIZE,
    GoSpan, MspanLayout, SpanGeometry, decode_mspan, span_violations)
from memdiver.heap.memory import VaMemory
from memdiver.heap.model import ChunkState, HeapRole
from memdiver.heap.platform import TargetPlatform, memory_map_of
from memdiver.heap.registry import DetectContext, ParseOptions
from memdiver.msl.enums import ArchType, OSType, PageState
from memdiver.msl.types import MslVasEntry
from memdiver.msl.writer import ModuleEntrySpec, MslWriter

REPO = Path(__file__).resolve().parents[1]
ARENA, ARENA_SIZE = 0xC0_0000_0000, 0x10_0000          # 128 Go pages
META, META_SIZE = 0x7F00_0010_0000, 0x2_2000           # not 64 MiB aligned
TABLE = META + 0x1_0000                                 # spans[8192] + pageInUse
BITS = META + 0xF000
EXE_DATA = 0x41_0000
EXE_PATH = "/usr/bin/gofake"
UNMAPPED = 0x7E00_0000_1000
_RW, _R = 0x03, 0x01
ARENAS = [(ARENA, ARENA + ARENA_SIZE)]
ALLOC_HEADERS = SpanGeometry.ALLOC_HEADERS


# -- span records ----------------------------------------------------------------


def small(start: int, sizeclass: int, noscan: bool = True,
          geometry: SpanGeometry = ALLOC_HEADERS, **overrides) -> GoSpan:
    """A valid in-use small span of *sizeclass*, then *overrides* applied."""
    elemsize, npages = CLASS_TO_SIZE[sizeclass], CLASS_TO_ALLOCNPAGES[sizeclass]
    span_bytes = npages * PAGE_SIZE
    nelems = geometry.nelems(elemsize, span_bytes, noscan)
    span = GoSpan(va=0, start=start, npages=npages, spanclass=sizeclass << 1 | noscan,
                  state=rt.SPAN_IN_USE, elemsize=elemsize, nelems=nelems,
                  freeindex=0, alloc_count=0, alloc_bits_va=0,
                  limit=start + span_bytes // elemsize * elemsize)
    return replace(span, **overrides)


def large(start: int, npages: int, size: int, **overrides) -> GoSpan:
    span = GoSpan(va=0, start=start, npages=npages, spanclass=1, state=rt.SPAN_IN_USE,
                  elemsize=npages * PAGE_SIZE, nelems=1, freeindex=1, alloc_count=1,
                  alloc_bits_va=0, limit=start + size)
    return replace(span, **overrides)


def manual(start: int, npages: int, stack: int, **overrides) -> GoSpan:
    span = GoSpan(va=0, start=start, npages=npages, spanclass=0, state=rt.SPAN_MANUAL,
                  elemsize=stack, nelems=0, freeindex=0, alloc_count=0,
                  alloc_bits_va=0, limit=start + npages * PAGE_SIZE)
    return replace(span, **overrides)


_ENCODED = {"start_addr": "start", "alloc_bits": "alloc_bits_va"}
_FIELDS = ("start_addr", "npages", "freeindex", "nelems", "alloc_bits",
           "alloc_count", "spanclass", "state", "elemsize", "limit")


def encode_mspan(span: GoSpan, layout: MspanLayout = LAYOUT_GO122) -> bytes:
    """The inverse of :func:`decode_mspan` (little-endian)."""
    raw = bytearray(layout.struct_size)
    for name in _FIELDS:
        spec = getattr(layout, name)
        value = getattr(span, _ENCODED.get(name, name))
        raw[spec.offset:spec.offset + spec.width] = value.to_bytes(spec.width, "little")
    return bytes(raw)


# The process every end-to-end test starts from (spans in address order).
KEY = bytes(range(0xA0, 0xC0))
SMALL = small(ARENA, 10, freeindex=2, alloc_count=3)          # 64 x 128 B, noscan
SCAN = small(ARENA + 0x2000, 3, noscan=False)                  # 336 x 24 B, scan
LARGE = large(ARENA + 0x4000, 5, 40_000)
STACKS = manual(ARENA + 0xE000, 4, 8192)
HEADERED = small(ARENA + 0x1_6000, 27, noscan=False)           # 14 x 576 B
VALID = (SMALL, SCAN, LARGE, STACKS, HEADERED)
SMALL_BITS = bytes([0b1000_0011]) + bytes(7)                  # slots 0, 1, 7
KEY_VA = SMALL.start + 4 * 128 + 32                            # free slot 4

_DECOY_BASE = small(ARENA + 0x2_0000, 10)
DECOYS = {
    rt.BAD_STATE: replace(_DECOY_BASE, state=rt.SPAN_DEAD),
    rt.BAD_SIZECLASS: replace(_DECOY_BASE, spanclass=68 << 1),
    rt.ELEMSIZE_MISMATCH: replace(_DECOY_BASE, elemsize=144),
    rt.NPAGES_MISMATCH: small(ARENA + 0x2_0000, 10, npages=2, nelems=128,
                              limit=ARENA + 0x2_0000 + 2 * PAGE_SIZE),
    rt.NELEMS_MISMATCH: replace(_DECOY_BASE, nelems=63),
    rt.LIMIT_MISMATCH: replace(_DECOY_BASE, limit=_DECOY_BASE.start + 8000),
    rt.COUNT_OVERFLOW: replace(_DECOY_BASE, alloc_count=65),
    rt.OUTSIDE_ARENA: large(ARENA + ARENA_SIZE - PAGE_SIZE, 2, 10_000),
    rt.UNALIGNED_START: replace(_DECOY_BASE, start=_DECOY_BASE.start + 0x1000,
                                limit=_DECOY_BASE.limit + 0x1000),
    rt.NPAGES_RANGE: large(ARENA, rt.MAX_SPAN_PAGES + 1,
                           (rt.MAX_SPAN_PAGES + 1) * PAGE_SIZE - 10),
}
#: Decoys a memory scan finds at all (page-aligned start, 1 <= npages).
SCANNED_DECOYS = [r for r in DECOYS if r not in (rt.UNALIGNED_START, rt.NPAGES_RANGE)]


# -- synthetic process -------------------------------------------------------------


def buildinfo(version: str) -> bytes:
    """A Go 1.18+ ``.go.buildinfo`` header with inline strings."""
    head = rt.BUILDINFO_MAGIC + bytes([8, 0x2]) + bytes(16)
    mod = b"path\tgofake\n"
    return head + bytes([len(version)]) + version.encode() + bytes([len(mod)]) + mod


@dataclass
class SynthGoProcess:
    """A Go process image: arena, runtime metadata mapping and executable."""

    layout: MspanLayout = LAYOUT_GO122
    version: Optional[str] = "go1.22.2"
    arena: bytearray = field(default_factory=lambda: bytearray(ARENA_SIZE))
    meta: bytearray = field(default_factory=lambda: bytearray(META_SIZE))
    placed: List[GoSpan] = field(default_factory=list)
    _cursor: int = 0x108

    def add(self, span: GoSpan, *, indexed: bool = True,
            bits: Optional[bytes] = None) -> GoSpan:
        """Write *span*'s record (and its allocBits); index its pages."""
        va = META + self._cursor
        self._cursor += self.layout.struct_size
        if bits is not None:
            bits_va = BITS + 0x100 * len(self.placed)
            self._put(bits_va, bits)
            span = replace(span, alloc_bits_va=bits_va)
        span = replace(span, va=va)
        self._put(va, encode_mspan(span, self.layout))
        if indexed:
            self._index(span)
        self.placed.append(span)
        return span

    def _put(self, va: int, data: bytes) -> None:
        self.meta[va - META:va - META + len(data)] = data

    def _index(self, span: GoSpan) -> None:
        first = (span.start - ARENA) // PAGE_SIZE
        for page in range(first, first + span.npages):
            self._put(TABLE + 8 * page, span.va.to_bytes(8, "little"))
        if span.state == rt.SPAN_IN_USE:
            self.meta[TABLE - META + 0x1_0000 + first // 8] |= 1 << (first % 8)

    def write(self, path: Path, failed_meta_pages: Sequence[int] = ()) -> Path:
        writer = MslWriter(path, os_type=OSType.LINUX, arch_type=ArchType.X86_64)
        vas = [MslVasEntry(ARENA, ARENA_SIZE, _RW, 0, "")]
        writer.add_memory_region(ARENA, bytes(self.arena), protection=_RW)
        kept, states = _with_failed_pages(self.meta, failed_meta_pages)
        writer.add_memory_region(META, kept, protection=_RW, page_states=states)
        vas.append(MslVasEntry(META, META_SIZE, _RW, 0, ""))
        if self.version is not None:
            data = bytearray(0x1000)
            data[0x110:0x110 + 64] = buildinfo(self.version).ljust(64, b"\0")
            writer.add_memory_region(EXE_DATA, bytes(data), protection=_RW)
            vas.append(MslVasEntry(EXE_DATA, 0x1000, _RW, 0, EXE_PATH))
            writer.add_module_list_index([ModuleEntrySpec(EXE_DATA, 0x1000, EXE_PATH)])
        writer.add_vas_map(vas)
        writer.write()
        return path


def _with_failed_pages(data: bytearray, failed: Sequence[int]):
    page = 0x1000
    states = [PageState.FAILED if i in failed else PageState.CAPTURED
              for i in range(len(data) // page)]
    kept = b"".join(bytes(data[i * page:(i + 1) * page])
                    for i, s in enumerate(states) if s == PageState.CAPTURED)
    return kept, None if not failed else states


def standard_process(layout: MspanLayout = LAYOUT_GO122, *, version="go1.22.2",
                     geometry: SpanGeometry = ALLOC_HEADERS, indexed: bool = True,
                     small_bits: Optional[bytes] = SMALL_BITS) -> SynthGoProcess:
    proc = SynthGoProcess(layout=layout, version=version)
    proc.arena[KEY_VA - ARENA:KEY_VA - ARENA + len(KEY)] = KEY
    spans = [small(ARENA, 10, geometry=geometry, freeindex=2, alloc_count=3)]
    spans += [replace(s, nelems=_renelems(s, geometry)) for s in VALID[1:]]
    proc.add(spans[0], indexed=indexed, bits=small_bits)
    for span in spans[1:]:
        proc.add(span, indexed=indexed)
    proc.add(DECOYS[rt.BAD_STATE], indexed=indexed)   # a stale table entry
    for rule in SCANNED_DECOYS[1:]:
        proc.add(DECOYS[rule], indexed=False)
    return proc


def _renelems(span: GoSpan, geometry: SpanGeometry) -> int:
    if span.kind != "small":
        return span.nelems
    return geometry.nelems(span.elemsize, span.span_bytes, span.noscan)


def parse(path: Path, platform: Optional[TargetPlatform] = None):
    with open_dump(path) as src:
        mem = VaMemory(src, platform)
        return parse_go_heap(mem, memory_map_of(src))


@pytest.fixture
def standard_heap(tmp_path):
    return parse(standard_process().write(tmp_path / "go.msl"))


# -- pure rules ---------------------------------------------------------------------


@pytest.mark.parametrize("span", VALID, ids=lambda s: s.kind + hex(s.start))
def test_valid_spans_break_no_rule(span):
    assert span_violations(span, ARENAS, ALLOC_HEADERS) == ()


@pytest.mark.parametrize("rule", sorted(DECOYS))
def test_each_decoy_breaks_exactly_its_rule(rule):
    assert span_violations(DECOYS[rule], ARENAS, ALLOC_HEADERS) == (rule,)


def test_manual_span_rules():
    assert span_violations(manual(ARENA, 4, 0), ARENAS, ALLOC_HEADERS) == ()
    assert span_violations(manual(ARENA, 4, 8192, spanclass=21), ARENAS,
                           ALLOC_HEADERS) == (rt.BAD_SIZECLASS,)
    assert span_violations(manual(ARENA, 4, 3000), ARENAS,
                           ALLOC_HEADERS) == (rt.ELEMSIZE_MISMATCH,)
    assert span_violations(manual(ARENA, 4, 8192, limit=ARENA + 8), ARENAS,
                           ALLOC_HEADERS) == (rt.LIMIT_MISMATCH,)


def test_limit_accepts_the_go123_form():
    scan = small(ARENA, 3, noscan=False)
    go123 = replace(scan, limit=scan.start + scan.nelems * scan.elemsize)
    assert span_violations(go123, ARENAS, ALLOC_HEADERS) == ()


@pytest.mark.parametrize("geometry,elemsize,noscan,expected", [
    (SpanGeometry.LEGACY, 24, False, 341),
    (SpanGeometry.ALLOC_HEADERS, 24, False, 336),
    (SpanGeometry.ALLOC_HEADERS, 24, True, 341),
    (SpanGeometry.ALLOC_HEADERS, 576, False, 14),
    (SpanGeometry.GREEN_TEA, 128, True, 63),
    (SpanGeometry.GREEN_TEA, 24, False, 330),
    (SpanGeometry.GREEN_TEA, 8, True, 1024),
])
def test_span_geometry_nelems(geometry, elemsize, noscan, expected):
    assert geometry.nelems(elemsize, PAGE_SIZE, noscan) == expected


def test_size_class_tables():
    assert len(CLASS_TO_SIZE) == len(CLASS_TO_ALLOCNPAGES) == rt.NUM_SIZE_CLASSES
    assert CLASS_TO_SIZE[10] == 128 and CLASS_TO_SIZE[-1] == 32768
    assert all(n * PAGE_SIZE >= s for s, n in zip(CLASS_TO_SIZE[1:], CLASS_TO_ALLOCNPAGES[1:]))


def test_go122_layout_matches_the_measured_offsets():
    layout = LAYOUT_GO122
    assert (layout.start_addr.offset, layout.npages.offset) == (24, 32)
    assert (layout.freeindex, layout.nelems) == (rt.Field(48, 2), rt.Field(50, 2))
    assert (layout.alloc_bits.offset, layout.spanclass.offset, layout.state.offset,
            layout.elemsize.offset, layout.limit.offset) == (64, 98, 99, 104, 112)
    for profile in rt.PROFILES:
        assert profile.layout.read_length <= profile.layout.struct_size


def test_decode_roundtrip_and_short_record():
    raw = encode_mspan(replace(SMALL, alloc_bits_va=BITS))
    assert decode_mspan(raw, 0x1234, LAYOUT_GO122) == replace(SMALL, va=0x1234,
                                                              alloc_bits_va=BITS)
    assert decode_mspan(raw[:50], 0, LAYOUT_GO122) is None


def test_slot_state_follows_freeindex_then_alloc_bits():
    span = replace(SMALL, alloc_bits=SMALL_BITS)
    assert [span.slot_state(i) for i in (0, 1, 2, 4, 7, 63)] == [
        rt.ALLOCATED, rt.ALLOCATED, rt.FREE, rt.FREE, rt.ALLOCATED, rt.FREE]
    assert SMALL.slot_state(4) == rt.UNKNOWN          # no bits captured
    assert SMALL.slot_state(1) == rt.ALLOCATED        # below freeindex anyway
    assert STACKS.slot_state(0) == rt.UNKNOWN
    assert span.slot_state(64) == rt.UNKNOWN


@pytest.mark.parametrize("va,expected", [
    (0xC0_0000_0000, True), (0x40_0000_0000, True), (0x1C0_0000_0000, True),
    (0xC0_0000_1000, False), (0x7F00_0000_0000, False), (0x80C0_0000_0000, False),
])
def test_arena_hints(va, expected):
    assert rt.is_arena_hint(va) is expected


def test_parse_buildinfo():
    assert rt.parse_buildinfo(buildinfo("go1.22.2")) == "go1.22.2"
    pointer_form = bytearray(buildinfo("go1.22.2"))
    pointer_form[15] = 0
    assert rt.parse_buildinfo(bytes(pointer_form)) is None
    assert rt.parse_buildinfo(buildinfo("go1.22.2")[:33]) is None
    assert rt.parse_buildinfo(b"\xff Go buildinf?" + bytes(40)) is None
    assert rt.go_minor("go1.22.2") == 22 and rt.go_minor("devel go1.23-abc") == 23
    assert rt.go_minor(None) is None and rt.profile_for_minor(17) is None
    assert rt.profile_for_minor(25).geometry is SpanGeometry.ALLOC_HEADERS
    assert rt.profile_for_minor(26).geometry is SpanGeometry.GREEN_TEA


# -- end to end over a synthetic .msl -----------------------------------------------------


def test_finds_exactly_the_valid_spans_through_the_table(standard_heap):
    heap = standard_heap
    assert [(s.start, s.kind) for s in heap.spans] == [(s.start, s.kind) for s in VALID]
    assert {s.source for s in heap.spans} == {"table"}
    assert heap.go_version == "go1.22.2" and heap.profile.name == "go1.22-1.25"
    assert heap.span_tables[ARENA >> 26][0] == TABLE
    assert heap.diagnostics == ()


def test_object_at_resolves_free_and_allocated_slots(standard_heap):
    heap = standard_heap
    key = heap.object_at(KEY_VA)
    assert (key.start, key.size, key.index, key.offset_of(KEY_VA)) == (
        SMALL.start + 512, 128, 4, 32)
    assert key.alloc_state == rt.FREE and key.span.spanclass == 21
    states = [heap.object_at(SMALL.start + i * 128).alloc_state for i in (1, 7, 63)]
    assert states == [rt.ALLOCATED, rt.ALLOCATED, rt.FREE]
    big = heap.object_at(LARGE.start + 30_000)
    assert (big.start, big.size, big.alloc_state) == (LARGE.start, 40960, rt.ALLOCATED)
    stack = heap.object_at(STACKS.start + PAGE_SIZE + 5)
    assert (stack.index, stack.size, stack.alloc_state) == (1, 8192, rt.UNKNOWN)


def test_object_at_outside_slots(standard_heap):
    assert standard_heap.object_at(SCAN.start + 336 * 24 + 1) is None   # bitmap tail
    assert standard_heap.object_at(ARENA + 0x3_0000) is None            # no span
    assert standard_heap.object_at(0x1000) is None


def test_iter_objects_includes_free_slots(standard_heap):
    span = standard_heap.span_at(SMALL.start)
    states = [o.alloc_state for o in standard_heap.iter_objects(span)]
    assert len(states) == 64 and states.count(rt.ALLOCATED) == 3
    assert states.count(rt.FREE) == 61


def test_coverage_counts(standard_heap):
    cov = standard_heap.coverage
    assert cov["resident_arena_pages"] == ARENA_SIZE // PAGE_SIZE
    assert cov["resident_in_use_pages"] == cov["resident_in_use_pages_covered"] == 12
    assert cov["in_use_coverage"] == 1.0
    assert cov["page_in_use_bits"] == cov["page_in_use_bits_matched"] == 4
    assert cov["spans_by_kind"] == {"small": 3, "large": 1, "manual": 1}


def test_heap_layout_mapping(standard_heap):
    layout = standard_heap.to_heap_layout()
    assert layout.allocator is GO_ALLOCATOR_KIND
    # 419 span slots + 3 span-less page runs (2 never-used, 1 freed span; see
    # tests/test_heap_golang_pages.py).
    assert len(layout.chunks) == 64 + 336 + 1 + 4 + 14 + 3
    key = layout.chunk_at(KEY_VA)
    assert key.state is ChunkState.FREE and key.bin == "class_10"
    assert key.extra["index"] == 4 and key.extra["span_source"] == "table"
    headered = layout.chunk_at(HEADERED.start + 576)
    assert (headered.header_len, headered.user_len) == (8, 568)
    assert layout.chunk_at(LARGE.start).user_len == 40_000
    roles = dict(((va, n), r) for va, n, r in layout.role_runs(LARGE.start, LARGE.end))
    assert roles[(LARGE.start + 40_000, 40960 - 40_000)] is HeapRole.SLACK
    assert layout.arenas[0].extra["spans_table_va"] == TABLE
    assert layout.regions[0].kind == "go_arena" and layout.confidence == 0.95
    assert layout.to_dict(limit=1)["chunk_count"] == len(layout.chunks)


def test_heap_layout_truncates_at_max_chunks(standard_heap):
    layout = standard_heap.to_heap_layout(max_chunks=10)
    assert len(layout.chunks) == 10
    assert layout.diagnostics[-1] == "stopped after 10 chunks"


def test_scan_fallback_without_a_table(tmp_path):
    heap = parse(standard_process(indexed=False).write(tmp_path / "go.msl"))
    assert [s.start for s in heap.spans] == [s.start for s in VALID]
    assert {s.source for s in heap.spans} == {"scan"} and heap.span_tables == {}
    assert "spans table not located" in heap.diagnostics[0]
    assert heap.to_heap_layout().confidence == 0.75


def test_partially_captured_table(tmp_path):
    table_page = (TABLE - META) // 0x1000 + 5
    path = standard_process().write(tmp_path / "go.msl", failed_meta_pages=[table_page])
    heap = parse(path)
    assert {s.source for s in heap.spans} == {"table"} and len(heap.spans) == 5


def test_unreadable_alloc_bits_make_slots_unknown(tmp_path):
    proc = SynthGoProcess()
    proc.add(replace(SMALL, alloc_bits_va=UNMAPPED))
    heap = parse(proc.write(tmp_path / "go.msl"))
    assert heap.object_at(KEY_VA).alloc_state == rt.UNKNOWN
    assert heap.object_at(SMALL.start + 128).alloc_state == rt.ALLOCATED


def test_go121_layout_chosen_by_validation_without_buildinfo(tmp_path):
    proc = standard_process(LAYOUT_GO121, version=None,
                            geometry=SpanGeometry.LEGACY)
    heap = parse(proc.write(tmp_path / "go.msl"))
    assert heap.profile.name == "go1.21" and heap.go_version is None
    assert len(heap.spans) == 5 and "Go version unknown" in heap.diagnostics[0]


def test_greentea_build_overrides_the_version_default(tmp_path):
    proc = standard_process(version="go1.25.0", geometry=SpanGeometry.GREEN_TEA)
    heap = parse(proc.write(tmp_path / "go.msl"))
    assert heap.profile.geometry is SpanGeometry.GREEN_TEA
    assert heap.span_at(SMALL.start).nelems == 63
    assert "validated more records than the go1.25.0 default" in heap.diagnostics[0]


def test_unhinted_arena_needs_validated_spans(tmp_path):
    base = 0x7E00_0000_0000

    def build(count: int):
        proc = SynthGoProcess()
        for i in range(count):
            proc.add(small(base + i * PAGE_SIZE, 10), indexed=False)
        path = proc.write(tmp_path / f"u{count}.msl")
        with open_dump(path) as src:
            regions = memory_map_of(src)
            moved = [replace(r, va=base) if r.va == ARENA else r for r in regions]
            return parse_go_heap(VaMemory(src), moved)
    assert build(1).spans == ()
    accepted = build(2)
    assert len(accepted.spans) == 2 and accepted.arenas[0].va == base


def test_find_go_version(tmp_path):
    path = standard_process().write(tmp_path / "go.msl")
    with open_dump(path) as src:
        assert find_go_version(VaMemory(src), memory_map_of(src)) == "go1.22.2"


def test_parse_golang_and_probe_follow_the_registry_conventions(tmp_path):
    path = standard_process().write(tmp_path / "go.msl")
    with open_dump(path) as src:
        ctx = DetectContext(src)
        layout = parse_golang(ctx.memory, ctx, ParseOptions())
        filtered = parse_golang(ctx.memory, ctx, ParseOptions(regions=("[heap]",)))
        probe = probe_golang(ctx)
    assert len(layout.chunks) == 419 + 3 and filtered.chunks == ()  # + span-less runs
    assert probe.score == 1.0  # validated mspans are structural proof
    assert [e.detail for e in probe.evidence][1] == "Go buildinfo: go1.22.2"
    assert "validated mspan records" in probe.evidence[-1].detail


# -- clean empty results ---------------------------------------------------------------


def test_arena_only_synthetic_slice(tmp_path):
    proc = SynthGoProcess(version=None)
    path = tmp_path / "arena.msl"
    writer = MslWriter(path, os_type=OSType.LINUX, arch_type=ArchType.X86_64)
    writer.add_memory_region(ARENA, bytes(proc.arena), protection=_RW)
    writer.write()
    heap = parse(path)
    assert heap.spans == () and heap.coverage == {"candidates": 0, "spans": 0}
    assert heap.diagnostics[0].startswith("no Go spans found")


def test_no_arena_mapping(tmp_path):
    path = tmp_path / "plain.msl"
    writer = MslWriter(path, os_type=OSType.LINUX, arch_type=ArchType.X86_64)
    writer.add_memory_region(META, bytes(0x1000), protection=_RW)
    writer.write()
    heap = parse(path)
    assert heap.spans == () and heap.diagnostics == (NO_ARENA_DIAGNOSTIC,)
    assert heap.to_heap_layout().chunks == ()
    with open_dump(path) as src:
        assert probe_golang(DetectContext(src)).score == 0.0


def test_32_bit_target_is_refused(tmp_path):
    path = standard_process().write(tmp_path / "go.msl")
    heap = parse(path, TargetPlatform("linux", "x86", 4, "little", "test"))
    assert heap.diagnostics == (UNSUPPORTED_POINTER_DIAGNOSTIC,)


SAMPLES = ("gocryptfs_aes", "wireguard_go_initiator", "wireguard_go_psk")


@pytest.fixture(scope="module")
def sample_paths(tmp_path_factory) -> Dict[str, Path]:
    out = tmp_path_factory.mktemp("go_samples")
    paths = {}
    for name in SAMPLES:
        packed = REPO / "samples" / f"{name}.msl.gz"
        if packed.is_file():
            with gzip.open(packed, "rb") as fh, open(out / f"{name}.msl", "wb") as dst:
                shutil.copyfileobj(fh, dst)
            paths[name] = out / f"{name}.msl"
    return paths


@pytest.mark.parametrize("name", SAMPLES)
def test_in_repo_go_samples_are_arena_only_and_parse_empty(name, sample_paths):
    if name not in sample_paths:
        pytest.skip(f"samples/{name}.msl.gz not present")
    with open_dump(sample_paths[name]) as src:
        ctx = DetectContext(src)
        heap = parse_go_heap(ctx.memory, ctx.regions)
        layout = parse_golang(ctx.memory, ctx, ParseOptions())
        probe = probe_golang(ctx)
    assert heap.spans == () and len(heap.arenas) == 1
    assert heap.diagnostics[0].startswith("no Go spans found")
    assert heap.object_at(heap.arenas[0].va + 0x100) is None
    assert layout.chunks == () and layout.confidence == 0.0
    assert [r.kind for r in layout.regions] == ["go_arena"]
    assert probe.score == pytest.approx(0.3)


# -- registry / detection wiring ---------------------------------------------------------


def test_golang_is_registered_above_ptmalloc2():
    from memdiver.heap.model import AllocatorKind
    from memdiver.heap.registry import get_allocator
    golang, ptmalloc2 = get_allocator("golang"), get_allocator(AllocatorKind.PTMALLOC2)
    assert golang.kind is AllocatorKind.GOLANG and golang.parse is not None
    assert golang.priority > ptmalloc2.priority and golang.partial


def test_detect_and_analyze_name_golang_for_a_validated_go_heap(tmp_path):
    from memdiver.heap.analyze import analyze_heap, clear_heap_cache
    from memdiver.heap.detect import detect_allocator
    from memdiver.heap.model import AllocatorKind
    clear_heap_cache()
    path = standard_process().write(tmp_path / "go.msl")
    with open_dump(path) as src:
        result = detect_allocator(src)
        layout = analyze_heap(src)
    assert result.best is AllocatorKind.GOLANG and result.confidence == 1.0
    assert layout.allocator is AllocatorKind.GOLANG and layout.chunks
    clear_heap_cache()


def test_probe_and_parser_share_one_parse(tmp_path):
    path = standard_process().write(tmp_path / "go.msl")
    with open_dump(path) as src:
        ctx = DetectContext(src)
        probe_golang(ctx)
        cached = ctx.__dict__["_golang_heap"]
        parse_golang(ctx.memory, ctx, ParseOptions())
        assert ctx.__dict__["_golang_heap"] is cached


def test_a_go_arena_without_validated_spans_does_not_reach_full_score(tmp_path):
    proc = SynthGoProcess(version=None)
    path = tmp_path / "arena.msl"
    writer = MslWriter(path, os_type=OSType.LINUX, arch_type=ArchType.X86_64)
    writer.add_memory_region(ARENA, bytes(proc.arena), protection=_RW)
    writer.write()
    with open_dump(path) as src:
        assert probe_golang(DetectContext(src)).score < 0.5


def test_member_from_source_parses_the_go_heap_once(tmp_path, monkeypatch):
    """analyze_heap and the pointer-alignment member share ONE GoHeap parse."""
    from memdiver.engine.pointer_alignment import GoHeapObjects, member_from_source
    from memdiver.heap.allocators import golang
    from memdiver.heap.analyze import clear_heap_cache
    path = standard_process().write(tmp_path / "go.msl")
    calls = []
    real = golang.parse_go_heap

    def counting(memory, regions):
        calls.append(1)
        return real(memory, regions)

    monkeypatch.setattr(golang, "parse_go_heap", counting)
    clear_heap_cache()
    with open_dump(path) as src:
        member = member_from_source(src)
        assert isinstance(member.objects, GoHeapObjects)
        reference = real(VaMemory(src), memory_map_of(src))
        assert member.objects.heap.spans == reference.spans
    assert len(calls) == 1
    clear_heap_cache()

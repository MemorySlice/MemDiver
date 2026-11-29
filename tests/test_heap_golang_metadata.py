"""Go runtime metadata: moduledata, slot typing, reachability (``golang_*.py``).

A synthetic go1.22 process carries a read-only module mapping (pcHeader,
types section, an itab) and a writable one (``firstmoduledata``, data/bss
and their GC masks), plus heap slots wired like gocryptfs' derived keys:
a global -> an ``iface`` (``cipher.AEAD`` = ``*main.gcm``) -> the ``main.gcm``
object -> its key array. Real-data acceptance lives in the G1 gate notes
(``docs/user_guide/heap.md``, Go section).
"""

from __future__ import annotations

import struct
from pathlib import Path
from typing import Dict, List, Tuple

import pytest

from memdiver.core.dump_source import open_dump
from memdiver.heap.allocators import golang_meta_layouts as gml
from memdiver.heap.allocators.golang import go_heap_in_context, go_semantics_in_context, parse_golang
from memdiver.heap.allocators.golang_moduledata import GoTypes, Words, find_moduledata
from memdiver.heap.allocators.golang_objects import SlotType
from memdiver.heap.allocators.golang_reach import Edge, GoReachability
from memdiver.heap.allocators.golang_runtime import PAGE_SIZE
from memdiver.heap.memory import VaMemory
from memdiver.heap.platform import memory_map_of
from memdiver.heap.registry import DetectContext, ParseOptions
from memdiver.msl.enums import ArchType, OSType
from memdiver.msl.types import MslVasEntry
from memdiver.msl.writer import ModuleEntrySpec, MslWriter
from tests.test_heap_golang import (
    ARENA, ARENA_SIZE, EXE_PATH, META, META_SIZE, SynthGoProcess, buildinfo, large, small)

LAYOUT = gml.meta_layout_for(22)
RO, RO_SIZE = 0x40_0000, 0x4000
RW, RW_SIZE = 0x60_0000, 0x3000
PCHEADER, TYPES, TYPES_END = RO, RO + 0x1000, RO + 0x3000
ITAB = RO + 0x3800
MODULEDATA, DATA, BSS = RW, RW + 0x1000, RW + 0x1100
DATA_MASK, BSS_MASK, TYPELINKS, ITABLINKS = RW + 0x1800, RW + 0x1810, RW + 0x1900, RW + 0x1A00
BUILDINFO = RW + 0x2000
KEY = bytes(range(0x40, 0x60))
KEY2 = bytes(range(0x80, 0xA0))

# heap: 24 B scan slots, 128 B noscan slots, 576 B header slots, one large span
SCAN = small(ARENA, 3, noscan=False, freeindex=4)
NOSCAN = small(ARENA + 0x2000, 10, freeindex=2)
HEADERED = small(ARENA + 0x4000, 27, noscan=False, freeindex=1)
LARGE = large(ARENA + 0x6000, 5, 40_000, spanclass=0)          # a scan large span
IFACE_SLOT, GCM_SLOT, ORPHAN_SLOT = ARENA, ARENA + 24, ARENA + 48
KEY_SLOT, KEY2_SLOT = NOSCAN.start, NOSCAN.start + 128
HEADER_SLOT = HEADERED.start


class _TypeSection:
    """Writes names and ``_type`` records into the synthetic types section."""

    def __init__(self, ro: bytearray):
        self.ro, self.cursor, self.names = ro, TYPES, TYPES + 0x1800
        self.links: List[int] = []

    def put(self, va: int, data: bytes) -> None:
        self.ro[va - RO:va - RO + len(data)] = data

    def name(self, text: str) -> int:
        va = self.names
        self.put(va, bytes([0, len(text)]) + text.encode())
        self.names += 2 + len(text) + 1
        return va

    def type(self, name: str, kind: str, size: int, ptrmask: Tuple[int, ...] = (),
             extra: bytes = b"") -> int:
        va, mask_va = self.cursor, self.names
        self.put(mask_va, bytes([sum(1 << w for w in ptrmask)]))
        self.names += 8
        ptrbytes = 8 * (max(ptrmask) + 1) if ptrmask else 0
        name_off = self.name(name) - TYPES
        head = struct.pack("<QQIBBBBQQiI", size, ptrbytes, 0, 0, 8, 8,
                           gml.KIND_NAMES.index(kind), 0, mask_va, name_off, 0)
        self.put(va, head + extra)
        self.cursor += 0x80
        self.links.append(va - TYPES)
        return va

    def fields(self, pairs: List[Tuple[str, int, int]]) -> bytes:
        """``PkgPath`` + ``Fields`` slice of a struct type (the StructField table
        and its names go to the name area)."""
        names = [self.name(name) for name, _off, _typ in pairs]
        table = self.names
        for i, (name_va, (_name, off, typ)) in enumerate(zip(names, pairs)):
            self.put(table + 24 * i, struct.pack("<QQQ", name_va, typ, off))
        self.names = table + 24 * len(pairs)
        return struct.pack("<QQQQ", 0, table, len(pairs), len(pairs))


def _types(ro: bytearray) -> Dict[str, int]:
    ts = _TypeSection(ro)
    t = {"iface": ts.type("cipher.AEAD", "interface", 16, (1,)),
         "keyarr": ts.type("[32]uint8", "array", 32),
         "int": ts.type("int", "int", 8)}
    t["ptrkey"] = ts.type("*[32]uint8", "pointer", 8, (0,), struct.pack("<Q", t["keyarr"]))
    gcm_fields = ts.fields([("ks", 0, t["ptrkey"]), ("n", 8, t["int"])])
    t["gcm"] = ts.type("main.gcm", "struct", 16, (0,), gcm_fields)
    t["ptrgcm"] = ts.type("*main.gcm", "pointer", 8, (0,), struct.pack("<Q", t["gcm"]))
    big_fields = ts.fields([("a", 0, t["int"]), ("p", 8, t["ptrkey"])])
    t["big"] = ts.type("main.big", "struct", 560, (1,), big_fields)
    ts.put(ITAB, struct.pack("<QQII", t["iface"], t["ptrgcm"], 0, 0))
    t["links"] = ts.links
    return t


def _moduledata(types: Dict[str, int]) -> bytes:
    f = {name: 0 for name in LAYOUT.moduledata}
    f.update(pcHeader=PCHEADER, text=0x401000, etext=0x402000, minpc=0x401000,
             maxpc=0x402000, noptrdata=RW + 0x1200, enoptrdata=RW + 0x1300, data=DATA,
             edata=DATA + 0x100, bss=BSS, ebss=BSS + 0x100, noptrbss=RW + 0x1300,
             enoptrbss=RW + 0x1400, end=RW + 0x1400, types=TYPES, etypes=TYPES_END)
    raw = bytearray(LAYOUT.moduledata_size)
    for name, off in LAYOUT.moduledata.items():
        raw[off:off + 8] = struct.pack("<Q", f[name])
    for name, va, n in (("typelinks", TYPELINKS, len(types["links"])), ("itablinks", ITABLINKS, 1)):
        off = LAYOUT.moduledata[name]
        raw[off:off + 24] = struct.pack("<QQQ", va, n, n)
    for name, va in (("gcdatamask", DATA_MASK), ("gcbssmask", BSS_MASK)):
        off = LAYOUT.moduledata[name]
        raw[off:off + 16] = struct.pack("<IIQ", 0x100 // 8, 0, va)
    return bytes(raw)


def _put(buf: bytearray, base: int, va: int, data: bytes) -> None:
    buf[va - base:va - base + len(data)] = data


def build(tmp_path: Path, *, with_module: bool = True, version: str = "go1.22.2") -> Path:
    proc = SynthGoProcess(version=None)
    for span in (SCAN, NOSCAN, HEADERED, LARGE):
        proc.add(span)
    ro, rw = bytearray(RO_SIZE), bytearray(RW_SIZE)
    types = _types(ro)
    _put(ro, RO, PCHEADER, struct.pack("<IBBBB", LAYOUT.pclntab_magic, 0, 0, 1, 8))
    _put(rw, RW, MODULEDATA, _moduledata(types))
    _put(rw, RW, DATA_MASK, b"\x01")                       # data word 0
    _put(rw, RW, BSS_MASK, b"\x04")                        # bss word 2
    _put(rw, RW, TYPELINKS, struct.pack(f"<{len(types['links'])}i", *types["links"]))
    _put(rw, RW, ITABLINKS, struct.pack("<Q", ITAB))
    _put(rw, RW, DATA, struct.pack("<Q", IFACE_SLOT))
    _put(rw, RW, BSS + 16, struct.pack("<Q", HEADER_SLOT))
    _put(rw, RW, BUILDINFO, buildinfo(version).ljust(64, b"\0"))
    _heap(proc, types)
    return _write(proc, tmp_path / "gometa.msl", ro, rw, with_module)


def _heap(proc: SynthGoProcess, types: Dict[str, int]) -> None:
    arena = proc.arena
    _put(arena, ARENA, IFACE_SLOT, struct.pack("<QQ", ITAB, GCM_SLOT))
    _put(arena, ARENA, GCM_SLOT, struct.pack("<QQ", KEY_SLOT, 7))
    _put(arena, ARENA, ORPHAN_SLOT, struct.pack("<Q", KEY2_SLOT))
    bits = bytearray(128)                                  # heap bits, end of the page
    for word in (1, 3, 6):                                 # iface data, gcm.ks, orphan
        bits[word // 8] |= 1 << (word % 8)
    _put(arena, ARENA, SCAN.start + PAGE_SIZE - 128, bytes(bits))
    _put(arena, ARENA, KEY_SLOT, KEY)
    _put(arena, ARENA, KEY2_SLOT, KEY2)
    _put(arena, ARENA, HEADER_SLOT, struct.pack("<QQQ", types["big"], 1, KEY2_SLOT))
    large_record = next(s for s in proc.placed if s.start == LARGE.start)
    proc._put(large_record.va + LAYOUT.large_type_off, struct.pack("<Q", types["big"]))


def _write(proc: SynthGoProcess, path: Path, ro: bytes, rw: bytes, with_module: bool) -> Path:
    writer = MslWriter(path, os_type=OSType.LINUX, arch_type=ArchType.X86_64)
    vas = [MslVasEntry(ARENA, ARENA_SIZE, 0x03, 0, ""), MslVasEntry(META, META_SIZE, 0x03, 0, "")]
    writer.add_memory_region(ARENA, bytes(proc.arena), protection=0x03)
    writer.add_memory_region(META, bytes(proc.meta), protection=0x03)
    if with_module:
        writer.add_memory_region(RO, bytes(ro), protection=0x01)
        vas.append(MslVasEntry(RO, RO_SIZE, 0x01, 0, EXE_PATH))
    writer.add_memory_region(RW, bytes(rw), protection=0x03)
    vas.append(MslVasEntry(RW, RW_SIZE, 0x03, 0, EXE_PATH))
    writer.add_module_list_index([ModuleEntrySpec(RO, RW + RW_SIZE - RO, EXE_PATH)])
    writer.add_vas_map(vas)
    writer.write()
    return path


@pytest.fixture
def gometa(tmp_path):
    with open_dump(build(tmp_path)) as src:
        ctx = DetectContext(src)
        yield ctx, go_heap_in_context(ctx), go_semantics_in_context(ctx)


# -- generated layouts -----------------------------------------------------------------


def test_meta_layouts_are_generated_for_every_supported_release():
    for arch in ("amd64", "arm64"):
        layouts = gml.meta_layouts(arch)
        assert [m for m in layouts if 20 in m.minors] and layouts[-1].minors[-1] >= 26
        assert all(m.pclntab_magic == 0xFFFFFFF1 for m in layouts)
    assert gml.meta_layout_for(19) is None and gml.meta_layout_for(None) is None
    assert gml.meta_layout_for(99) is gml.meta_layouts()[-1]
    assert not gml.meta_layout_for(21).typing and gml.meta_layout_for(22).typing


def test_moduledata_offsets_move_between_releases():
    go122, go126 = gml.meta_layout_for(22), gml.meta_layout_for(26)
    assert (go122.moduledata["typelinks"], go122.moduledata["gcdatamask"]) == (352, 536)
    assert (go126.moduledata["typelinks"], go126.moduledata["gcdatamask"]) == (360, 544)
    assert gml.meta_layout_for(20).moduledata["gcdatamask"] == 512
    assert go122.large_type_off == 152


# -- moduledata and types ---------------------------------------------------------------


def _search(tmp_path, version="go1.22.2", **kw):
    with open_dump(build(tmp_path, **kw)) as src:
        return find_moduledata(VaMemory(src), memory_map_of(src), version), src


def test_find_moduledata_validates_the_struct(tmp_path):
    search, _src = _search(tmp_path)
    module = search.module
    assert module is not None and module.va == MODULEDATA and module.pc_header == PCHEADER
    assert module.bounds("data") == (DATA, DATA + 0x100)
    assert module.data_mask == (0x20, DATA_MASK) and module.itablinks == (ITAB,)
    assert module.section_of(BSS + 8) == "bss" and module.section_of(RO) is None


def test_find_moduledata_reports_old_and_missing_metadata(tmp_path):
    old, _ = _search(tmp_path, version="go1.19.13")
    assert old.module is None and "needs Go >= 1.20" in old.diagnostics[0]
    unknown, _ = _search(tmp_path, version=None)
    assert unknown.module is not None                      # every layout tried
    missing, _ = _search(tmp_path, with_module=False)
    assert missing.module is None and "pcHeader" in missing.diagnostics[0]


def test_go_types_read_names_kinds_masks_and_fields(gometa):
    ctx, _heap, sem = gometa
    types: GoTypes = sem.types
    names = dict((n, va) for va, n in types.typelink_names())
    gcm = names["main.gcm"]
    assert types.kind(gcm) == "struct" and types.ptrmask(gcm) == (0,)
    assert [f[:2] for f in types.fields(gcm)] == [("ks", 0), ("n", 8)]
    assert types.name(types.elem(names["*main.gcm"])) == "main.gcm"
    assert types.itab_type(ITAB) == names["*main.gcm"]
    assert types.interface_of(ITAB) == "cipher.AEAD" and types.itab_type(gcm) is None


# -- slot typing ------------------------------------------------------------------------


def _obj(heap, va):
    return heap.object_at(va)


def test_slot_types_from_headers_large_type_and_heap_bits(gometa):
    _ctx, heap, sem = gometa
    header = sem.slot_type(_obj(heap, HEADER_SLOT))
    assert (header.source, header.name, header.base) == ("malloc_header", "main.big", 8)
    assert header.pointer_offsets[:1] == (16,)
    large_slot = sem.slot_type(_obj(heap, LARGE.start))
    assert (large_slot.source, large_slot.name) == ("large_type", "main.big")
    bits = sem.typer.slot_type(_obj(heap, IFACE_SLOT))
    assert (bits.source, bits.name, bits.pointer_offsets) == ("heap_bits", None, (8,))
    assert sem.slot_type(_obj(heap, KEY_SLOT)).pointer_offsets == ()


def test_interface_names_the_slot_it_points_at(gometa):
    _ctx, heap, sem = gometa
    gcm = sem.slot_type(_obj(heap, GCM_SLOT))
    assert (gcm.source, gcm.name, gcm.via) == ("iface", "main.gcm", "cipher.AEAD(*main.gcm)")
    key = sem.slot_type(_obj(heap, KEY_SLOT))
    assert (key.source, key.name, key.via) == ("field", "[32]uint8", "ks")
    values = list(sem.interface_values("cipher.AEAD", "*main.gcm"))
    assert [(v.holder, v.slot, v.data) for v in values] == [(IFACE_SLOT, IFACE_SLOT, GCM_SLOT)]
    assert list(sem.interface_values("cipher.Block")) == []


# -- reachability -----------------------------------------------------------------------


def test_reachability_from_data_and_bss_masks(gometa):
    _ctx, heap, sem = gometa
    reach = {va: sem.reachable(_obj(heap, va))
             for va in (IFACE_SLOT, GCM_SLOT, KEY_SLOT, HEADER_SLOT, KEY2_SLOT, ORPHAN_SLOT)}
    assert reach == {IFACE_SLOT: True, GCM_SLOT: True, KEY_SLOT: True, HEADER_SLOT: True,
                     KEY2_SLOT: True, ORPHAN_SLOT: False}
    assert sem.reach.stats["roots"] == 2
    assert sem.anchor(_obj(heap, IFACE_SLOT)) == "data+0x0"
    assert sem.anchor(_obj(heap, KEY2_SLOT)) == "main.big->p"
    assert sem.anchor(_obj(heap, KEY_SLOT)) == "main.gcm->ks"
    assert sem.anchor(_obj(heap, HEADER_SLOT)) == "main.big"
    path = sem.reach.path(KEY_SLOT)
    assert [e.parent for e in path] == [None, IFACE_SLOT, GCM_SLOT]


def test_anchor_label_walks_up_to_the_nearest_named_slot():
    reach = GoReachability(edges={
        1: Edge(None, 0x10, 0x18, 0, "bss"), 2: Edge(1, 0x20, 0x8, 0, hop="AEADCipher"),
        3: Edge(2, 0x30, 0x10, 0)}, own_names={1: "main.core"})
    assert reach.anchor(3) == "main.core->AEADCipher->+0x10"
    assert reach.anchor(1) == "main.core" and reach.anchor(4) is None
    named_by_edge = GoReachability(edges=reach.edges, own_names={1: "main.core"},
                                   inferred={2: SlotType("field", "main.inner")})
    assert named_by_edge.anchor(2) == "main.core->AEADCipher"
    assert named_by_edge.anchor(3) == "main.inner->+0x10"
    assert GoReachability(edges={1: Edge(None, 0x10, 0x18, 0, "bss")}).anchor(1) == "bss+0x18"


# -- layout extras -----------------------------------------------------------------------


def test_layout_chunks_carry_additive_type_attributes(gometa):
    ctx, heap, _sem = gometa
    layout = parse_golang(ctx.memory, ctx, ParseOptions())
    key = layout.chunk_at(KEY_SLOT)
    assert key.extra["type_name"] == "[32]uint8" and key.extra["reachable"] is True
    assert key.extra["pointer_offsets"] == [] and key.extra["anchor"] == "main.gcm->ks"
    assert key.extra["mspan_va"] and key.extra["span_kind"] == "small"   # unchanged keys
    orphan = layout.chunk_at(ORPHAN_SLOT)
    assert orphan.extra["reachable"] is False and "anchor" not in orphan.extra
    cov = layout.coverage["go_runtime"]
    assert cov["module"]["moduledata_va"] == MODULEDATA and cov["roots"] == 2
    assert cov["reachable_live_slots"] < cov["live_slots"]


def test_plain_to_heap_layout_keeps_the_old_extras(gometa):
    _ctx, heap, _sem = gometa
    chunk = heap.to_heap_layout().chunk_at(KEY_SLOT)
    assert "type_name" not in chunk.extra and "reachable" not in chunk.extra


def test_old_release_reports_instead_of_typing(tmp_path):
    with open_dump(build(tmp_path, version="go1.21.0")) as src:
        ctx = DetectContext(src)
        sem = go_semantics_in_context(ctx)
    assert sem.module is not None                          # 1.21 moduledata shape
    assert sem.typer is None and sem.reach is None
    assert any("needs Go >= 1.22" in d for d in sem.diagnostics)


def test_no_module_mapping_leaves_typing_off(tmp_path):
    with open_dump(build(tmp_path, with_module=False)) as src:
        ctx = DetectContext(src)
        sem = go_semantics_in_context(ctx)
        layout = parse_golang(ctx.memory, ctx, ParseOptions())
    assert sem.module is None and sem.typer is None
    assert "type_name" not in layout.chunk_at(KEY_SLOT).extra
    assert layout.coverage["go_runtime"]["diagnostics"]


def test_words_reader_is_endian_aware(gometa):
    ctx, _heap, _sem = gometa
    words = Words(ctx.memory)
    assert words.u64(DATA) == IFACE_SLOT and words.u32(PCHEADER) == LAYOUT.pclntab_magic


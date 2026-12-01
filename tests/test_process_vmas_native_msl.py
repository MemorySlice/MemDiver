"""Pointer paths over native (memslicer) and maps-imported ``.msl`` slices.

A native slice records the live process's maps as its VAS map; a raw dump imported with
its ``/proc/<pid>/maps`` sidecar (``regioned_raw``) carries the same map. Both are process
memory a pointer path can root in (:func:`core.module_relative.process_vmas`), while the
consensus alignment of a native cohort stays ``module_offset`` (``alignment_vmas`` is
unchanged).
"""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

from memdiver.architect import vol3_recipe as vr
from memdiver.core.dump_source import open_dump
from memdiver.core.module_relative import alignment_vmas, process_vmas
from memdiver.vol3plugins.linux.secrets import aes
from tests.test_vol3_plugin_v2_thread_roots import (BASE, HEAP, KEY, PAGE, RET, STACK,
                                                    _run)

pytest.importorskip("volatility3")

HEAP_RW, IMAGE_RX = 0x3, 0x5


def _write_slice(path: Path, index: int, *, imported: bool = False,
                 provenance_note: str = "") -> Path:
    """A slice of app (r-x), anon heap (a key + its AES schedule), stack, thread registers.

    ``imported=False`` with no provenance is what memslicer writes."""
    from memdiver.msl.enums import ArchType, OSType, RegionType, SourceFormat
    from memdiver.msl.thread_registers import elf_x86_64_prstatus_regs, thread_context_flags
    from memdiver.msl.types import MslVasEntry
    from memdiver.msl.writer import MslWriter

    base = BASE + index * 0x10_0000_0000
    heap_va, stack_va = HEAP + index * 0x10_0000_0000, STACK + index * 0x1_0000_0000
    sp = stack_va + 0x1000 + index * 0x30
    record = sp + 0x80 + index * 0x10
    obj, key_at = heap_va + 0x100 + index * 0x40, heap_va + 0x800 + index * 0x100
    text, heap, stack = bytearray(PAGE), bytearray(0x2000), bytearray(0x2000)
    struct.pack_into("<QQ", stack, record - stack_va, 0, base + RET)
    struct.pack_into("<Q", stack, record - 0x18 - stack_va, obj)
    struct.pack_into("<Q", heap, obj + 0x18 - heap_va, key_at)
    heap[key_at - heap_va:key_at - heap_va + 240] = aes.expand_key(KEY)
    writer = MslWriter(path, pid=100 + index, os_type=OSType.LINUX,
                       arch_type=ArchType.X86_64, imported=imported)
    regs = [0] * 27
    regs[4], regs[16], regs[17], regs[19], regs[20] = record, base + 0x10, 0x33, sp, 0x2B
    writer.add_thread_context(100 + index,
                              elf_x86_64_prstatus_regs(struct.pack("<27Q", *regs)).registers,
                              flags=thread_context_flags(crashed=False, current=True,
                                                         partial=True))
    layout = [(base, bytes(text), IMAGE_RX, RegionType.IMAGE, "/opt/app"),
              (heap_va, bytes(heap), HEAP_RW, RegionType.HEAP, "[heap]"),
              (stack_va, bytes(stack), HEAP_RW, RegionType.STACK, "[stack]")]
    for va, data, protection, kind, _name in layout:
        writer.add_memory_region(va, data, protection=protection, region_type=int(kind))
    writer.add_vas_map([MslVasEntry(va, len(data), protection, int(kind), name)
                        for va, data, protection, kind, name in layout])
    if imported:
        writer.add_import_provenance(source_format=int(SourceFormat.OTHER),
                                     tool_name="memdiver", orig_file_size=0,
                                     note=provenance_note)
    writer.add_end_of_capture()
    writer.write()
    return path


@pytest.fixture
def native(tmp_path):
    return [_write_slice(tmp_path / ("n%d.msl" % i), i) for i in range(3)]


def _vmas(path, listing):
    with open_dump(Path(path)) as source:
        return listing(source)


def test_native_slice_lists_its_vas_map_for_pointer_paths_only(native):
    vmas = _vmas(native[0], process_vmas)
    assert [(v.name, v.file_backed, v.is_heap, v.protection) for v in vmas] == [
        ("/opt/app", True, False, "r-x"), ("[heap]", False, True, "rw-"),
        ("[stack]", False, False, "rw-")]
    assert vmas[0].start == BASE and vmas[0].is_module
    assert _vmas(native[0], alignment_vmas) is None   # the module_offset regime stays


def _maps_import(tmp_path):
    return _write_slice(tmp_path / "r.msl", 0, imported=True,
                        provenance_note="Imported from x.dump with memory map x.maps; "
                                        "source_format=regioned_raw")


def test_regioned_raw_import_lists_its_vas_map_like_an_extraction(tmp_path):
    """A raw dump imported with its maps aligns and lists VMAs like an image extraction."""
    path = _maps_import(tmp_path)
    assert [v.name for v in _vmas(path, process_vmas)] == ["/opt/app", "[heap]", "[stack]"]
    assert [v.name for v in _vmas(path, alignment_vmas)] == ["/opt/app", "[heap]", "[stack]"]


def test_maps_import_is_va_capable_and_native_keeps_module_offset(tmp_path, native):
    from memdiver.core.region_align import ALIGNMENT_MODULE_OFFSET, ALIGNMENT_VIRTUAL_ADDRESS
    from memdiver.engine.consensus import _va_capable, choose_alignment

    one, two = _maps_import(tmp_path), _write_slice(
        tmp_path / "r2.msl", 0, imported=True,
        provenance_note="Imported from y.dump with memory map y.maps; source_format=regioned_raw")
    with open_dump(one) as a, open_dump(two) as b:
        assert _va_capable(a)
        assert choose_alignment([a, b]) == ALIGNMENT_VIRTUAL_ADDRESS
    with open_dump(native[0]) as a, open_dump(native[1]) as b:
        assert choose_alignment([a, b]) == ALIGNMENT_MODULE_OFFSET


def test_other_imports_still_have_no_listing(tmp_path):
    path = _write_slice(tmp_path / "o.msl", 0, imported=True,
                        provenance_note="Imported from x.bin; source_format=msl")
    assert _vmas(path, process_vmas) is None


def test_open_pointer_sources_accepts_native_slices(native):
    from contextlib import ExitStack

    with ExitStack() as stack:
        sources = vr._open_pointer_sources(stack, [str(p) for p in native[:2]], None, None)
        assert len(sources) == 2


def test_native_member_carries_the_vmas(native):
    from memdiver.engine.pointer_alignment import member_from_source

    with open_dump(native[0]) as source:
        member = member_from_source(source)
    assert [v.name for v in member.vmas] == ["/opt/app", "[heap]", "[stack]"]


def test_sibling_process_sources_counts_native_slices(native):
    from memdiver.app.vol3_synth_locator import sibling_process_sources

    with open_dump(native[0]) as one, open_dump(native[1]) as two:
        assert sibling_process_sources([one, two])
        assert not sibling_process_sources([one])


def test_learned_on_two_native_slices_the_plugin_proves_the_third(native):
    from memdiver.architect import vol3_recipe_multikey as mk

    item = mk.LabelledKey("enc_1", KEY.hex(), (mk.OracleRequest("derived-state",
                                                                {"chain": "aes"}),))
    recipe, extras = mk.recipe_from_labelled_pointer_paths([str(p) for p in native[:2]],
                                                           [item], fallbacks=True)
    assert extras["label_locators"] == {"enc_1": "thread_path"}
    rows = _run(vr.render(recipe), native[2])
    proven = [r for r in rows if str(r[6]).startswith("oracle:")]
    assert len(proven) == 1 and proven[0][1] == KEY.hex() and "path enc_1" in proven[0][7]

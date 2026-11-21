"""Minidump-imported ``.msl`` -> VA / module-relative alignment and pointer-path learning.

Synthetic dumps only: ``_build_minidump`` (``test_minidump_reader``) builds the memory
streams, ``_with_streams`` (``test_minidump_module_list``) appends a ModuleListStream, and
``import_minidump`` writes the ``.msl`` with its Module Entry blocks.

Layout of the pointer-path dumps (module image + three private regions)::

    ssh.exe+0x1010 (PAGE_WRITECOPY image page) -> heap H
    H+0x400                                      -> object O   (0x400 > the 64-byte window)
    O+0x20                                       -> key K      (32 random bytes)
"""

from __future__ import annotations

import random
import struct
from pathlib import Path
from types import SimpleNamespace
from typing import List, Optional, Sequence, Tuple

import pytest

from memdiver.core.binary_formats.minidump_reader import (
    MEM_COMMIT, MEM_IMAGE, MEM_PRIVATE, PAGE_READONLY, PAGE_READWRITE, PAGE_WRITECOPY)
from memdiver.core.dump_source import open_dump
from memdiver.core.module_relative import (
    AlignmentVma, _rwx_from_protection_bits, alignment_vmas, is_minidump_module_msl,
    is_windows_path, module_basename)
from memdiver.core.region_align import (
    ALIGNMENT_FILE_OFFSET, ALIGNMENT_MODULE_RELATIVE, ALIGNMENT_VIRTUAL_ADDRESS)
from memdiver.engine.consensus import choose_alignment
from memdiver.engine.pointer_alignment import (
    UNPARSED_HEAP_WINDOW, Member, _NoObjects, member_from_source)
from memdiver.engine.pointer_paths import learn_paths_from_sources
from memdiver.heap.memory import VaMemory
from memdiver.msl.enums import Protection
from memdiver.msl.importer import import_minidump

from tests.test_minidump_module_list import _with_streams
from tests.test_minidump_reader import AMD64, _build_minidump

PAGE = 0x1000
EXE = "C:\\Windows\\System32\\OpenSSH\\ssh.exe"
NTDLL = "C:\\Windows\\System32\\ntdll.dll"
IMAGE_SIZE = 3 * PAGE
ROOT_OFFSET = 0x1010          # slot in the image's PAGE_WRITECOPY page
HEAP_HOP = 0x400              # beyond the 64-byte default window
OBJECT_HOP = 0x20
KEY_LEN = 32

MemInfo = Tuple[int, int, int, int, int, int, int]


# --------------------------------------------------------------------- builders


def _info(base: int, size: int, protect: int, mem_type: int) -> MemInfo:
    return (base, base, protect, size, MEM_COMMIT, protect, mem_type)


def _image_regions(base: int, data_page: bytes = bytes(PAGE)):
    """Header (RO) + data (WRITECOPY) + a second RO page of one module image."""
    descriptors = [(base, bytes(PAGE)), (base + PAGE, data_page),
                   (base + 2 * PAGE, bytes(PAGE))]
    infos = [_info(base, PAGE, PAGE_READONLY, MEM_IMAGE),
             _info(base + PAGE, PAGE, PAGE_WRITECOPY, MEM_IMAGE),
             _info(base + 2 * PAGE, PAGE, PAGE_READONLY, MEM_IMAGE)]
    return descriptors, infos


def _private(base: int, data: bytes):
    return [(base, data)], [_info(base, len(data), PAGE_READWRITE, MEM_PRIVATE)]


def _write_msl(tmp_path: Path, name: str, descriptors, infos,
               modules: Optional[Sequence[Tuple[int, int, str]]],
               threads=None) -> Path:
    dump = _build_minidump(descriptors, mem_infos=infos, arch=AMD64, pid=4242,
                           threads=threads)
    if modules is not None:
        dump = _with_streams(dump, modules)
    dmp = tmp_path / f"{name}.dmp"
    dmp.write_bytes(dump)
    out = tmp_path / f"{name}.msl"
    import_minidump(dmp, out)
    return out


def _layout_msl(tmp_path: Path, name: str, exe_base: int, *, with_modules: bool = True,
                stack_base: Optional[int] = None) -> Path:
    """ssh.exe + ntdll.dll images + one private RW region (+ an optional thread stack)."""
    d1, i1 = _image_regions(exe_base)
    d2, i2 = _image_regions(0x7FFB_1000_0000)
    d3, i3 = _private(0x2000_0000, bytes(PAGE))
    descriptors, infos = d1 + d2 + d3, i1 + i2 + i3
    threads = None
    if stack_base is not None:
        d4, i4 = _private(stack_base, bytes(PAGE))
        descriptors, infos = descriptors + d4, infos + i4
        threads = [(101, 0x7FF0_0000_0000, stack_base, PAGE)]
    modules = [(exe_base, IMAGE_SIZE, EXE), (0x7FFB_1000_0000, IMAGE_SIZE, NTDLL)]
    return _write_msl(tmp_path, name, descriptors, infos,
                      modules if with_modules else None, threads)


def _pointer_chain_msl(tmp_path: Path, name: str, exe_base: int, heap: int,
                       obj: int, key_va: int, key: bytes) -> Path:
    """module slot -> heap; heap+0x400 -> obj; obj+0x20 -> key (all at per-dump VAs)."""
    data_page = bytearray(PAGE)
    struct.pack_into("<Q", data_page, ROOT_OFFSET - PAGE, heap)
    heap_page = bytearray(PAGE)
    struct.pack_into("<Q", heap_page, HEAP_HOP, obj)
    obj_page = bytearray(PAGE)
    struct.pack_into("<Q", obj_page, OBJECT_HOP, key_va)
    key_page = bytearray(PAGE)
    key_page[:KEY_LEN] = key
    d1, i1 = _image_regions(exe_base, bytes(data_page))
    d2, i2 = _private(heap, bytes(heap_page))
    d3, i3 = _private(obj, bytes(obj_page))
    d4, i4 = _private(key_va, bytes(key_page))
    return _write_msl(tmp_path, name, d1 + d2 + d3 + d4, i1 + i2 + i3 + i4,
                      [(exe_base, IMAGE_SIZE, EXE)])


def _open(paths: Sequence[Path]) -> List:
    sources = [open_dump(p) for p in paths]
    for s in sources:
        s.open()
    return sources


@pytest.fixture
def opened():
    """Open dump sources; every one is closed at teardown."""
    held: List = []

    def _opener(*paths: Path) -> List:
        sources = _open(paths)
        held.extend(sources)
        return sources
    yield _opener
    for s in held:
        s.close()


# ------------------------------------------------------------------- module names


@pytest.mark.parametrize("name, expected", [
    ("C:\\Windows\\System32\\ntdll.dll", True),
    ("c:/Windows/System32/ntdll.dll", True),
    ("\\\\server\\share\\x.dll", True),
    ("/usr/lib/libc.so.6", False),
    ("relative\\x.dll", False),
    ("", False),
])
def test_is_windows_path(name, expected):
    assert is_windows_path(name) is expected


@pytest.mark.parametrize("path, base", [
    (EXE, "ssh.exe"),
    ("c:/Windows/System32/ntdll.dll", "ntdll.dll"),
    ("\\\\server\\share\\x.dll", "x.dll"),
    ("/usr/lib/libc.so.6", "libc.so.6"),
    ("/opt/odd\\name.so", "odd\\name.so"),   # POSIX keeps posixpath semantics
    ("", ""),
])
def test_module_basename(path, base):
    assert module_basename(path) == base


def test_alignment_vma_is_module_accepts_windows_paths():
    assert AlignmentVma(0, PAGE, EXE, True, False).is_module
    assert AlignmentVma(0, PAGE, "c:/x/y.dll", True, False).is_module
    assert AlignmentVma(0, PAGE, "/usr/lib/x.so", True, False).is_module
    assert not AlignmentVma(0, PAGE, EXE, False, False).is_module
    assert not AlignmentVma(0, PAGE, "<unresolved>", True, False).is_module


# ------------------------------------------------------------------- protection


def test_rwx_from_protection_bits_default_ignores_cow():
    read_cow = int(Protection.READ) | int(Protection.COW)
    assert _rwx_from_protection_bits(read_cow) == "r--"
    assert _rwx_from_protection_bits(read_cow, cow_writable=True) == "rw-"


def test_rwx_from_protection_bits_unchanged_for_plain_bits():
    rw = int(Protection.READ) | int(Protection.WRITE)
    rx = int(Protection.READ) | int(Protection.EXECUTE)
    for bits in (rw, rx, int(Protection.READ)):
        assert _rwx_from_protection_bits(bits) == \
            _rwx_from_protection_bits(bits, cow_writable=True)
    assert _rwx_from_protection_bits(rw) == "rw-"
    assert _rwx_from_protection_bits(rx) == "r-x"
    guarded = rw | int(Protection.GUARD)
    assert _rwx_from_protection_bits(guarded, cow_writable=True) == "---"


# ------------------------------------------------------------------- alignment_vmas


def test_alignment_vmas_names_minidump_image_regions(tmp_path, opened):
    exe_base = 0x7FF6_0000_0000
    (src,) = opened(_layout_msl(tmp_path, "a", exe_base))
    assert is_minidump_module_msl(src)
    vmas = {v.start: v for v in alignment_vmas(src)}
    for offset in (0, PAGE, 2 * PAGE):
        vma = vmas[exe_base + offset]
        assert (vma.name, vma.file_backed, vma.is_module) == (EXE, True, True)
    assert vmas[exe_base].protection == "r--"
    assert vmas[exe_base + PAGE].protection == "rw-"        # WRITECOPY counts as writable
    assert vmas[0x7FFB_1000_0000].name == NTDLL
    private = vmas[0x2000_0000]
    assert (private.name, private.file_backed, private.is_module) == ("", False, False)
    assert private.protection == "rw-"


def test_alignment_vmas_names_thread_stack(tmp_path, opened):
    stack = 0x0050_0000
    (src,) = opened(_layout_msl(tmp_path, "s", 0x7FF6_0000_0000, stack_base=stack))
    vma = {v.start: v for v in alignment_vmas(src)}[stack]
    assert vma.name == "[stack]"
    assert not vma.file_backed and not vma.is_va_keyable_anon


def test_minidump_without_module_list_keeps_file_offset(tmp_path, opened):
    a = _layout_msl(tmp_path, "a", 0x7FF6_0000_0000, with_modules=False)
    b = _layout_msl(tmp_path, "b", 0x7FF6_0000_0000, with_modules=False)
    sources = opened(a, b)
    assert not is_minidump_module_msl(sources[0])
    assert alignment_vmas(sources[0]) is None
    assert choose_alignment(sources) == ALIGNMENT_FILE_OFFSET


# ------------------------------------------------------------------- choose_alignment


def test_identical_module_bases_align_by_virtual_address(tmp_path, opened):
    sources = opened(_layout_msl(tmp_path, "a", 0x7FF6_0000_0000),
                     _layout_msl(tmp_path, "b", 0x7FF6_0000_0000))
    assert choose_alignment(sources) == ALIGNMENT_VIRTUAL_ADDRESS
    assert choose_alignment(sources, ALIGNMENT_MODULE_RELATIVE) == ALIGNMENT_MODULE_RELATIVE


def test_differing_module_base_aligns_module_relative(tmp_path, opened):
    sources = opened(_layout_msl(tmp_path, "a", 0x7FF6_0000_0000),
                     _layout_msl(tmp_path, "b", 0x7FF7_1234_0000))
    assert choose_alignment(sources) == ALIGNMENT_MODULE_RELATIVE
    assert choose_alignment(sources, ALIGNMENT_MODULE_RELATIVE) == ALIGNMENT_MODULE_RELATIVE


# ------------------------------------------------------------------- member_from_source


def test_member_from_minidump_msl_uses_unparsed_heap_window(tmp_path, opened):
    (src,) = opened(_layout_msl(tmp_path, "a", 0x7FF6_0000_0000))
    member = member_from_source(src)
    assert member.pointer_window == UNPARSED_HEAP_WINDOW
    assert member.objects.object_at(0x2000_0000) is None
    assert {v.name for v in member.vmas if v.is_module} == {EXE, NTDLL}


def test_member_pointer_window_defaults_to_none():
    member = Member(memory=SimpleNamespace(), objects=_NoObjects(), vmas=[])
    assert member.pointer_window is None


# ------------------------------------------------------------------- pointer paths


def _chain_pair(tmp_path: Path):
    rng = random.Random(1234)
    keys = [rng.randbytes(KEY_LEN), rng.randbytes(KEY_LEN)]
    layouts = [(0x7FF6_0000_0000, 0x2000_0000, 0x2400_0000, 0x2800_0000),
               (0x7FF7_5550_0000, 0x3100_0000, 0x3580_0000, 0x3A00_0000)]
    paths = [_pointer_chain_msl(tmp_path, f"chain{i}", *layout, key)
             for i, (layout, key) in enumerate(zip(layouts, keys))]
    return paths, keys


def test_learns_module_rooted_path_through_wide_heap_hop(tmp_path, opened):
    paths, keys = _chain_pair(tmp_path)
    learned = learn_paths_from_sources(opened(*paths), keys)
    assert learned.reason is None, learned.summary()
    signatures = {p.signature for p in learned.paths}
    assert ("ssh.exe", ROOT_OFFSET, (HEAP_HOP, OBJECT_HOP), 0, KEY_LEN) in signatures


def _plain_member(source) -> Member:
    """A member with no ``pointer_window``: only the caller's window applies."""
    return Member(memory=VaMemory(source), objects=_NoObjects(),
                  vmas=alignment_vmas(source) or [])


def test_default_window_member_misses_the_wide_heap_hop(tmp_path, opened):
    paths, keys = _chain_pair(tmp_path)
    learned = learn_paths_from_sources(opened(*paths), keys,
                                       member_factory=_plain_member, window=64)
    assert learned.paths == []
    assert learned.reason is not None


def test_plain_member_finds_the_hop_once_the_window_is_wide(tmp_path, opened):
    """Control: the window is the only difference between the two runs above."""
    paths, keys = _chain_pair(tmp_path)
    learned = learn_paths_from_sources(opened(*paths), keys, member_factory=_plain_member,
                                       window=UNPARSED_HEAP_WINDOW)
    assert ("ssh.exe", ROOT_OFFSET, (HEAP_HOP, OBJECT_HOP), 0, KEY_LEN) in \
        {p.signature for p in learned.paths}


# ------------------------------------------------------------------- vol3 region_map


def _region_map(path: Path):
    pytest.importorskip("volatility3")
    from tests.test_vol3plugins_msl_layer import _stack
    _ctx, top = _stack(path)
    return top.region_map()


@pytest.fixture
def _close_vol3_slices():
    yield
    try:
        from memdiver.vol3plugins import msl_layer
    except ImportError:
        return
    msl_layer.close_slices()


def test_region_map_names_minidump_regions_by_module(tmp_path, _close_vol3_slices):
    exe_base = 0x7FF6_0000_0000
    rows = {r.start: r.path for r in _region_map(_layout_msl(tmp_path, "a", exe_base))}
    expected = EXE.replace("\\", "/")
    assert rows[exe_base] == rows[exe_base + PAGE] == expected
    assert rows[0x7FFB_1000_0000] == NTDLL.replace("\\", "/")
    assert rows[0x2000_0000] == ""


def test_region_map_without_module_list_stays_unnamed(tmp_path, _close_vol3_slices):
    rows = _region_map(_layout_msl(tmp_path, "a", 0x7FF6_0000_0000, with_modules=False))
    assert rows and all(r.path == "" for r in rows)


def test_region_map_of_a_non_minidump_msl_stays_unnamed(tmp_path, _close_vol3_slices):
    from memdiver.msl.enums import ArchType, OSType
    from memdiver.msl.writer import MslWriter
    path = tmp_path / "native.msl"
    writer = MslWriter(path, pid=1, os_type=OSType.LINUX, arch_type=ArchType.X86_64)
    writer.add_memory_region(0x7000, bytes(PAGE))
    writer.write()
    rows = _region_map(path)
    assert [(r.start, r.path) for r in rows] == [(0x7000, "")]

"""Minidump ModuleListStream -> .msl Module List + Process Identity (Windows block D, F1/F2).

Synthetic dumps only: ``_build_minidump`` from ``test_minidump_reader`` builds the base
dump, :func:`_with_streams` appends a ModuleListStream (and optionally a full 24-byte
MiscInfo with ProcessCreateTime) by moving the stream directory to the end of the file;
every RVA is absolute, so the existing streams are untouched.
"""

from __future__ import annotations

import struct
from pathlib import Path
from typing import List, Optional, Sequence, Tuple

import pytest

from memdiver.core.binary_formats.minidump_reader import (
    MEM_COMMIT, MEM_PRIVATE, MISC_INFO_STREAM, MODULE_LIST_STREAM, PAGE_READWRITE,
    PROCESSOR_ARCHITECTURE_ARM64, MinidumpModule, MinidumpReader)
from memdiver.msl.enums import BlockType
from memdiver.msl.importer import import_minidump
from memdiver.msl.reader import MslReader
from memdiver.msl.writer import MslWriter

from tests.test_minidump_reader import AMD64, _build_minidump

PAGE = 4096
EXE = "C:\\Program Files\\OpenSSH\\ssh.exe"
MODULES = [(0x7FF6_0000_0000, 0x9_0000, EXE),
           (0x7FFB_1000_0000, 0x20_0000, "C:\\Windows\\System32\\ntdll.dll"),
           (0x7FFB_0000_0000, 0x10_0000, "C:\\Windows\\System32\\KERNEL32.DLL")]
CREATED = 1_763_600_000          # ProcessCreateTime, seconds since the epoch
_HEADER = struct.Struct("<4sIIIIIq")
_DIRECTORY = struct.Struct("<III")
_MODULE = struct.Struct("<QIIII")
MODULE_SIZE = 108


def _module_list_body(modules: Sequence[Tuple[int, int, str]], at: int,
                      bad_name_rva: bool = False) -> bytes:
    """MINIDUMP_MODULE_LIST at file offset *at*, names (MINIDUMP_STRING) after it."""
    names = bytearray()
    names_at = at + 4 + len(modules) * MODULE_SIZE
    entries = bytearray(struct.pack("<I", len(modules)))
    for i, (base, size, name) in enumerate(modules):
        rva = names_at + len(names)
        if bad_name_rva and i == 1:
            rva = 0xFFFF_FFF0
        entry = _MODULE.pack(base, size, 0, 0, rva)
        entries += entry + bytes(MODULE_SIZE - len(entry))
        utf16 = name.encode("utf-16-le")
        names += struct.pack("<I", len(utf16)) + utf16 + b"\0\0"
    return bytes(entries + names)


def _with_streams(dump: bytes, modules: Optional[Sequence[Tuple[int, int, str]]] = None,
                  create_time: Optional[int] = None, pid: int = 4242,
                  bad_name_rva: bool = False) -> bytes:
    sig, version, count, dir_rva, checksum, stamp, flags = _HEADER.unpack_from(dump, 0)
    directory = bytearray(dump[dir_rva:dir_rva + count * _DIRECTORY.size])
    out = bytearray(dump)
    if modules is not None:
        body = _module_list_body(modules, len(out), bad_name_rva)
        directory += _DIRECTORY.pack(MODULE_LIST_STREAM, len(body), len(out))
        out += body
    if create_time is not None:
        misc = struct.pack("<IIIIII", 24, 0x3, pid, create_time, 0, 0)
        directory += _DIRECTORY.pack(MISC_INFO_STREAM, len(misc), len(out))
        out += misc
    new_dir = len(out)
    out += directory
    out[0:_HEADER.size] = _HEADER.pack(sig, version, len(directory) // _DIRECTORY.size,
                                       new_dir, checksum, stamp, flags)
    return bytes(out)


def _base_dump(arch: int = AMD64) -> bytes:
    data = bytes(range(256)) * (PAGE // 256)
    infos = [(0x10000, 0x10000, PAGE_READWRITE, PAGE, MEM_COMMIT, PAGE_READWRITE,
              MEM_PRIVATE)]
    return _build_minidump([(0x10000, data)], mem_infos=infos, arch=arch, pid=4242)


def _dump_file(tmp_path: Path, data: bytes, name: str = "t.dmp") -> Path:
    path = tmp_path / name
    path.write_bytes(data)
    return path


@pytest.mark.parametrize("arch", [AMD64, PROCESSOR_ARCHITECTURE_ARM64])
def test_reader_parses_module_list(tmp_path, arch):
    path = _dump_file(tmp_path, _with_streams(_base_dump(arch), MODULES, CREATED))
    with MinidumpReader(path) as reader:
        assert reader.info.modules == [MinidumpModule(b, s, n) for b, s, n in MODULES]
        assert reader.info.process_create_time == CREATED
        assert reader.info.pid == 4242


def test_reader_without_module_list_is_unchanged(tmp_path):
    with MinidumpReader(_dump_file(tmp_path, _base_dump())) as reader:
        assert reader.info.modules == []
        assert reader.info.process_create_time is None


def test_reader_skips_a_module_with_an_unreadable_name(tmp_path):
    path = _dump_file(tmp_path, _with_streams(_base_dump(), MODULES, bad_name_rva=True))
    with MinidumpReader(path) as reader:
        assert [m.name for m in reader.info.modules] == [MODULES[0][2], MODULES[2][2]]


def test_reader_clamps_an_overlong_module_count(tmp_path):
    data = bytearray(_with_streams(_base_dump(), MODULES))
    sig, _v, count, dir_rva, *_ = _HEADER.unpack_from(data, 0)
    for i in range(count):
        kind, _size, rva = _DIRECTORY.unpack_from(data, dir_rva + i * _DIRECTORY.size)
        if kind == MODULE_LIST_STREAM:
            struct.pack_into("<I", data, rva, 10_000)
    with MinidumpReader(_dump_file(tmp_path, bytes(data))) as reader:
        assert len(reader.info.modules) <= len(MODULES) + 1   # names region is not entries


def test_import_writes_modules_and_process_identity(tmp_path):
    src = _dump_file(tmp_path, _with_streams(_base_dump(PROCESSOR_ARCHITECTURE_ARM64),
                                             MODULES, CREATED))
    out = tmp_path / "t.msl"
    import_minidump(src, out)
    with MslReader(out) as reader:
        modules = reader.collect_modules()
        assert sorted((m.base_addr, m.module_size, m.path) for m in modules) == sorted(MODULES)
        (identity,) = reader.collect_process_identity()
        assert identity.exe_path == EXE
        assert identity.start_time_ns == CREATED * 1_000_000_000
        assert reader.file_header.pid == 4242
        kinds = [hdr.block_type for hdr, _ in reader.iter_blocks()]
        assert kinds[:3] == [BlockType.IMPORT_PROVENANCE, BlockType.PROCESS_IDENTITY,
                             BlockType.MODULE_LIST_INDEX]


def test_import_without_module_list_writes_neither_block(tmp_path):
    out = tmp_path / "t.msl"
    import_minidump(_dump_file(tmp_path, _base_dump()), out)
    with MslReader(out) as reader:
        assert reader.collect_modules() == []
        assert reader.collect_process_identity() == []
        kinds = [hdr.block_type for hdr, _ in reader.iter_blocks()]
        assert kinds[0] == BlockType.IMPORT_PROVENANCE
        assert BlockType.PROCESS_IDENTITY not in kinds


def _written_kinds(tmp_path: Path, **identity) -> List[int]:
    out = tmp_path / "w.msl"
    writer = MslWriter(out)                               # imported=True (default)
    writer.add_process_identity(exe_path="/usr/bin/demo", **identity)
    writer.add_import_provenance(source_format=1, tool_name="t", orig_file_size=0)
    writer.add_memory_region(0x1000, b"\0" * PAGE)
    writer.add_end_of_capture()
    writer.write()
    with MslReader(out) as reader:
        return [hdr.block_type for hdr, _ in reader.iter_blocks()]


def test_imported_writer_still_drops_identity_by_default(tmp_path):
    """Existing callers (ELF-core import, fixtures) keep their exact block list."""
    assert BlockType.PROCESS_IDENTITY not in _written_kinds(tmp_path)


def test_imported_writer_emits_identity_after_provenance_on_request(tmp_path):
    kinds = _written_kinds(tmp_path, emit_when_imported=True)
    assert kinds[:2] == [BlockType.IMPORT_PROVENANCE, BlockType.PROCESS_IDENTITY]

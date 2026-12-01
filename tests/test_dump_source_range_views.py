"""``iter_range_views``: the public zero-copy run-view API of the dump sources.

Views equal the ``iter_ranges`` bytes on every source; on a Memory Slice they are
zero-copy and valid only while the source is open (released before ``close``).
"""
from __future__ import annotations

from pathlib import Path

import pytest

from memdiver.core.dump_source import (
    MslDumpSource,
    RawDumpSource,
    iter_range_views,
    open_dump,
)


def _msl(path: Path) -> Path:
    from memdiver.msl.enums import ArchType, OSType
    from memdiver.msl.writer import MslWriter

    writer = MslWriter(path, pid=4242, os_type=OSType.LINUX, arch_type=ArchType.X86_64)
    writer.add_memory_region(0x7F0000000000, bytes(range(256)) * 16)
    writer.add_memory_region(0x7F0000100000, b"second" * 0x800)
    writer.add_end_of_capture()
    writer.write()
    return path


def _copied(source) -> list:
    return [(int(va), bytes(data)) for va, _n, data in source.iter_ranges()]


def _released(view: memoryview) -> bool:
    try:
        len(view)
    except ValueError:
        return True
    return False


def test_msl_views_are_zero_copy_and_equal_the_iter_ranges_bytes(tmp_path):
    with open_dump(_msl(tmp_path / "a.msl")) as source:
        assert isinstance(source, MslDumpSource)
        expected = _copied(source)
        views = list(source.iter_range_views())
        try:
            assert len(expected) == 2
            assert all(isinstance(v, memoryview) for _va, v in views)
            assert [(va, bytes(v)) for va, v in views] == expected
        finally:
            for _va, view in views:
                view.release()
    assert all(_released(v) for _va, v in views)


def test_module_helper_delegates_to_the_msl_method(tmp_path):
    with open_dump(_msl(tmp_path / "a.msl")) as source:
        views = list(iter_range_views(source))
        assert [(va, bytes(v)) for va, v in views] == _copied(source)
        for _va, view in views:
            view.release()


def test_msl_view_held_past_close_blocks_the_close(tmp_path):
    """The documented contract: an unreleased view pins the mmap, so ``close``
    refuses; once released, the close succeeds."""
    source = open_dump(_msl(tmp_path / "a.msl"))
    source.open()
    views = list(source.iter_range_views())
    with pytest.raises(BufferError):
        source.close()
    for _va, view in views:
        view.release()
    source.close()
    assert all(_released(v) for _va, v in views)


def test_raw_source_views_are_bytes_equal_and_survive_close(tmp_path):
    path = tmp_path / "a.bin"
    path.write_bytes(b"raw-dump-bytes" * 100)
    source = RawDumpSource(path)
    with source:
        expected = _copied(source)
        views = list(source.iter_range_views())
        assert list(iter_range_views(source)) == views
    assert views == expected == [(0, b"raw-dump-bytes" * 100)]


def test_helper_falls_back_to_iter_ranges_for_a_source_without_the_method():
    class _Legacy:
        def iter_ranges(self):
            yield (0x1000, 3, b"abc")
            yield (0x2000, 2, b"de")

    assert list(iter_range_views(_Legacy())) == [(0x1000, b"abc"), (0x2000, b"de")]


def test_region_table_sources_yield_bytes_not_file_offsets():
    from memdiver.core.dump_source import iter_range_views

    class RegionTable:
        """(start_va, end_va, file_offset) like the gcore / regioned-raw sources."""
        blob = b"\x00" * 16 + b"ABCDEFGH" + b"IJKL"

        def iter_ranges(self):
            yield (0x1000, 0x1008, 16)
            yield (0x2000, 0x2004, 24)

        def read_range(self, offset, length, view="raw"):
            assert view == "raw"
            return self.blob[offset:offset + length]

    assert list(iter_range_views(RegionTable())) == [(0x1000, b"ABCDEFGH"), (0x2000, b"IJKL")]

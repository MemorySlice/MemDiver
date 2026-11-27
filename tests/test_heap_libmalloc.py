"""Check libmalloc map tags, Small-zone block roles, and chunk limits."""

import pytest

from memdiver.heap.analyze import analyze_heap
from memdiver.heap.detect import detect_allocator
from memdiver.heap.model import AllocatorKind
from memdiver.msl.enums import ArchType, OSType
from memdiver.msl.types import MslVasEntry
from memdiver.msl.writer import MslWriter
from tests.fixtures.synth_heap import glibc_heap


@pytest.mark.parametrize("arch", [ArchType.ARM64, ArchType.X86_64])
def test_tagged_mac_heap_uses_libmalloc_even_with_boundary_tag_like_payload(tmp_path, arch):
    payload = glibc_heap()
    path = tmp_path / "mac.msl"
    writer = MslWriter(path, os_type=OSType.MACOS, arch_type=arch)
    writer.add_memory_region(payload.base_va, payload.data, protection=3)
    writer.add_memory_region(payload.base_va + 0x10000, bytes(4096), protection=3)
    writer.add_memory_region(payload.base_va + 0x20000, bytes(4096), protection=3)
    writer.add_vas_map([
        MslVasEntry(payload.base_va, len(payload.data), 3, 0, "MALLOC_NANO"),
        MslVasEntry(payload.base_va + 0x10000, 0x1000, 3, 0, "VM_MEMORY_MALLOC_MEDIUM"),
        MslVasEntry(payload.base_va + 0x20000, 0x1000, 3, 0, "MALLOC_NANO_unrelated"),
    ])
    writer.write()

    layout = analyze_heap(path)
    assert layout.allocator is AllocatorKind.LIBMALLOC
    assert [region.kind for region in layout.regions] == ["nano", "medium"]
    assert not layout.chunks
    assert not layout.free_lists


def test_linux_mapping_name_cannot_trigger_libmalloc(tmp_path):
    path = tmp_path / "linux.msl"
    writer = MslWriter(path, os_type=OSType.LINUX, arch_type=ArchType.X86_64)
    writer.add_memory_region(0x10000, bytes(4096), protection=3)
    writer.add_vas_map([MslVasEntry(0x10000, 4096, 3, 0, "MALLOC_SMALL")])
    writer.write()
    assert detect_allocator(path).best is not AllocatorKind.LIBMALLOC


@pytest.mark.parametrize("arch", [ArchType.ARM64, ArchType.X86_64])
@pytest.mark.parametrize("corrupt", [False, True])
def test_small_zone_metadata_drives_byte_roles(tmp_path, arch, corrupt):
    from struct import pack_into

    from memdiver.heap.model import ChunkState, HeapRole

    base = 0x200000000
    region_size = 8 * 1024 * 1024
    payload = base + 65 * 512
    data = bytearray(region_size)
    # Leading edge reservation, marked-used block, free block, trailing reservation.
    pack_into("<I", data, 16, 3 * 512)
    for index, word in [(0, 2), (2, 3), (5, 0x8004), (8, 0x8004), (9, 16310)]:
        pack_into("<H", data, 40 + 2 * index, word)
    if corrupt:
        pack_into("<H", data, 40 + 2 * 8, 0x8003)

    path = tmp_path / "small.msl"
    writer = MslWriter(path, os_type=OSType.MACOS, arch_type=arch)
    writer.add_memory_region(base, bytes(data), protection=3)
    writer.add_vas_map([MslVasEntry(base, region_size, 3, 0, "MALLOC_SMALL")])
    writer.write()

    layout = analyze_heap(path)
    assert layout.allocator is AllocatorKind.LIBMALLOC
    if corrupt:
        assert not layout.chunks
        assert any("inconsistent" in line for line in layout.diagnostics)
        return

    assert [chunk.state for chunk in layout.chunks] == [ChunkState.UNKNOWN, ChunkState.FREE]
    assert layout.chunk_at(payload) is None
    assert layout.chunk_at(payload + 9 * 512) is None
    assert list(layout.role_runs(payload, payload + 10 * 512)) == [
        (payload + 2 * 512, 3 * 512, HeapRole.USER_DATA),
        (payload + 5 * 512, 4 * 512, HeapRole.FREE_DATA),
    ]
    from memdiver.app.session import ToolSession
    from memdiver.app.tools_heap import heap_roles_result

    start = payload - base
    overlay = heap_roles_result(ToolSession(), str(path), offset=start, length=10 * 512).payload
    assert overlay["chunk_starts"] == [start + 2 * 512, start + 5 * 512]
    assert overlay["runs"] == [
        {"offset": start + 2 * 512, "length": 3 * 512, "role": "user_data"},
        {"offset": start + 5 * 512, "length": 4 * 512, "role": "free_data"},
    ]
    limited = analyze_heap(path, max_chunks=1)
    assert len(limited.chunks) == 1
    assert any("max_chunks" in line for line in limited.diagnostics)


def test_untagged_macos_dump_reports_libmalloc_without_linux_probes(tmp_path):
    from memdiver.core.dump_source import open_dump
    from memdiver.msl.writer import ModuleEntrySpec

    path = tmp_path / "mac-untagged.msl"
    writer = MslWriter(path, os_type=OSType.MACOS, arch_type=ArchType.ARM64)
    writer.add_memory_region(0x10000, bytes(4096), protection=3)
    writer.add_module_list_index([
        ModuleEntrySpec(0x20000, 4096, "/usr/lib/system/libsystem_malloc.dylib"),
    ])
    writer.write()

    with open_dump(path) as source:
        detection = detect_allocator(source)
        layout = analyze_heap(source)
    assert detection.best is AllocatorKind.LIBMALLOC
    assert next(c for c in detection.candidates if c.kind is AllocatorKind.SCUDO).score == 0
    assert layout.allocator is AllocatorKind.LIBMALLOC
    assert not layout.regions
    assert not layout.chunks


def test_apple_heap_report_projects_live_blocks_and_refreshes(tmp_path):
    from memdiver.heap.model import ChunkState, HeapRole
    from memdiver.msl.writer import ModuleEntrySpec

    path = tmp_path / "reported.msl"
    report = tmp_path / "reported.msl.heap.txt"
    writer = MslWriter(path, pid=1234, os_type=OSType.MACOS, arch_type=ArchType.ARM64)
    writer.add_memory_region(0x10000, bytes(4096), protection=3)
    writer.add_module_list_index([
        ModuleEntrySpec(0x20000, 4096, "/usr/lib/system/libsystem_malloc.dylib"),
    ])
    writer.write()

    assert not analyze_heap(path).chunks
    template = (
        "Process:         fixture [{pid}]\n"
        "Active blocks in all zones that match pattern '.*':\n"
        "0x10040: non-object (96 bytes)\n"
        "0x30000: non-object (96 bytes)\n"
    )
    report.write_text(template.format(pid=1234))
    layout = analyze_heap(path)
    assert len(layout.chunks) == 1
    assert layout.chunks[0].state == ChunkState.IN_USE
    assert list(layout.role_runs(0x10000, 0x11000)) == [(0x10040, 96, HeapRole.USER_DATA)]

    report.write_text(template.format(pid=4321))
    rejected = analyze_heap(path)
    assert not rejected.chunks
    assert any("PID does not match" in line for line in rejected.diagnostics)


@pytest.mark.parametrize("corrupt", [False, True])
def test_raw_early_malloc_uses_bitmaps_and_checks_accounting(tmp_path, corrupt):
    from struct import pack_into

    from memdiver.heap.model import ChunkState, HeapRole
    from memdiver.msl.writer import ModuleEntrySpec

    base = 0x10289C000
    payload = base + 65536
    data = bytearray(4 * 1024 * 1024)
    pack_into("<IIQQQ", data, 0, 0, 6 + int(corrupt), 10, 10, 1)
    pack_into("<QQ", data, 208, 0, 1 << 63)
    pack_into("<QQ", data, 224, (1 << 10) | (1 << 6) | 1, (1 << 5) | 1)
    path = tmp_path / "early.msl"
    writer = MslWriter(path, os_type=OSType.MACOS, arch_type=ArchType.ARM64)
    writer.add_module_list_index([
        ModuleEntrySpec(0x20000, 4096, "/usr/lib/system/libsystem_malloc.dylib"),
    ])
    writer.add_memory_region(base, bytes(data), protection=3)
    writer.write()

    layout = analyze_heap(path)
    assert layout.allocator is AllocatorKind.LIBMALLOC
    if corrupt:
        assert not layout.chunks
        return
    assert [c.state for c in layout.chunks] == [ChunkState.IN_USE, ChunkState.FREE]
    assert list(layout.role_runs(payload, payload + 160)) == [
        (payload, 96, HeapRole.USER_DATA),
        (payload + 96, 64, HeapRole.FREE_DATA),
    ]


@pytest.mark.parametrize("corrupt, cached", [(False, False), (True, False), (False, True)])
def test_raw_xzone_tiny_uses_validated_segment_table(tmp_path, corrupt, cached):
    from struct import pack_into

    from memdiver.heap.model import ChunkState, HeapRole
    from memdiver.msl.writer import ModuleEntrySpec

    root, table, metadata, body, code = 0x100000, 0x108000, 0x200000, 0x4000000, 0x80000
    root_bytes = bytearray(0x18000)
    pack_into("<QQQ", root_bytes, 0x10, code, code, code)
    pack_into("<I", root_bytes, 0x68, 16)
    pack_into("<HB", root_bytes, 0xD0, 1, 3)
    pack_into("<Q", root_bytes, 0xD8, root + 0x260)
    pack_into("<Q", root_bytes, 0x188, len(root_bytes))
    pack_into("<Q", root_bytes, 0x200, table)
    pack_into("<I", root_bytes, table - root + (body >> 22) * 4, 0x80000000 | (metadata >> 14))
    zone = 0x260 + 2 * 96
    pack_into("<Q", root_bytes, zone + 48, 64)
    pack_into("<I", root_bytes, zone + 68, 256)
    pack_into("<BxH", root_bytes, zone + 80, 2, 1)
    metadata_bytes = bytearray(0x4000)
    pack_into("<QIIIB19xQ", metadata_bytes, 0, root + 0x1000, 1, 256, 256, 0,
              body + 0x4000 if corrupt else body)
    atomic = 0x400 | (254 << 11) | ((63 if cached else 1) << 22)
    pack_into("<Q24xBBH", metadata_bytes, 56, atomic, 2, 2, 1)

    path = tmp_path / "xzone.msl"
    writer = MslWriter(path, os_type=OSType.MACOS, arch_type=ArchType.ARM64)
    writer.add_module_list_index([
        ModuleEntrySpec(code, 4096, "/usr/lib/system/libsystem_malloc.dylib"),
    ])
    writer.add_memory_region(code, bytes(4096), protection=5)
    writer.add_memory_region(root, bytes(root_bytes), protection=3)
    writer.add_memory_region(metadata, bytes(metadata_bytes), protection=3)
    writer.add_memory_region(body, bytes(4 * 1024 * 1024), protection=3)
    writer.write()

    layout = analyze_heap(path)
    assert layout.allocator is AllocatorKind.LIBMALLOC
    if corrupt or cached:
        assert not layout.chunks
        return
    assert [(c.va, c.size, c.state) for c in layout.chunks] == [
        (body, 64, ChunkState.IN_USE),
        (body + 64, 64, ChunkState.IN_USE),
    ]
    assert list(layout.role_runs(body, body + 192)) == [(body, 128, HeapRole.USER_DATA)]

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

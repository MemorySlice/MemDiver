"""Check the Rust capture verifier against native allocator layouts."""

import pytest

from memdiver.heap.model import AllocatorKind, ChunkState
from memdiver.msl.enums import ArchType, OSType
from memdiver.msl.types import MslVasEntry
from memdiver.msl.writer import MslWriter
from tests.fixtures.check_rust_system_heap import MARKERS, check_capture
from tests.fixtures.synth_heap import glibc_heap, scudo_primary


@pytest.mark.parametrize(
    ("make_heap", "os_type", "allocator"),
    [
        (glibc_heap, OSType.LINUX, AllocatorKind.PTMALLOC2),
        (scudo_primary, OSType.ANDROID, AllocatorKind.SCUDO),
    ],
)
def test_system_allocator_markers(tmp_path, make_heap, os_type, allocator):
    heap = make_heap()
    base, size, name = heap.regions[0]
    data = bytearray(heap.data)
    addresses = []
    eligible = [
        chunk for chunk in heap.chunks
        if chunk.state == ChunkState.IN_USE and chunk.bin != "tcache_perthread_struct"
        and chunk.user_len >= max(map(len, MARKERS))
    ]
    for marker, chunk in zip(MARKERS, eligible, strict=False):
        address = chunk.va + chunk.header_len
        offset = address - base
        data[offset:offset + len(marker)] = marker
        addresses.append(f"{address:#x} {len(marker)}")
    assert len(addresses) == len(MARKERS)

    dump = tmp_path / "native.msl"
    writer = MslWriter(dump, os_type=os_type, arch_type=ArchType.X86_64)
    writer.add_memory_region(base, bytes(data), protection=3)
    writer.add_vas_map([MslVasEntry(base, size, 3, 0, name)])
    writer.write()
    manifest = tmp_path / "rust.txt"
    manifest.write_text("\n".join([*addresses, "READY 1"]))

    check_capture(dump, manifest, allocator)


@pytest.mark.parametrize("allocator", [AllocatorKind.SEGMENT_HEAP, AllocatorKind.NTHEAP])
def test_windows_system_allocator_markers(tmp_path, allocator):
    from memdiver.heap.analyze import analyze_heap
    from tests import _heap_segheap_fixtures as segment
    from tests._heap_winheap_fixtures import BIG_NT_HEAP, NT_HEAP_VA, copy_into
    from tests.test_heap_ntheap_synth import NtHeapImage
    from tests.test_heap_segheap_gating import _write_windows_msl

    memory = segment.SparseMemory()
    if allocator is AllocatorKind.SEGMENT_HEAP:
        segment.standard_heap(memory)
    else:
        image = NtHeapImage(va=NT_HEAP_VA, size=BIG_NT_HEAP)
        for _ in MARKERS:
            image.entry(0x80, unused=0x10)
        copy_into(memory, image.finish())

    layout = analyze_heap(_write_windows_msl(tmp_path / "layout.msl", memory))
    assert layout.allocator is allocator
    eligible = [
        chunk for chunk in layout.chunks
        if chunk.state is ChunkState.IN_USE and chunk.user_len >= max(map(len, MARKERS))
    ]
    assert len(eligible) >= len(MARKERS)
    addresses = []
    for marker, chunk in zip(MARKERS, eligible, strict=False):
        memory.write(chunk.user_va, marker)
        addresses.append(f"{chunk.user_va:#x} {len(marker)}")

    dump = _write_windows_msl(tmp_path / "windows.msl", memory)
    manifest = tmp_path / "rust.txt"
    manifest.write_text("\n".join([*addresses, "READY 1"]))
    check_capture(dump, manifest, allocator)

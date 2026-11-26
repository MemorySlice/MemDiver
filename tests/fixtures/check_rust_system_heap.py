"""Check a process snapshot against the addresses printed by the Rust fixture."""

import argparse
from pathlib import Path

from memdiver.core.dump_source import open_dump
from memdiver.heap.analyze import analyze_heap
from memdiver.heap.model import AllocatorKind, ChunkState, HeapRole
from memdiver.heap.registry import DetectContext

MARKERS = (
    b"MEMDIVER_RUST_SYSTEM_SMALL",
    b"MEMDIVER_RUST_SYSTEM_MEDIUM",
    b"MEMDIVER_RUST_SYSTEM_LARGE",
)


def check_capture(dump: Path, manifest: Path, expected: AllocatorKind) -> None:
    """Verify each marker against a live user-data range in the expected heap.

    Read virtual addresses and byte lengths from the fixture output. Raise
    ``ValueError`` when the allocator, range, bytes, or byte role do not match.
    """
    entries = manifest.read_text().splitlines()
    if len(entries) != len(MARKERS) + 1 or not entries[-1].startswith("READY "):
        raise ValueError("Expected three fixture address lines followed by READY")

    with open_dump(dump) as source:
        layout = analyze_heap(source)
        if layout.allocator != expected:
            raise ValueError(f"Expected {expected.value}, got {layout.allocator.value}")
        memory = DetectContext(source).memory
        for entry, marker in zip(entries, MARKERS):
            address, size = entry.split()
            start = int(address, 16)
            end = start + int(size)
            chunk = layout.chunk_at(start)
            if (
                chunk is None
                or chunk.state != ChunkState.IN_USE
                or start < chunk.user_va
                or end > chunk.user_va + chunk.user_len
                or memory.read(start, end - start) != marker
                or list(layout.role_runs(start, end)) != [(start, len(marker), HeapRole.USER_DATA)]
            ):
                raise ValueError(f"Expected live payload {marker!r} at {start:#x}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dump", type=Path)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("allocator", type=AllocatorKind)
    args = parser.parse_args()
    check_capture(args.dump, args.manifest, args.allocator)
    print(f"Verified all three live allocations using {args.allocator.value}.")


if __name__ == "__main__":
    main()

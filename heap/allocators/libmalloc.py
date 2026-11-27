"""Identify macOS malloc regions and decode supported Small blocks."""

from struct import Struct

from memdiver.heap.allocators.libmalloc_early import decode_early_arena
from memdiver.heap.allocators.libmalloc_report import read_blocks
from memdiver.heap.allocators.libmalloc_xzone import decode_xzones
from memdiver.heap.memory import VaMemory
from memdiver.heap.model import (AllocatorKind, ChunkState, Evidence, HeapChunk,
                                 HeapLayout, HeapRegion)
from memdiver.heap.segments import truncation_diagnostic
from memdiver.heap.registry import DetectContext, DetectScore, ParseOptions

# XNU osfmk/mach/vm_statistics.h. Only allocator-specific tags qualify.
_ZONE_TAGS = {
    "MALLOC": "malloc",
    "MALLOC_NANO": "nano",
    "MALLOC_TINY": "tiny",
    "MALLOC_SMALL": "small",
    "MALLOC_MEDIUM": "medium",
    "MALLOC_LARGE": "large",
    "MALLOC_HUGE": "huge",
    "MALLOC_LARGE_REUSABLE": "large_reusable",
    "MALLOC_LARGE_REUSED": "large_reused",
    "MALLOC_PROB_GUARD": "prob_guard",
}


def _regions(ctx: DetectContext, options: ParseOptions | None = None) -> tuple[HeapRegion, ...]:
    """Find non-file-backed macOS mappings with recognized malloc tags."""
    if ctx.platform.os != "macos":
        return ()
    regions = []
    for mapping in ctx.regions:
        tag = mapping.name.removeprefix("VM_MEMORY_")
        kind = _ZONE_TAGS.get(tag)
        if kind and mapping.size > 0 and not mapping.module_path and (
            options is None or options.selects(mapping)
        ):
            regions.append(HeapRegion(mapping.va, mapping.size, mapping.name, kind))
    return tuple(regions)


def probe_libmalloc(ctx: DetectContext) -> DetectScore:
    """Score a macOS capture by its allocator-specific VM tags."""
    regions = _regions(ctx)
    if not regions:
        if ctx.platform.os == "macos" and ctx.matching_modules("libsystem_malloc.dylib"):
            return DetectScore(0.7, [Evidence(
                "module", "Apple libsystem_malloc.dylib is mapped; zone layout is unknown", 0.7)])
        return DetectScore(0.0)
    return DetectScore(0.95, [
        Evidence("region", f"{len(regions)} macOS mappings with malloc VM tags", 0.95),
    ])


# Apple libmalloc thresholds.h and magazine_zone.h, 64-bit Small layout.
_SMALL_REGION_SIZE = 8 * 1024 * 1024
_SMALL_QUANTUM = 512
_SMALL_BLOCK_COUNT = 16319
_SMALL_PAYLOAD_OFFSET = _SMALL_REGION_SIZE - _SMALL_BLOCK_COUNT * _SMALL_QUANTUM
_SMALL_TRAILER_SIZE = 40
_SMALL_BYTES_USED_OFFSET = 16
_SMALL_FREE = 0x8000
_SMALL_WORDS = Struct(f"<{_SMALL_BLOCK_COUNT}H")


def _small_blocks(mem: VaMemory, base: int, budget: int) -> tuple[list[HeapChunk], bool] | None:
    """Decode one Small region and report whether the chunk limit stopped output.

    Reject unreadable or inconsistent metadata with ``None``. Count
    marked blocks against the trailer to identify reserved edge spans.
    """
    data = mem.read(base, _SMALL_TRAILER_SIZE + _SMALL_WORDS.size)
    if data is None:
        return None
    words = _SMALL_WORDS.unpack_from(data, _SMALL_TRAILER_SIZE)
    bytes_used = int.from_bytes(data[_SMALL_BYTES_USED_OFFSET:_SMALL_BYTES_USED_OFFSET + 4], "little")
    index = 0
    spans = []
    marked_used = 0
    while index < _SMALL_BLOCK_COUNT:
        word = words[index]
        size = word & ~_SMALL_FREE
        end = index + size
        if size == 0 or end > _SMALL_BLOCK_COUNT:
            return None
        free = bool(word & _SMALL_FREE)
        if free and words[end - 1] != word:
            return None
        if any(words[index + 1:end - int(free and size > 1)]):
            return None
        spans.append((index, size, free))
        if not free:
            marked_used += size * _SMALL_QUANTUM
        index = end

    # The active magazine may reserve both edge spans for future allocations.
    # These are marked in use in the table but excluded from trailer bytes_used.
    edges = {i for i in (0, len(spans) - 1) if not spans[i][2]}
    edge_sets = [set(), *({i} for i in edges)]
    if len(edges) == 2:
        edge_sets.append(edges)
    matches = [
        excluded for excluded in edge_sets
        if marked_used - sum(spans[i][1] * _SMALL_QUANTUM for i in excluded) == bytes_used
    ]
    if len(matches) != 1:
        return None

    chunks = []
    for i, (index, units, free) in enumerate(spans):
        if i in matches[0]:
            continue
        if len(chunks) == budget:
            return chunks, True
        va = base + _SMALL_PAYLOAD_OFFSET + index * _SMALL_QUANTUM
        size = units * _SMALL_QUANTUM
        # Magazine caches can retain a freed block's in-use mark.
        chunks.append(HeapChunk(
            va=va, size=size, header_len=0, user_va=va, user_len=size,
            state=ChunkState.FREE if free else ChunkState.UNKNOWN,
            bin="small", extra={"region_va": base, "quantum_count": units,
                                "metadata_in_use": not free},
            confidence=0.9,
        ))
    return chunks, False


def parse_libmalloc(mem: VaMemory, ctx: DetectContext, options: ParseOptions) -> HeapLayout:
    """Return tagged regions and the Small blocks that the capture supports.

    Report incomplete metadata and chunk limits in the layout diagnostics.
    Blocks with a clear free bit have unknown state because the magazine
    can still hold freed blocks in its cache.
    """
    regions = _regions(ctx, options)
    report = read_blocks(ctx, options)
    if report and report[0]:
        return HeapLayout(
            allocator=AllocatorKind.LIBMALLOC, platform=mem.platform, regions=regions,
            chunks=tuple(report[0]), confidence=0.95, diagnostics=(report[1],),
        )
    chunks: list[HeapChunk] = []
    diagnostics = [report[1]] if report else []
    truncated = False
    if mem.platform.arch in ("arm64", "x86_64") and mem.platform.endianness == "little":
        for region in regions:
            if region.kind != "small":
                continue
            if region.va % _SMALL_REGION_SIZE or region.size % _SMALL_REGION_SIZE:
                diagnostics.append(f"Small mapping at {region.va:#x} has incomplete region geometry.")
                continue
            for base in range(region.va, region.va + region.size, _SMALL_REGION_SIZE):
                decoded = _small_blocks(mem, base, options.max_chunks - len(chunks))
                if decoded is None:
                    diagnostics.append(f"Small metadata at {base:#x} is incomplete or inconsistent.")
                    continue
                blocks, truncated = decoded
                chunks.extend(blocks)
                if truncated:
                    break
            if truncated:
                diagnostics.append(truncation_diagnostic(options.max_chunks))
                break
    if chunks:
        diagnostics.append("Small blocks marked in use may include magazine-cached frees and have unknown state.")
    early_bases: set[int] = set()
    if (not truncated and ctx.platform.os == "macos"
            and ctx.platform.arch == "arm64" and ctx.platform.endianness == "little"):
        for mapping in ctx.regions:
            if not options.selects(mapping):
                continue
            decoded = decode_early_arena(mem, mapping, options.max_chunks - len(chunks))
            if decoded is None:
                continue
            blocks, truncated = decoded
            chunks.extend(blocks)
            early_bases.add(mapping.va)
            regions = tuple(region for region in regions if region.va != mapping.va) + (
                HeapRegion(mapping.va, mapping.size, mapping.name or "Early malloc arena", "early_malloc"),
            )
            diagnostics.append("Decoded Apple early malloc block boundaries and states from captured bitmaps.")
            if truncated:
                diagnostics.append(truncation_diagnostic(options.max_chunks))
                break
    if not truncated:
        xzone_regions, xzone_blocks, truncated = decode_xzones(
            mem, ctx, options, options.max_chunks - len(chunks), early_bases,
        )
        if xzone_regions:
            xzone_starts = {region.va for region in xzone_regions}
            regions = tuple(region for region in regions if region.va not in xzone_starts)
            regions += tuple(xzone_regions)
            chunks.extend(xzone_blocks)
            diagnostics.append(
                "Decoded supported xzone Tiny slabs. Other slab and segment layouts were skipped."
            )
        if truncated:
            diagnostics.append(truncation_diagnostic(options.max_chunks))
    if not chunks:
        if regions:
            diagnostics.append("VM tags identify malloc region classes. Individual block boundaries are unavailable.")
        else:
            diagnostics.append("No macOS malloc VM tags in the selected mappings.")
    return HeapLayout(
        allocator=AllocatorKind.LIBMALLOC,
        platform=mem.platform,
        regions=tuple(sorted(regions, key=lambda region: region.va)),
        chunks=tuple(sorted(chunks, key=lambda chunk: chunk.va)),
        confidence=0.95 if regions else probe_libmalloc(ctx).score,
        diagnostics=tuple(diagnostics),
        coverage={"truncated": truncated},
    )


DESCRIPTOR_OVERRIDES = {AllocatorKind.LIBMALLOC: (probe_libmalloc, parse_libmalloc)}

"""Inspect allocator metadata in a captured process.

Use :func:`.analyze.analyze_heap` to get a layout with allocator evidence
and coverage. Use :mod:`.model` to inspect chunks and byte roles. Parsers
use :mod:`.platform` for mappings and :mod:`.memory` for captured bytes.
Use :mod:`.registry` to register allocator implementations.
"""

from .analyze import (analyze_heap, clear_heap_cache, heap_cache_size,
                      parse_allocator_hint)
from .detect import DetectionResult, detect_allocator
from .memory import VaMemory, strip_tag
from .model import (ARENA_MAIN, ARENA_MMAP, ARENA_THREAD, REGION_MAIN_HEAP,
                    REGION_MMAPPED_CHUNK, REGION_THREAD_HEAP, AllocatorKind,
                    ChunkState, Evidence, FreeList, HeapArena, HeapChunk,
                    HeapLayout, HeapRegion, HeapRole)
from .platform import (ASSUMED_PLATFORM, MappedRegion, TargetPlatform,
                       memory_map_of, module_paths, platform_of)
from .registry import (AllocatorDescriptor, DetectContext, DetectScore,
                       ParseOptions, get_allocator, register_allocator,
                       reduce_ready_kinds, registered_allocators,
                       unregister_allocator)
from .segments import ChunkBudget, HeapSegment, LayoutAssembler

__all__ = [
    "AllocatorKind", "ChunkState", "HeapRole", "HeapChunk", "HeapRegion",
    "FreeList", "Evidence", "HeapLayout", "HeapArena",
    "ARENA_MAIN", "ARENA_THREAD", "ARENA_MMAP",
    "REGION_MAIN_HEAP", "REGION_THREAD_HEAP", "REGION_MMAPPED_CHUNK",
    "HeapSegment", "ChunkBudget", "LayoutAssembler",
    "TargetPlatform", "ASSUMED_PLATFORM", "MappedRegion", "platform_of",
    "memory_map_of", "module_paths",
    "VaMemory", "strip_tag",
    "AllocatorDescriptor", "DetectContext", "DetectScore", "ParseOptions",
    "register_allocator", "unregister_allocator", "registered_allocators",
    "get_allocator", "reduce_ready_kinds",
    "DetectionResult", "detect_allocator",
    "analyze_heap", "clear_heap_cache", "heap_cache_size",
    "parse_allocator_hint",
]

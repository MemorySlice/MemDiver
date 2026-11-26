import type { HeapAllocatorKind, HeapChunk } from "@/api/types";
import { selectHeapDump, useHeapStore } from "@/stores/heap-store";

/** Prefer the parsed layout name and fall back to the detector result. */
export function useHeapAllocator(dumpPath: string) {
  return useHeapStore((state) => {
    const entry = selectHeapDump(dumpPath)(state);
    return entry.summary?.allocator ?? entry.detection?.best;
  });
}

/** Return the translation key for this allocator's unit of allocation. */
export function heapUnit(allocator?: HeapAllocatorKind | null, chunk?: HeapChunk | null): string {
  if (allocator === "cpython" && chunk) {
    const backing = chunk.extra.allocator;
    if (backing === "ptmalloc2" || backing === "dlmalloc" || backing === "scudo" ||
        backing === "mallocng" || backing === "jemalloc" || backing === "generic") {
      return heapUnit(backing, chunk);
    }
  }
  switch (allocator) {
    case "ptmalloc2":
    case "dlmalloc":
    case "scudo":
      return "chunk";
    case "libmalloc":
      return "block";
    case "mallocng":
      return "slot";
    case "jemalloc":
      return "inferredSlot";
    case "golang":
      return chunk?.extra.span_kind === "large" ? "largeObject" : "objectSlot";
    case "cpython":
    case "nt_heap":
    case "segment_heap":
      if (!chunk) return "allocation";
      if (chunk.extra.meta) return "metadata";
      if (chunk.extra.component === "lfh") return "lfhBlock";
      if (chunk.extra.component === "vs") return "vsBlock";
      return "block";
    case "generic":
      return "candidate";
    default:
      return "allocation";
  }
}

/** Return the translation key for a size class or an allocator bin. */
export function heapClassLabel(allocator?: HeapAllocatorKind | null): string {
  if (allocator === "scudo" || allocator === "mallocng" || allocator === "golang") {
    return "vocabulary.sizeClass";
  }
  return "inspector.bin";
}

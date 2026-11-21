/**
 * Which allocator-specific header fields the chunk inspector lists first, and
 * how ptmalloc's packed size-word flags (and NT heap entry flags) decode. Every remaining `extra` key
 * still shows (the generic fallback), after these.
 */

import type { HeapAllocatorKind, HeapChunk } from "@/api/types";

const PREFERRED_FIELDS: Readonly<Partial<Record<HeapAllocatorKind, readonly string[]>>> = {
  ptmalloc2: ["prev_size", "fd", "bk", "fd_nextsize", "bk_nextsize", "next", "key", "struct"],
  dlmalloc: ["prev_size", "fd", "bk", "fd_nextsize", "bk_nextsize"],
  scudo: ["class_id", "state", "origin", "size_or_unused", "offset", "checksum"],
  mallocng: ["slot_idx", "sizeclass", "meta_va", "group_va", "header_ok"],
  jemalloc: ["stride_score"],
  golang: [
    "span_start", "spanclass", "noscan", "index", "alloc_state", "span_kind", "span_source", "mspan_va",
  ],
  cpython: [
    "allocator", "type", "object_va", "object_offset", "object_size", "bytes_len", "refcnt",
    "residue", "pool_va", "szidx", "index",
  ],
  segment_heap: [
    "allocator", "component", "block_size", "unused_bytes", "residue", "heap_role", "heap_va",
    "subsegment_va", "index", "page_offset_ok", "range_flags", "opaque", "unverified", "meta",
  ],
  nt_heap: [
    "allocator", "component", "block_size", "unused_bytes_raw", "residue", "heap_va", "segment_va",
    "entry_va", "segment_offset", "subsegment_va", "user_blocks_va", "index", "meta",
  ],
};

/** Windows heaps whose layouts mix both kinds; a chunk's `extra.allocator` names its own. */
const WINDOWS_HEAP_KINDS: ReadonlySet<HeapAllocatorKind> = new Set(["segment_heap", "nt_heap"]);

/** `extra.component` values of the Windows heaps (segheap / ntheap chunk builders). */
const WINDOWS_HEAP_COMPONENTS: ReadonlySet<string> = new Set(["lfh", "vs", "backend", "large", "meta"]);

/** `_HEAP_ENTRY.Flags` bits of an NT heap entry. */
const NT_HEAP_FLAG_BITS: ReadonlyArray<readonly [number, string]> = [
  [0x01, "BUSY"],
  [0x02, "EXTRA_PRESENT"],
  [0x04, "FILL_PATTERN"],
  [0x08, "VIRTUAL_ALLOC"],
  [0x10, "LAST_ENTRY"],
];

/** ptmalloc/dlmalloc low size-word bits. */
const PTMALLOC_FLAG_BITS: ReadonlyArray<readonly [number, string]> = [
  [1, "PREV_INUSE"],
  [2, "IS_MMAPPED"],
  [4, "NON_MAIN_ARENA"],
];

/**
 * The allocator that owns *chunk*: inside a Windows heap layout the chunk's own
 * `extra.allocator` tag (a segment-heap layout also lists NT heap chunks, and
 * vice versa); otherwise the layout's allocator.
 */
export function chunkAllocator(
  allocator: HeapAllocatorKind | null | undefined,
  chunk: HeapChunk,
): HeapAllocatorKind | null | undefined {
  const tag = chunk.extra?.allocator;
  return isWindowsHeapKind(allocator) && isWindowsHeapKind(tag) ? tag : allocator;
}

function isWindowsHeapKind(value: unknown): value is HeapAllocatorKind {
  return typeof value === "string" && WINDOWS_HEAP_KINDS.has(value as HeapAllocatorKind);
}

/**
 * The i18n key that names an `extra` VALUE (a Windows chunk's allocator tag or
 * heap component), or null when the raw value is shown as is.
 */
export function extraValueLabelKey(
  owner: HeapAllocatorKind | null | undefined,
  key: string,
  value: unknown,
): string | null {
  if (!isWindowsHeapKind(owner)) return null;
  if (key === "allocator" && isWindowsHeapKind(value)) return `allocators.${value}`;
  if (key === "component" && typeof value === "string" && WINDOWS_HEAP_COMPONENTS.has(value)) {
    return `inspector.windowsComponents.${value}`;
  }
  return null;
}

/** i18n keys for an `extra` field's label: the allocator's own wording, then the shared one. */
export function fieldLabelKeys(allocator: HeapAllocatorKind | null | undefined, key: string): string[] {
  const shared = `inspector.fieldLabels.${key}`;
  return allocator ? [`inspector.allocatorFieldLabels.${allocator}.${key}`, shared] : [shared];
}

/** `extra` as ordered `[key, value]` pairs: the allocator's header fields first. */
export function orderedExtraFields(
  allocator: HeapAllocatorKind | null | undefined,
  chunk: HeapChunk,
): Array<[string, unknown]> {
  const extra = chunk.extra ?? {};
  const owner = chunkAllocator(allocator, chunk);
  const preferred = (owner && PREFERRED_FIELDS[owner]) || [];
  const head = preferred.filter((k) => k in extra).map((k): [string, unknown] => [k, extra[k]]);
  const rest = Object.keys(extra)
    .filter((k) => !preferred.includes(k))
    .sort()
    .map((k): [string, unknown] => [k, extra[k]]);
  return [...head, ...rest];
}

/** Integer ptmalloc / NT heap entry flags as their names; other shapes pass through untouched. */
export function decodeChunkFlags(
  allocator: HeapAllocatorKind | null | undefined,
  flags: HeapChunk["flags"],
): unknown {
  const bits = flagBitsOf(allocator);
  if (typeof flags !== "number" || bits === null) return flags;
  const names = bits.filter(([bit]) => flags & bit).map(([, name]) => name);
  return names.length > 0 ? names : flags;
}

function flagBitsOf(allocator: HeapAllocatorKind | null | undefined): ReadonlyArray<readonly [number, string]> | null {
  if (allocator === "ptmalloc2" || allocator === "dlmalloc") return PTMALLOC_FLAG_BITS;
  return allocator === "nt_heap" ? NT_HEAP_FLAG_BITS : null;
}

/**
 * Read allocator evidence, summaries, chunks, free lists, and byte roles.
 *
 * The types in `./types` define the response contract. Keep the
 * allocator, state, and role names consistent with the backend vocabulary.
 * For encrypted MSL files, use the shared inspection key parameters.
 */

import { appendKey, request } from "./client";
import type {
  HeapAllocatorChoice,
  HeapChunkAtResponse,
  HeapChunkState,
  HeapChunksResponse,
  HeapDetectResponse,
  HeapFreeListsResponse,
  HeapRoleName,
  HeapRolesResponse,
  HeapSummaryResponse,
  KeyMaterial,
} from "./types";
import type { DumpViewMode } from "./client";

export const HEAP_ALLOCATORS = [
  "ptmalloc2",
  "dlmalloc",
  "scudo",
  "mallocng",
  "jemalloc",
  "golang",
  "cpython",
  "segment_heap",
  "nt_heap",
  "libmalloc",
  "generic",
  "unknown",
] as const;

export const HEAP_CHUNK_STATES = [
  "in_use",
  "free",
  "cached",
  "quarantined",
  "unknown",
] as const satisfies readonly HeapChunkState[];

export const HEAP_ROLES = [
  "chunk_header",
  "user_data",
  "free_link",
  "free_data",
  "allocator_meta",
  "top",
  "slack",
] as const satisfies readonly HeapRoleName[];

/** Let the server detect the allocator by default. */
export const DEFAULT_HEAP_ALLOCATOR: HeapAllocatorChoice = "auto";

/** Omit a chunk filter to apply no restriction for that field. */
export interface HeapChunkFilters {
  state?: HeapChunkState | null;
  minSize?: number | null;
  maxSize?: number | null;
  vaStart?: number | null;
  vaEnd?: number | null;
  /** Restrict to chunks overlapping `[offset, offset + length)` in `view`. */
  offset?: number | null;
  length?: number | null;
}

/** Common inputs of every heap request. */
export interface HeapRequestBase {
  dumpPath: string;
  allocator?: HeapAllocatorChoice;
  key?: KeyMaterial;
}

function baseQuery({ dumpPath, allocator, key }: HeapRequestBase): URLSearchParams {
  const qs = new URLSearchParams({ dump_path: dumpPath });
  if (allocator && allocator !== DEFAULT_HEAP_ALLOCATOR) qs.set("allocator", allocator);
  appendKey(qs, key);
  return qs;
}

/** Add a query parameter unless the value is null, undefined, or empty. */
function setIfPresent(qs: URLSearchParams, name: string, value: unknown): void {
  if (value === null || value === undefined || value === "") return;
  qs.set(name, String(value));
}

export const fetchHeapDetect = (base: HeapRequestBase) =>
  request<HeapDetectResponse>(`/api/heap/detect?${baseQuery(base).toString()}`);

export const fetchHeapSummary = (base: HeapRequestBase) =>
  request<HeapSummaryResponse>(`/api/heap/summary?${baseQuery(base).toString()}`);

export interface HeapChunksQuery extends HeapRequestBase {
  filters?: HeapChunkFilters;
  view?: DumpViewMode;
  page?: number;
  pageSize?: number;
}

/** Return one page of chunks that match the filters. */
export function fetchHeapChunks(query: HeapChunksQuery): Promise<HeapChunksResponse> {
  const qs = baseQuery(query);
  const f = query.filters ?? {};
  setIfPresent(qs, "state", f.state);
  setIfPresent(qs, "min_size", f.minSize);
  setIfPresent(qs, "max_size", f.maxSize);
  setIfPresent(qs, "va_start", f.vaStart);
  setIfPresent(qs, "va_end", f.vaEnd);
  setIfPresent(qs, "offset", f.offset);
  setIfPresent(qs, "length", f.length);
  setIfPresent(qs, "view", query.view);
  setIfPresent(qs, "page", query.page);
  setIfPresent(qs, "page_size", query.pageSize);
  return request<HeapChunksResponse>(`/api/heap/chunks?${qs.toString()}`);
}

/** Address one byte with `va` or with an `offset` in the selected `view`. */
export interface HeapChunkAtQuery extends HeapRequestBase {
  va?: number;
  offset?: number;
  view?: DumpViewMode;
}

/** Find the heap chunk that contains the requested byte. */
export function fetchHeapChunkAt(query: HeapChunkAtQuery): Promise<HeapChunkAtResponse> {
  const qs = baseQuery(query);
  setIfPresent(qs, "va", query.va);
  setIfPresent(qs, "offset", query.offset);
  setIfPresent(qs, "view", query.view);
  return request<HeapChunkAtResponse>(`/api/heap/chunk-at?${qs.toString()}`);
}

export interface HeapFreeListsQuery extends HeapRequestBase {
  kind?: string;
}

export function fetchHeapFreeLists(query: HeapFreeListsQuery): Promise<HeapFreeListsResponse> {
  const qs = baseQuery(query);
  setIfPresent(qs, "kind", query.kind);
  return request<HeapFreeListsResponse>(`/api/heap/free-lists?${qs.toString()}`);
}

export interface HeapRolesQuery extends HeapRequestBase {
  view: DumpViewMode;
  offset: number;
  length: number;
}

/** Return byte-role spans in the requested view window. */
export function fetchHeapRoles(query: HeapRolesQuery): Promise<HeapRolesResponse> {
  const qs = baseQuery(query);
  qs.set("view", query.view);
  qs.set("offset", String(query.offset));
  qs.set("length", String(query.length));
  return request<HeapRolesResponse>(`/api/heap/roles?${qs.toString()}`);
}

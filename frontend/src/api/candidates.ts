/**
 * Rank candidate regions from a set of memory dumps.
 *
 * This exploratory endpoint uses differential analysis without an oracle
 * or packet capture. It returns candidates for later verification. The
 * request schema is `AnalysisCandidatesRequest` in the Web API.
 */

import { request } from "./client";
import type { Diagnostic } from "./diagnostics";
import type { CandidateHeapAnnotation, HeapAllocatorChoice, HeapPolicy } from "./types";
import { withSessionRegionFilter } from "@/stores/region-selection-store";

// ---- byte classes (core/variance.py ByteClass) ----

export const BYTE_CLASSES = [
  "invariant",
  "structural",
  "pointer",
  "key_candidate",
] as const;

export type ByteClassName = (typeof BYTE_CLASSES)[number];

/**
 * Select the three non-invariant classes by default.
 *
 * A known 48-byte TLS 1.2 key spanned all three classes in the
 * comparison corpus. The key-candidate-only query returned fragments.
 * The union preserved the complete 48-byte region.
 */
export const NON_INVARIANT_CLASSES: readonly ByteClassName[] = [
  "structural",
  "pointer",
  "key_candidate",
];

export const DEFAULT_CANDIDATE_CLASSES: readonly ByteClassName[] =
  NON_INVARIANT_CLASSES;

// ---- alignment provenance (engine/consensus.py AlignmentReport) ----

export type AlignmentMethod =
  | "module_offset"
  | "module_relative"
  | "virtual_address"
  | "file_offset";

/**
 * Report whether a candidate offset can be used directly in a dump view.
 * A file-offset comparison uses source offsets. Other methods can return
 * positions in the aligned slab and require a separate location lookup.
 */
export function offsetsAreDumpOffsets(report: AlignmentReport): boolean {
  return report.method === "file_offset";
}

export interface AlignmentReport {
  method: AlignmentMethod;
  bytes_compared: number;
  bytes_discarded: number;
  sizes_differed: boolean;
  n_sources: number;
  /** Non-empty exactly when the comparison is questionable. */
  warnings: string[];
  /** Structured counterpart of `warnings`; absent on older servers. */
  diagnostics?: Diagnostic[];
}

// ---- regions (engine/candidate_pipeline.py CandidateRegion) ----

/** The four normalized sub-scores behind `CandidateRegion.score`. */
export interface CandidateScoreComponents {
  byte_class: number;
  variance: number;
  entropy: number;
  length: number;
  /** Additive heap adjustment; present only under `heap_policy: "mask"`. */
  heap?: number;
}

export interface CandidateRegion {
  offset: number;
  length: number;
  /** 1-based position in the score ranking, stamped whatever `order` ran. */
  rank: number;
  score: number;
  score_components: CandidateScoreComponents;
  /**
   * Per-ByteClass byte counts inside the region. EMPTY in the entropy-only
   * fallback (N below the variance floor), where the backend declined to
   * classify rather than classify against untrustworthy variance.
   */
  class_counts: Partial<Record<ByteClassName, number>>;
  mean_variance: number;
  /** Mean of fixed-width sliding entropy windows overlapping the region. */
  mean_entropy: number;
  /** Shannon entropy of the region's OWN bytes, bits/byte. */
  region_entropy: number;
  /**
   * Heap context (chunk, roles, residual flag). Present only when the
   * consensus carried a heap annotation and `heap_policy` was not `"off"`.
   */
  heap?: CandidateHeapAnnotation;
}

/** Reduction funnel counts (engine/candidate_pipeline.py StageCounts). */
export interface CandidateStages {
  total_bytes: number;
  variance: number;
  byte_class: number;
  aligned: number;
  high_entropy: number;
  /** Variance survivors removed as allocator metadata (`heap_policy: "mask"` only). */
  heap_masked?: number;
}

/** Structured note qualifying a result (core.service_result.Diagnostic). */
export interface CandidateDiagnostic {
  code: string;
  message: string;
  severity: string;
  details?: Record<string, unknown>;
}

// ---- request / response ----

export type CandidateOrder = "rank" | "offset";

export interface AnalysisCandidatesRequest {
  dump_paths: string[];
  classes?: ByteClassName[] | null;
  /**
   * Override the variance floor.
   *
   * The request builder leaves this field unset. The server uses a floor
   * of 0 with an explicit class filter and, without one, a floor derived
   * from the dump count N (``default_floor_for_n``: N<=5 -> 0, 10 -> 500,
   * 20 -> 1500, 30/40 -> 2000, >=50 -> 2500, interpolated in between).
   */
  min_variance?: number | null;
  min_region?: number;
  max_region?: number;
  alignment?: number;
  block_size?: number;
  density_threshold?: number;
  entropy_window?: number;
  entropy_threshold?: number;
  order?: CandidateOrder;
  max_returned?: number;
  normalize?: boolean;
  project_id?: string;
  /** Heap annotation of the consensus; backend default `"auto"`. */
  allocator?: HeapAllocatorChoice | "off";
  /** What the reduction does with heap roles; backend default `"annotate"`. */
  heap_policy?: HeapPolicy;
  /** Re-send past the server memory guard (see `@/api/memory-budget`). */
  force_memory?: boolean;
}

export interface AnalysisCandidatesResponse {
  num_dumps: number;
  size: number;
  class_counts: Partial<Record<ByteClassName, number>>;
  alignment: AlignmentReport;
  /** The RESOLVED thresholds the reduction actually ran with. */
  thresholds: Record<string, unknown> & {
    /** The heap policy the reduction ran under; absent before heap support. */
    heap_policy?: HeapPolicy;
  };
  stages: CandidateStages;
  fallback_entropy_only: boolean;
  /** True total, regardless of how many rows came back inline. */
  num_regions: number;
  regions: CandidateRegion[];
  regions_returned: number;
  regions_truncated: boolean;
  max_returned: number;
  order: string;
  consensus_id: string | null;
  persisted: boolean;
  candidates_persisted?: number;
  /** Hoisted `alignment.warnings` — the banner reads this. */
  warnings: string[];
  diagnostics: CandidateDiagnostic[];
}

// ---- filter state -> request ----

/** Candidate filter values from the Consensus tab. */
export interface CandidateFilterState {
  classes: ByteClassName[];
  /** Shortest region to keep, in bytes. */
  minRegion: number;
  /** Longest region to keep; 0 means "no upper bound" (backend contract). */
  maxRegion: number;
  /** Bits/byte a sliding window must reach. */
  entropyThreshold: number;
  /** Byte-alignment a candidate's start must satisfy. */
  alignment: number;
  /**
   * What the reduction does with heap roles. Optional so a filter state built
   * before heap policies existed still type-checks; `undefined` sends nothing
   * and the backend applies its `"annotate"` default.
   */
  heapPolicy?: HeapPolicy;
}

/** Defaults mirroring `AnalysisCandidatesRequest`, with the class rule above. */
export const DEFAULT_CANDIDATE_FILTERS: CandidateFilterState = {
  classes: [...DEFAULT_CANDIDATE_CLASSES],
  minRegion: 16,
  maxRegion: 0,
  entropyThreshold: 4.5,
  alignment: 8,
};

/** Rows returned inline; matches DEFAULT_MAX_RETURNED_REGIONS server-side. */
export const DEFAULT_MAX_RETURNED_REGIONS = 200;

/**
 * Compose the filter state into a request body.
 *
 * `min_variance` is never set: see the field comment above. Everything else is
 * sent explicitly so the body reads as the query that actually ran.
 */
export function buildCandidatesRequest(
  dumpPaths: string[],
  filters: CandidateFilterState,
  opts: { normalize?: boolean; maxReturned?: number; order?: CandidateOrder } = {},
): AnalysisCandidatesRequest {
  return {
    dump_paths: [...dumpPaths],
    classes: filters.classes.length > 0 ? [...filters.classes] : null,
    min_region: filters.minRegion,
    max_region: filters.maxRegion,
    entropy_threshold: filters.entropyThreshold,
    alignment: filters.alignment,
    order: opts.order ?? "rank",
    max_returned: opts.maxReturned ?? DEFAULT_MAX_RETURNED_REGIONS,
    normalize: opts.normalize ?? false,
    // Omitted unless chosen, so an untouched form posts the body it always did.
    ...(filters.heapPolicy ? { heap_policy: filters.heapPolicy } : {}),
  };
}

/**
 * Return the class with the most bytes in the region.
 *
 * Break ties using the higher variance class. Return `null` if no
 * class has a positive byte count.
 */
export function dominantClass(
  counts: Partial<Record<ByteClassName, number>>,
): ByteClassName | null {
  let best: ByteClassName | null = null;
  let bestCount = 0;
  for (const name of BYTE_CLASSES) {
    const count = counts[name] ?? 0;
    if (count > 0 && count >= bestCount) {
      best = name;
      bestCount = count;
    }
  }
  return best;
}

/** Whether any row carries heap context, i.e. whether the heap columns show. */
export function regionsHaveHeap(regions: readonly CandidateRegion[]): boolean {
  return regions.some((region) => region.heap !== undefined);
}

export const analyzeCandidates = (body: AnalysisCandidatesRequest) =>
  request<AnalysisCandidatesResponse>("/api/analysis/candidates", {
    method: "POST",
    // Session region filter (wizard Regions step), unless the body sets one.
    body: JSON.stringify(withSessionRegionFilter(body)),
  });

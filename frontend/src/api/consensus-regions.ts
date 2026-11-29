/**
 * Page through consensus regions and resolve their locations in a dump view.
 *
 * Pass `anchor_offset` to the hex viewer without conversion. A value of
 * `-1` means the service could not resolve the coordinate. A locked anchor
 * can still return region rows. Use `anchor.jumpable` to control navigation.
 *
 * The region's `length` counts bytes in the aligned slab. A range can cross
 * several source mappings. Use `anchorSpan(region)` for the displayed extent
 * and `anchor_contiguous` to check whether it contains gaps.
 *
 * A null class filter selects the structural, pointer, and key-candidate
 * bands together. These are variance bands. A 48-byte TLS key planted in
 * a three-dump comparison contained 27 key-candidate, 18 pointer, and 3
 * structural bytes (the real secret of the eight-dump OpenSSL run
 * openssl_run_12_1 measures 22 + 18 + 8). Restricting the query to key-candidate bytes with a
 * minimum length of 8 returned no matching regions.
 */

import { request } from "./client";
import type {
  AlignedWindowAlignment,
  AlignedWindowKey,
  AlignedWindowView,
} from "./aligned-window";
import type { ByteClassName } from "./candidates";

/** The anchor's navigable dump view, shared with the hex viewer. */
export type RegionAnchorView = AlignedWindowView;

/** What coordinate the CONSENSUS itself was built in (`_coordinate_of`). */
export type RegionCoordinate = "aligned" | "flat" | "raw_file";

/** The union alias that names "every non-invariant class" on the wire. */
export const NON_INVARIANT_UNION = "non_invariant" as const;

/** A class filter entry: a class name, or the union alias. */
export type RegionClassSpec = ByteClassName | typeof NON_INVARIANT_UNION;

/**
 * Select the order of the returned page.
 *
 * For offset order, the cursor is a slab offset. For either length
 * order it is a rank index. Pass the returned cursor back unchanged.
 */
export type RegionSort = "offset" | "length_desc" | "length_asc";

/** Server default (`api.models.ConsensusRegionsRequest.sort`). */
export const DEFAULT_REGION_SORT: RegionSort = "offset";

/** Server default (`api.models.ConsensusRegionsRequest.min_length`). */
export const DEFAULT_REGION_MIN_LENGTH = 8;

/** Server default page size (`app.tools_consensus.DEFAULT_REGIONS_PER_PAGE`). */
export const DEFAULT_REGIONS_PER_PAGE = 200;

/** Hard server cap (`app.tools_consensus.MAX_REGIONS_PER_PAGE`); 501 is a 422. */
export const MAX_REGIONS_PER_PAGE = 500;

/**
 * Interpret `-1` according to the field.
 *
 * For `after`, it requests the first page. For `next_after`, it marks the
 * end of the list. For an anchor coordinate, it indicates an unresolved
 * location. For subsequent pages, pass `next_after` back unchanged.
 */
export const NO_HONEST_ANSWER = -1;

/** `after` for the FIRST page. Alias of {@link NO_HONEST_ANSWER}, for reading. */
export const REGION_CURSOR_START = NO_HONEST_ANSWER;

export interface ConsensusRegionsRequest {
  /**
   * Exactly one of `consensus_id` / `dump_paths`.
   *
   * Enforced at the boundary with a 400, for the reason the aligned-window
   * route gives: "which correspondence are these regions in" has to have
   * exactly one answer. Use {@link buildConsensusRegionsRequest} and the
   * either/or becomes unrepresentable rather than merely documented.
   */
  consensus_id?: string;
  /** The no-consensus fallback: build over these dumps ad hoc. */
  dump_paths?: string[];
  /**
   * `null` / omitted = the NON-INVARIANT UNION. See the module doc: a
   * `["key_candidate"]` query returns total 0 for a real, planted secret.
   */
  classes?: RegionClassSpec[] | null;
  /** Shortest region to report, in SLAB bytes. Server default 8. */
  min_length?: number;
  /** Longest region to report; `0` is unbounded (backend contract). */
  max_length?: number;
  /** Page order. Server default `"offset"`; see {@link RegionSort}. */
  sort?: RegionSort;
  /**
   * Exclusive cursor — the previous page's `next_after` verbatim. `-1` starts.
   *
   * OPAQUE. Its unit follows {@link ConsensusRegionsRequest.sort}: a slab
   * offset under `"offset"`, a rank index into the sorted list under
   * `"length_desc"` / `"length_asc"`. A client hands it back and compares it to
   * `-1`; it never adds to it, and never shows it as an offset.
   */
  after?: number;
  /** Rows per page. `1..500`; outside that the route answers 422, not a clamp. */
  limit?: number;
  /** The dump whose coordinate the jump offsets are expressed in. */
  anchor_path?: string;
  /** That dump's navigable view. Server default `"va"`. */
  anchor_view?: RegionAnchorView;
  /**
   * `false` skips OPENING the anchor entirely: no offsets, `jumpable: false`.
   * The cheap path for a caller that only wants `total` and `counts`.
   */
  include_anchor_offsets?: boolean;
  normalize?: boolean;
  /**
   * Supply key material for the captures the request opens.
   *
   * Resolving packed offsets for an encrypted anchor requires its key.
   * The endpoint accepts key material in the POST body.
   */
  keys?: AlignedWindowKey[];
  /** Re-send past the server memory guard (see `@/api/memory-budget`). */
  force_memory?: boolean;
  /** Allow dumps from different experiment cohorts (else refused: `cohort.mixed`). */
  mixed_ok?: boolean;
}

/** Which dump the page's jump offsets are expressed in, and whether they exist. */
export interface ConsensusRegionsAnchor {
  /** `null` when the request named no anchor. */
  dump_path: string | null;
  /** Index within the build; `-1` when there is no anchor. */
  dump_index: number;
  /** The requested view, echoed. */
  view: RegionAnchorView;
  /**
   * If false, every row has an unresolved anchor offset. A locked
   * anchor can still return the consensus regions.
   */
  jumpable: boolean;
}

/** One region, with the coordinates a viewer can actually be scrolled to. */
export interface ClassRegion {
  /** Inclusive start in SLAB space — the pagination cursor's coordinate. */
  slab_start: number;
  /** Exclusive end in SLAB space. */
  slab_end: number;
  /**
   * Length in the aligned slab. Use {@link anchorSpan} to measure the
   * jump target in the anchor view.
   */
  length: number;
  /** The region's own class label — never inferred from `mean_variance`. */
  classification: ByteClassName;
  mean_variance: number;
  /**
   * Per-class byte counts INSIDE this region. `{}` for a single-class query,
   * where it would be a tautology (`length` already says it).
   *
   * For a union it is the fact that makes the union defensible: it shows that a
   * 48-byte row really is (e.g.) 27 key_candidate + 18 pointer + 3 structural
   * (a secret planted in three dumps) and not
   * a pointer run that drifted in.
   */
  class_counts: Partial<Record<ByteClassName, number>>;
  /** The anchor's virtual address of the FIRST byte. `-1` = no honest answer. */
  anchor_va: number;
  /**
   * Pass this number directly to `hex-store.scrollToOffset`.
   * A value of `-1` means the offset is unresolved.
   */
  anchor_offset: number;
  /**
   * Exclusive end in the anchor view, resolved from the last byte.
   * A value of `-1` means the offset is unresolved.
   */
  anchor_offset_end: number;
  /**
   * Indicate whether the anchor extent exactly covers the slab region.
   *
   * When false, the enclosing anchor extent can include gaps. Display
   * the extent as approximate.
   */
  anchor_contiguous: boolean;
}

export interface ConsensusRegionsResponse {
  /** `null` on the `dump_paths` branch: no session was registered to name. */
  consensus_id: string | null;
  coordinate: RegionCoordinate;
  alignment: AlignedWindowAlignment;
  anchor: ConsensusRegionsAnchor;
  /** The RESOLVED class list the page was computed over, always explicit. */
  classes: ByteClassName[];
  /** `true` when `classes` holds more than one — i.e. this page is a union. */
  union: boolean;
  min_length: number;
  max_length: number;
  /** The order this page was computed in, echoed. See {@link RegionSort}. */
  sort: RegionSort;
  /** The cursor this page was asked for, echoed. `-1` = this was page one. */
  after: number;
  /**
   * Return the cursor for the next page, or `-1` at the end.
   *
   * Pass this value back unchanged as `after`. Its unit follows the
   * sort order.
   */
  next_after: number;
  /** Size of the WHOLE result set, not of this page. Stated against `returned`. */
  total: number;
  returned: number;
  truncated: boolean;
  /**
   * The WHOLE-BUILD class histogram, shipped with every page so the chip counts
   * beside the list ("key_candidate 1.2M") cost no second round trip.
   */
  counts: Partial<Record<ByteClassName, number>>;
  regions: ClassRegion[];
}

/** Use a saved consensus ID or a list of dump paths. */
export type ConsensusRegionsSource =
  | { consensusId: string }
  | { dumpPaths: readonly string[] };

/** Filters, pagination and anchor options for a region query. */
export interface ConsensusRegionsQuery {
  /** `null` (or omitted) = the non-invariant union. See the module doc. */
  classes?: RegionClassSpec[] | null;
  minLength?: number;
  maxLength?: number;
  sort?: RegionSort;
  after?: number;
  limit?: number;
  anchorPath?: string | null;
  anchorView?: RegionAnchorView;
  includeAnchorOffsets?: boolean;
  normalize?: boolean;
  keys?: AlignedWindowKey[];
}

/**
 * Build the request with explicit query defaults. Both an omitted class
 * filter and `null` request the union of non-invariant classes. Include
 * the anchor path and key fields when the caller supplies them.
 */
export function buildConsensusRegionsRequest(
  source: ConsensusRegionsSource,
  query: ConsensusRegionsQuery = {},
): ConsensusRegionsRequest {
  const body: ConsensusRegionsRequest = {
    ...("consensusId" in source
      ? { consensus_id: source.consensusId }
      : { dump_paths: [...source.dumpPaths] }),
    classes: query.classes ?? null,
    min_length: query.minLength ?? DEFAULT_REGION_MIN_LENGTH,
    max_length: query.maxLength ?? 0,
    sort: query.sort ?? DEFAULT_REGION_SORT,
    after: query.after ?? REGION_CURSOR_START,
    limit: query.limit ?? DEFAULT_REGIONS_PER_PAGE,
    anchor_view: query.anchorView ?? "va",
    include_anchor_offsets: query.includeAnchorOffsets ?? true,
    normalize: query.normalize ?? false,
  };
  // `anchor_path` is omitted rather than sent as null: its ABSENCE is what
  // tells the producer not to open any container at all, and Pydantic's
  // `str | None` accepts both spellings, so the cheaper one wins.
  if (query.anchorPath) body.anchor_path = query.anchorPath;
  if (query.keys && query.keys.length > 0) body.keys = query.keys;
  return body;
}

/** Return true if the response cursor permits another page. */
export function hasNextPage(response: ConsensusRegionsResponse): boolean {
  return response.next_after !== NO_HONEST_ANSWER;
}

/** Return whether the row has a nonnegative navigation offset. */
export function isJumpable(region: Pick<ClassRegion, "anchor_offset">): boolean {
  return region.anchor_offset >= 0;
}

/**
 * Return the region's extent in the anchor view, or `-1` if either end
 * is unresolved. Use this extent to highlight the jump target across
 * mapping boundaries.
 */
export function anchorSpan(
  region: Pick<ClassRegion, "anchor_offset" | "anchor_offset_end">,
): number {
  if (region.anchor_offset < 0 || region.anchor_offset_end < 0) {
    return NO_HONEST_ANSWER;
  }
  return region.anchor_offset_end - region.anchor_offset;
}

/**
 * Fetch one page of regions. Errors surface as `ApiError` from `./client`, the
 * same as every other typed client in this directory.
 */
export function fetchConsensusRegions(
  req: ConsensusRegionsRequest,
): Promise<ConsensusRegionsResponse> {
  return request<ConsensusRegionsResponse>("/api/analysis/consensus/regions", {
    method: "POST",
    body: JSON.stringify(req),
  });
}

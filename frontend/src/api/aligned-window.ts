/**
 * Read corresponding bytes from the selected captures in one aligned window.
 *
 * Each dump's byte index refers to the same position in the requested window.
 * Index the arrays directly. Use segment virtual addresses and file offsets
 * as source coordinates for display.
 *
 * Check `bytes_valid` before interpreting a byte. Absent positions are
 * zero-filled, so the value alone cannot distinguish a gap from a captured
 * zero.
 */

import { request } from "./client";
import type { Diagnostic } from "./diagnostics";
import type { HeapRoleCode, HeapRoleNameLegend, HeapWindowStatus, PageState } from "./types";
import { useDumpStore } from "@/stores/dump-store";

/** Which coordinate space the caller is navigating in. */
export type AlignedWindowView = "raw" | "vas" | "va";

/**
 * Report the coordinate of the anchor. Responses can use `slab` for the
 * consensus coordinate as well as `raw`, `vas`, and `va` for dump views.
 */
export type AlignedWindowAnchorView = AlignedWindowView | "slab";

/** Per-dump key material, mirroring the `KeyMaterial` query fields elsewhere. */
export interface AlignedWindowKey {
  dump_path: string;
  passphrase?: string;
  key_hex?: string;
  kem_key_hex?: string;
}

/**
 * Collect saved key material for the supplied paths.
 *
 * Include each path once and omit paths without stored key material.
 * The saved-consensus request uses only the anchor key. A request
 * with dump paths can need keys for several dumps.
 */
export function keysForPaths(paths: readonly string[]): AlignedWindowKey[] {
  const lookup = useDumpStore.getState().getKeyMaterialByPath;
  const keys: AlignedWindowKey[] = [];
  for (const dump_path of new Set(paths)) {
    const material = lookup(dump_path);
    if (!material) continue;
    if (!material.passphrase && !material.key_hex && !material.kem_key_hex) continue;
    keys.push({
      dump_path,
      ...(material.passphrase ? { passphrase: material.passphrase } : {}),
      ...(material.key_hex ? { key_hex: material.key_hex } : {}),
      ...(material.kem_key_hex ? { kem_key_hex: material.kem_key_hex } : {}),
    });
  }
  return keys;
}

export interface AlignedWindowRequest {
  /** Exactly one of `consensus_id` / `dump_paths`. */
  consensus_id?: string;
  /** The no-consensus fallback: align these dumps ad hoc. */
  dump_paths?: string[];
  anchor: "dump" | "slab";
  /** Required when `anchor === "dump"`. */
  anchor_path?: string;
  /** The anchor's OWN navigable offset. */
  offset?: number;
  /** The anchor's coordinate. */
  view?: AlignedWindowView;
  /** Required when `anchor === "slab"`. */
  slab_offset?: number;
  length?: number;
  /** Subset of the build; default = the whole build. */
  dumps?: string[];
  include_bytes?: boolean;
  keys?: AlignedWindowKey[];
  /** Re-send past the server memory guard (see `@/api/memory-budget`). */
  force_memory?: boolean;
  /** Allow dumps from different experiment cohorts (else refused: `cohort.mixed`). */
  mixed_ok?: boolean;
}

export interface AlignedWindowAlignment {
  method: "module_offset" | "module_relative" | "virtual_address" | "file_offset";
  bytes_compared: number;
  bytes_discarded: number;
  sizes_differed: boolean;
  n_sources: number;
  warnings: string[];
  /** Structured counterpart of `warnings`; absent on older servers. */
  diagnostics?: Diagnostic[];
}

export interface AlignedWindowAnchor {
  kind: "dump" | "slab";
  /** `null` when `kind === "slab"` — a slab window belongs to no one dump. */
  dump_path: string | null;
  /** `-1` when `kind === "slab"`. */
  dump_index: number;
  /**
   * Name the anchor's coordinate space.
   *
   * A slab anchor uses `"slab"`. A dump anchor uses a supported dump
   * view. Check the value before passing it to the hex viewer.
   */
  view: AlignedWindowAnchorView;
  offset: number;
  /** `-1` when `kind === "slab"` (no virtual address). */
  va: number;
  /** `-1` when `kind === "slab"`. */
  va_span_start: number;
  /** `-1` when the window covers no segment at all. */
  slab_offset: number;
}

/**
 * Describes where one run of the window came from. The viewer uses window
 * indexes for navigation and displays per-dump coordinates as metadata.
 *
 * A segment can start at a mapping boundary, page boundary or gap.
 * The response has no field that identifies changes in the mapping from
 * the anchor to a peer. The overlay omits re-anchor markers.
 */
export interface AlignedWindowSegment {
  window_offset: number;
  length: number;
  slab_offset: number;
  dumps: {
    dump_index: number;
    /**
     * `-1` on the `file_offset` and unclassified alignment paths: those runs
     * have NO virtual address, and `-1` is the sentinel that says so. Render it
     * as "—", never as an address, and never subtract it from anything.
     */
    va: number;
    /** A real stream offset on every path, including where `va === -1`. */
    offset: number;
  }[];
}

/** A page state the aligned window reports — CAPTURED is never on the wire. */
export type AlignedWindowPageState = Exclude<PageState, "CAPTURED">;

/** `[windowOffset, runLength, state]`, in window index space. */
export type AlignedWindowPageStateRun = [number, number, AlignedWindowPageState];

export interface AlignedWindowDump {
  dump_index: number;
  dump_path: string;
  format: string;
  view: string;
  /** base64, decoding to EXACTLY `length` bytes; `null` = locked. */
  bytes: string | null;
  /** Present-byte runs as `[start, runLength]`. THE presence mask. */
  bytes_valid: [number, number][];
  /**
   * This dump's non-captured MSL page states, as `[start, runLength, state]`
   * runs in WINDOW index space (the space of `bytes_valid`): ascending,
   * merged, CAPTURED never listed, and never overlapping `bytes_valid` — those
   * bytes are zero-filled and absent. `[]` for a non-`.msl` dump or a non-"va"
   * window. In practice only the ANCHOR carries runs (across the whole window,
   * gaps included). Optional only because older servers omit it.
   */
  page_states?: AlignedWindowPageStateRun[];
  key_status: {
    decrypted: boolean;
    hint: string | null;
    /**
     * Record whether the source needs no key, is missing key material, or
     * failed authentication. A failed authentication can indicate an
     * incorrect key or changed data. Check `decrypted` for readability.
     */
    tag_status: "not_encrypted" | "missing_key" | "corrupted";
  };
}

export interface AlignedWindowResponse {
  consensus_id: string | null;
  /** `false` => every entry of `classes` is `-1`. */
  classified: boolean;
  alignment: AlignedWindowAlignment;
  anchor: AlignedWindowAnchor;
  requested_length: number;
  /** AFTER clamping — this, not `requested_length`, is the array length. */
  length: number;
  truncated: boolean;
  /** `length` entries; `-1` = gap / unclassified. */
  classes: number[];
  /** `[window_offset, run_length]` runs with no correspondence. */
  gaps: [number, number][];
  /**
   * Count distinct captured byte values at each position in this request.
   * A count of 0 means no dump has the byte. A count of 1 means all present
   * values agree. A count of at least 2 marks a disagreement.
   *
   * Locked dumps and gaps contribute no values. The count uses the request's
   * dump selection and is independent of client-side consensus weights.
   */
  variants: number[];
  segments: AlignedWindowSegment[];
  dumps: AlignedWindowDump[];
  /**
   * Whether `heap_roles` is readable for this window. Absent on older servers
   * and on a consensus built without a heap annotation; only `"ok"` lets the
   * overlay's `Heap` render mode paint.
   */
  heap_status?: HeapWindowStatus;
  /**
   * `length` entries, parallel to `classes`: the consensus heap role code of
   * each window byte (`0` none, `1..7` roles, `254` mixed, `255` uncovered).
   * See `@/utils/heap-roles`.
   */
  heap_roles?: HeapRoleCode[];
  /** Code → role name legend for `heap_roles` (JSON keys are strings). */
  heap_role_names?: HeapRoleNameLegend;
}

/**
 * Fetch one aligned window. Errors surface as `ApiError` from `./client`, the
 * same as every other typed client in this directory.
 */
export function fetchAlignedWindow(
  req: AlignedWindowRequest,
): Promise<AlignedWindowResponse> {
  return request<AlignedWindowResponse>("/api/analysis/consensus/aligned-window", {
    method: "POST",
    body: JSON.stringify(req),
  });
}

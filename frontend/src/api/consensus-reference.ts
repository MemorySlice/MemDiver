import { keysForPaths } from "@/api/aligned-window";
import { request } from "@/api/client";
import { withSessionRegionFilter } from "@/stores/region-selection-store";
import type { HexViewMode } from "@/stores/hex-store";

export interface ReferenceJump {
  dump_path: string;
  view: HexViewMode;
  va: string;
  offset: number | null;
}

export interface ReferenceRow {
  slab_offset: number;
  length: number;
  label: string;
  state: string;
  members: ReferenceJump[];
}

/** Why a propagated build lists no rows, when the server knows. */
export interface ReferenceEmptyReason {
  code: string;
  message: string;
  details: Record<string, number>;
}

interface ReferencePage {
  build_id: string;
  total: number;
  next_after: number | null;
  rows: ReferenceRow[];
  /** Set when `total` is 0 for a known reason (e.g. window-bounded rows). */
  reason?: ReferenceEmptyReason | null;
}

/** Would `POST /consensus` accept `propagate` (auto alignment) for these dumps? */
export interface PropagationSupport {
  available: boolean;
  code: string | null;
  message: string | null;
}

interface ReferenceSelection {
  build_id: string;
  source_row: number;
  byte_offset: number;
  target_row: number;
}

type ReferenceStatus =
  | "same_target_and_offset"
  | "different_offset"
  | "points_elsewhere"
  | "null"
  | "unobserved"
  | "expected_target_offset_unavailable";

export interface ReferenceCheck extends ReferenceSelection {
  observed_members: number;
  total_members: number;
  members: {
    dump_index: number;
    status: ReferenceStatus;
    target_offset: number | null;
    source: ReferenceJump;
    expected_target: ReferenceJump;
  }[];
}

/** Read a page of reference rows after the supplied cursor. */
export function fetchReferenceRows(consensusId: string, paths: string[], after: number) {
  return request<ReferencePage>("/api/analysis/consensus/reference/rows", {
    method: "POST",
    body: JSON.stringify({ consensus_id: consensusId, keys: keysForPaths(paths), after }),
  });
}

/** Check the selected pointer against the expected target row in each member. */
export function checkReference(consensusId: string, paths: string[], selection: ReferenceSelection) {
  return request<ReferenceCheck>("/api/analysis/consensus/reference/check", {
    method: "POST",
    body: JSON.stringify({ consensus_id: consensusId, keys: keysForPaths(paths), ...selection }),
  });
}

/** Preflight for the build's pointer-pairing option; nothing is built. */
export function fetchPropagationSupport(paths: string[]) {
  return request<PropagationSupport>("/api/analysis/consensus/propagation-support", {
    method: "POST",
    body: JSON.stringify(withSessionRegionFilter({ dump_paths: paths })),
  });
}

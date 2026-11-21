import { keysForPaths } from "@/api/aligned-window";
import { request } from "@/api/client";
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

interface ReferencePage {
  build_id: string;
  total: number;
  next_after: number | null;
  rows: ReferenceRow[];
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

export function fetchReferenceRows(consensusId: string, paths: string[], after: number) {
  return request<ReferencePage>("/api/analysis/consensus/reference/rows", {
    method: "POST",
    body: JSON.stringify({ consensus_id: consensusId, keys: keysForPaths(paths), after }),
  });
}

export function checkReference(consensusId: string, paths: string[], selection: ReferenceSelection) {
  return request<ReferenceCheck>("/api/analysis/consensus/reference/check", {
    method: "POST",
    body: JSON.stringify({ consensus_id: consensusId, keys: keysForPaths(paths), ...selection }),
  });
}

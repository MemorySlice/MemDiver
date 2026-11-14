/**
 * Typed client for the sibling routes (`api/routers/image.py`):
 *
 *   POST /api/image/siblings      — JOB: sibling groups of an image (+ a `.mdview` per member)
 *   POST /api/image/sibling-diff  — JOB: the differential over one sibling group
 *
 * Both are jobs: `{task_id, status}` at once, the payload arrives as the terminal
 * `done` event's `extra` (see `useImageJob`).
 */

import { compact, postJson } from "./client";
import type { ImageJobTicket } from "./image";

export interface SiblingAccounting {
  rss: number;
  private_dirty: number;
  private_clean: number;
  shared: number;
  /** Private share of the resident set, in percent. */
  private_pct: number;
}

export interface SiblingMember {
  pid: number;
  ppid: number;
  comm: string;
  exe_path: string | null;
  build_id: string | null;
  role: string;
  analysed: boolean;
  accounting: SiblingAccounting | null;
  /** Set when the job was asked to open the member views. */
  view_path: string | null;
}

export interface SiblingGroup {
  identity_kind: string;
  identity: string;
  family_root: number | null;
  shape: string;
  analysis_pids: number[];
  members: SiblingMember[];
}

export interface SiblingsResult {
  image: string;
  count: number;
  groups: SiblingGroup[];
}

export interface SiblingsArgs {
  image_path: string;
  isf?: string;
  case_dir?: string;
  open_views?: boolean;
  min_members?: number;
}

export interface PropagationStep {
  path: string;
  depth: number;
  state: string;
}

export interface CandidateMemberVa {
  pid: number;
  /** Null when the region is not mapped in that member. */
  va: number | null;
  va_hex: string | null;
  share_class: string;
}

export interface SiblingCandidate {
  rank: number;
  length: number;
  score: number;
  slab_offset: number;
  taxonomy: string;
  members: CandidateMemberVa[];
  propagation?: PropagationStep[];
}

export interface SiblingRegime {
  regime: string;
  reason: string;
  explanation: string;
  shape: string;
}

export interface SiblingDiffMember {
  pid: number;
  comm: string;
  role: string;
  view_path: string;
}

export interface SiblingDiffResult {
  image: string;
  members: SiblingDiffMember[];
  regime: SiblingRegime;
  num_candidates: number;
  candidates: SiblingCandidate[];
}

export interface SiblingDiffArgs {
  image_path: string;
  pids: number[];
  isf?: string;
  case_dir?: string;
  top?: number;
}

export const startSiblingsJob = (args: SiblingsArgs): Promise<ImageJobTicket> =>
  postJson<ImageJobTicket>("/api/image/siblings", compact(args));

export const startSiblingDiffJob = (args: SiblingDiffArgs): Promise<ImageJobTicket> =>
  postJson<ImageJobTicket>("/api/image/sibling-diff", compact(args));

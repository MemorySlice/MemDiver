/**
 * Probe memory images, resolve profiles, open views, and extract processes.
 *
 * Profile resolution, view creation, and extraction return a task ticket.
 * Subscribe to the task to receive progress. The terminal `done` event
 * carries the result in `extra`.
 */

import { compact, postJson, request } from "./client";

export type ImageViewKind = "physical" | "kernel" | "process";

export interface ProfileStatus {
  /** `found` | `missing` | `unknown` (image not hashed yet). */
  status: "found" | "missing" | "unknown";
  isf?: string;
  origin?: string;
  banner?: string;
  reason?: string;
  attempts?: string[][];
}

export interface ImageProbe {
  image: string;
  size: number;
  physical_layer_chain: string[];
  image_sha256: string | null;
  profile: ProfileStatus;
  versions: Record<string, string | null>;
  banners?: string[];
}

export interface ImageJobTicket {
  task_id: string;
  status: string;
}

export interface ProfileResult extends ProfileStatus {
  image: string;
  image_sha256: string;
  sha256?: string;
}

/**
 * List the images checked in a folder and the evidence for each.
 * A null compatibility result means the check could not establish it.
 */
export interface CaptureFolderResult {
  path: string;
  captures: Array<{
    path: string;
    size: number | null;
    mtime_ns?: string | null;
    profile_sha256: string | null;
    banner: string | null;
    pids: number[];
    page_availability?: { captured: number; failed: number; not_resident: number } | null;
    error: string | null;
  }>;
  truncated: boolean;
  profile_compatible: boolean | null;
  target_unambiguous: boolean | null;
}

/** Check profiles, process matches, and readable pages in an image folder. */
export const startCaptureFolderJob = (args: {
  path: string;
  isf?: string;
  process_name?: string;
  binary_path?: string;
  include_ambiguous: boolean;
}) => postJson<ImageJobTicket>("/api/image/capture-folder", compact(args));

export type ExtractFolderCapture = { path: string } & (
  | { error: string; error_code?: string }
  | { error: null; pid: number; view_path: string; output_path: string; size: number;
      mtime_ns: string; captured_bytes: number; state_bytes: Record<string, number>; reused: boolean }
);

/**
 * Report one extraction result per selected image.
 * Check each row when `complete` is false. Successful rows remain usable.
 */
export interface ExtractFolderResult {
  path: string;
  captures: ExtractFolderCapture[];
  complete: boolean;
}

/** Extract a process with the same recorded name and executable path from each image. */
export const startExtractFolderJob = (args: {
  path: string;
  captures: string[];
  isf: string;
  process_name: string;
  binary_path: string;
  include_ambiguous: boolean;
}) => postJson<ImageJobTicket>("/api/image/extract-folder", args);

export interface OpenViewResult {
  view_path: string;
  capture_id: string;
  descriptor: Record<string, unknown>;
}

export interface Location {
  space: string;
  value: number;
  capture_id: string;
}

export interface ProcessRow {
  pid: number;
  ppid: number | null;
  comm: string;
  uid: number | null;
  has_mm: boolean | null;
  task_offset: number | null;
  location: Location | null;
}

export type ProcessSource = "pslist" | "pstree" | "psscan" | "pidhashtable";

export interface ProcessList {
  view_path: string;
  capture_id: string;
  row_source: string;
  count: number;
  processes: ProcessRow[];
  truncated?: boolean;
  stop_reason?: string | null;
}

export interface ExtractResult {
  view_path: string;
  output_path: string;
  pid: number;
  regions_written: number;
  captured_bytes: number;
}

export interface OpenViewArgs {
  image_path?: string;
  view_path?: string;
  view: ImageViewKind;
  pid?: number;
  isf?: string;
  case_dir?: string;
  no_profile?: boolean;
  paging?: PagingOverride;
  draft?: string;
  draft_version?: string;
}

/** Manual paging for a profile-less kernel view; omitted fields are auto-detected. */
export interface PagingOverride {
  pgd_phys?: number | string;
  arch?: string;
  va_bits?: number;
  page_size?: number;
}

export const probeImage = (imagePath: string, banners = false, isf?: string) => {
  const qs = new URLSearchParams({ image_path: imagePath });
  if (banners) qs.set("banners", "true");
  if (isf) qs.set("isf", isf);
  return request<ImageProbe>(`/api/image/probe?${qs}`);
};

export const startProfileJob = (imagePath: string, isf?: string, allowPakunoda = true) =>
  postJson<ImageJobTicket>("/api/image/profile", compact({
    image_path: imagePath, isf, allow_pakunoda: allowPakunoda,
  }));

/** Cooperative cancel of a job (`DELETE /api/tasks/{id}`; 409 once it is terminal). */
export const cancelImageJob = (taskId: string) =>
  request<{ task_id: string; cancelled: boolean }>(
    `/api/tasks/${encodeURIComponent(taskId)}`, { method: "DELETE" });

export const startOpenViewJob = (args: OpenViewArgs) =>
  postJson<ImageJobTicket>("/api/image/open-view", compact(args));

export const listImageProcesses = (viewPath: string, limit?: number, source: ProcessSource = "pslist") => {
  const qs = new URLSearchParams({ view_path: viewPath });
  if (limit !== undefined) qs.set("limit", String(limit));
  if (source !== "pslist") qs.set("source", source);
  return request<ProcessList>(`/api/image/processes?${qs}`);
};

export const startExtractProcessJob = (viewPath: string, outPath: string) =>
  postJson<ImageJobTicket>("/api/image/extract-process", { view_path: viewPath, out_path: outPath });

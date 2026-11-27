import { postJson } from "@/api/client";
import { useAppStore } from "@/stores/app-store";
import { useDumpStore } from "@/stores/dump-store";
import { useImageStore } from "@/stores/image-store";
import { openViewInWorkspace } from "./open-view-in-workspace";

interface HexTarget {
  view_path: string;
  view: "vas";
  offset: number;
  length: number;
}

export async function openRamMapHex(viewPath: string, address: string, length: number, pid?: number) {
  const target = await postJson<HexTarget>("/api/image/ram-map/hex-target", {
    view_path: viewPath,
    address,
    length,
    pid,
  });
  if (pid !== undefined) useImageStore.getState().setRamMapProcessViewPath(target.view_path);
  await openViewInWorkspace(target.view_path);
  useDumpStore.getState().setMainView("single");
  useDumpStore.getState().setViewMode("single");
  useAppStore.getState().setHexFocus({
    dumpPath: target.view_path,
    view: target.view,
    offset: target.offset,
    length: target.length,
    restoreSelection: true,
  });
}

export interface RamMapBookmark {
  /** Physical page frame number. All 64-bit byte addresses fit in 52-bit PFNs. */
  pfn: number;
  frames: number;
}

function key(captureId: string) {
  return `memdiver:ram-map:bookmarks:${captureId}`;
}

function validBookmark(value: unknown): value is RamMapBookmark {
  if (typeof value !== "object" || value === null || !("pfn" in value) || !("frames" in value)) return false;
  const { pfn, frames } = value;
  return typeof pfn === "number" && Number.isSafeInteger(pfn) && pfn >= 0 && pfn < 2 ** 52
    && typeof frames === "number" && Number.isSafeInteger(frames) && frames > 0
    && pfn + frames <= 2 ** 52;
}

export function readRamMapBookmarks(captureId: string): RamMapBookmark[] {
  try {
    const raw: unknown = JSON.parse(localStorage.getItem(key(captureId)) ?? "[]");
    return Array.isArray(raw) ? raw.filter(validBookmark) : [];
  } catch {
    return [];
  }
}

export function writeRamMapBookmarks(captureId: string, bookmarks: RamMapBookmark[]) {
  localStorage.setItem(key(captureId), JSON.stringify(bookmarks));
}

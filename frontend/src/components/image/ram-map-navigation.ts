import { postJson } from "@/api/client";
import { useAppStore } from "@/stores/app-store";
import { useDumpStore } from "@/stores/dump-store";
import { useImageStore } from "@/stores/image-store";
import { openViewInWorkspace } from "./open-view-in-workspace";

/** Bytes per physical page frame. */
export const RAM_MAP_PAGE_SIZE = 4096n;

/** Shared look of the RAM map's bordered buttons, inputs and selects. */
export const RAM_MAP_CONTROL_CLASS = "px-2 py-1 border rounded border-[var(--md-border)]";

/** `0x`-prefixed hex address of the first byte of page frame `pfn`. */
export function pfnToAddress(pfn: number): string {
  return `0x${(BigInt(pfn) * RAM_MAP_PAGE_SIZE).toString(16)}`;
}

/** Page frame number holding the byte at `address` (a hex string or a bigint). */
export function addressToPfn(address: string | bigint): number {
  return Number(BigInt(address) / RAM_MAP_PAGE_SIZE);
}

interface HexTarget {
  view_path: string;
  view: "vas";
  offset: number;
  length: number;
}

/**
 * Open the image bytes at `address` in the hex workspace: a process view (with `pid`,
 * registered as an image sub-view reached from the RAM Map) or the physical view.
 * Resolves to the opened view's path.
 */
export async function openRamMapHex(viewPath: string, address: string, length: number, pid?: number) {
  const target = await postJson<HexTarget>("/api/image/ram-map/hex-target", {
    view_path: viewPath,
    address,
    length,
    pid,
  });
  const rollback = registerRamMapTarget(viewPath, target.view_path, pid);
  try {
    await openViewInWorkspace(target.view_path);
  } catch (err) {
    rollback();
    throw err;
  }
  useDumpStore.getState().setMainView("single");
  useDumpStore.getState().setViewMode("single");
  useAppStore.getState().setHexFocus({
    dumpPath: target.view_path,
    view: target.view,
    offset: target.offset,
    length: target.length,
    restoreSelection: true,
  });
  return target.view_path;
}

/**
 * Record what the hex target is BEFORE it opens, so the workspace never shows it out of
 * context. Returns the undo for a target that then fails to open.
 */
function registerRamMapTarget(sourceView: string, targetView: string, pid?: number): () => void {
  const image = useImageStore.getState();
  const { physicalViewPath, ramMapProcessViewPath, imageSubViews } = image;
  const rollback = () => useImageStore.setState({ physicalViewPath, ramMapProcessViewPath, imageSubViews });
  if (pid === undefined) {
    image.setPhysicalViewPath(targetView);
    return rollback;
  }
  image.setRamMapProcessViewPath(targetView);
  const comm = imageSubViews[targetView]?.comm ?? "";
  image.addImageSubView(targetView, { pid, comm, sourceView, origin: "ram-map", imagePath: image.imagePath });
  return rollback;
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

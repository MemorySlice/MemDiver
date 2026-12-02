/**
 * Moving inside an image session: between the kernel / physical views and the
 * process views opened from them (the image's sub-views).
 */
import type { TFunction } from "i18next";

import { useDumpStore } from "@/stores/dump-store";
import { useImageStore, type ImageSubView } from "@/stores/image-store";
import { openViewInWorkspace } from "./open-view-in-workspace";

/** Show one view of the image (kernel, physical or a process sub-view) in the hex workspace. */
export async function navigateToImageView(viewPath: string): Promise<void> {
  if (!viewPath) return;
  await openViewInWorkspace(viewPath);
}

/**
 * Close a process sub-view: forget it, go back to the view it was opened from when it
 * is the one on screen, and drop its workspace entry.
 */
export async function closeImageSubView(viewPath: string): Promise<void> {
  const image = useImageStore.getState();
  const back = image.imageSubViews[viewPath]?.sourceView || image.kernelViewPath;
  image.removeImageSubView(viewPath);
  if (image.ramMapProcessViewPath === viewPath) image.setRamMapProcessViewPath("");
  const dumps = useDumpStore.getState();
  const entry = dumps.dumps.find((dump) => dump.path === viewPath);
  if (entry && dumps.activeDumpId === entry.id && back) await navigateToImageView(back);
  if (entry) useDumpStore.getState().removeDump(entry.id);
}

/** The open sub-views as `[viewPath, subView]`, in pid order. */
export function openSubViewEntries(subViews: Record<string, ImageSubView>): [string, ImageSubView][] {
  return Object.entries(subViews).sort(([, a], [, b]) => a.pid - b.pid);
}

/** "PID 9945 gocryptfs", or "PID 9945" when the name is unknown. */
export function subViewLabel(t: TFunction<"image">, subView: ImageSubView): string {
  return subView.comm
    ? t("subView.processNamed", { pid: subView.pid, comm: subView.comm })
    : t("subView.process", { pid: subView.pid });
}

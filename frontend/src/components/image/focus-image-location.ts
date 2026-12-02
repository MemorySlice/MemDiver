import { postJson } from "@/api/client";
import { wireIntToBigInt } from "@/api/lossless-json";
import { useAppStore } from "@/stores/app-store";
import { useDumpStore } from "@/stores/dump-store";
import { useImageStore } from "@/stores/image-store";
import { openViewInWorkspace } from "./open-view-in-workspace";

interface ImageLocation {
  space: string;
  value: string | number | bigint;
  capture_id?: string | null;
  pid?: number | null;
}

interface HexTarget {
  view_path: string;
  view: "vas";
  kind: "physical" | "kernel" | "process";
  source_kind: "physical" | "kernel" | "process" | "image";
  offset: number;
  length: number;
}

let latestRequest = 0;
let pendingFocus: ReturnType<typeof useAppStore.getState>["hexFocus"] = null;

/** Preserve user-initiated navigation over an automatic focus still being resolved. */
export function imageFocusGuard(): () => boolean {
  const request = latestRequest;
  return () => latestRequest === request;
}

/** Discard a pending jump when the user selects a different row or run. */
export function cancelPendingImageFocus(): void {
  latestRequest += 1;
  const app = useAppStore.getState();
  if (pendingFocus && app.hexFocus === pendingFocus) app.setHexFocus(null);
  pendingFocus = null;
}

/** Place a typed address in the captured bytes of the view that produced it. */
export async function focusImageLocation(viewPath: string, location: ImageLocation, length = 1): Promise<boolean> {
  cancelPendingImageFocus();
  const request = latestRequest;
  const value = location.value;
  const address = typeof value === "bigint" || (typeof value === "string" && /^0x[0-9a-f]+$/i.test(value))
    ? BigInt(value) : wireIntToBigInt(value);
  if (!viewPath || address === null || address < 0n ||
      !["kernel_va", "process_va", "physical"].includes(location.space)) return false;
  const active = useDumpStore.getState().activeDumpId;
  const inputPath = useAppStore.getState().inputPath;
  const stillActive = () => latestRequest === request && useDumpStore.getState().activeDumpId === active &&
    (active !== null || useAppStore.getState().inputPath === inputPath);
  try {
    const target = await postJson<HexTarget>("/api/image/hex-target", {
      view_path: viewPath,
      space: location.space,
      address: `0x${address.toString(16)}`,
      length,
      ...(location.pid == null ? {} : { pid: location.pid }),
      ...(location.capture_id == null ? {} : { capture_id: location.capture_id }),
    });
    if (!stillActive()) return false;
    await openViewInWorkspace(target.view_path, stillActive, () => {
      const image = useImageStore.getState();
      if (target.kind === "physical" && target.view_path !== viewPath) {
        image.setPhysicalViewPath(target.view_path);
        if (target.source_kind === "image") image.setPhysicalViewSource(target.view_path, viewPath);
      }
      if (target.kind === "process" && target.view_path !== viewPath && location.pid != null) {
        image.addImageSubView(target.view_path, {
          pid: location.pid, comm: "", sourceView: viewPath, origin: "processes", imagePath: image.imagePath,
        });
      }
    });
    const dumps = useDumpStore.getState();
    if (latestRequest !== request || !dumps.dumps.some((dump) =>
      dump.id === dumps.activeDumpId && dump.path === target.view_path)) return false;
    pendingFocus = {
      dumpPath: target.view_path, view: target.view, offset: target.offset, length: target.length, restoreSelection: true,
    };
    useAppStore.getState().setHexFocus(pendingFocus);
    return true;
  } catch {
    return false;
  }
}

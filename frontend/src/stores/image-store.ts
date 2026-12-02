/**
 * Memory-image panel state: which full image the user is working on, the
 * optional case directory / ISF, and the kernel view the process table reads.
 * `wizardImageMode` is the wizard's "Memory image" choice.
 */
import { create } from "zustand";

import type { ImageProbe } from "@/api/image";
import { useDumpStore } from "@/stores/dump-store";

/** How a process view inside the image was reached: the Processes list or the RAM Map. */
export type ImageSubViewOrigin = "processes" | "ram-map";

/** A process `.mdview` opened inside the image session: a sub-view with a way back. */
export interface ImageSubView {
  pid: number;
  /** Process name; "" when the opener did not know it (RAM Map, reopened sessions). */
  comm: string;
  /** The kernel view the process was opened from: vol3 and the process list keep reading it. */
  sourceView: string;
  origin: ImageSubViewOrigin;
  /** The image it was opened in (the store's `imagePath` then); checked before it counts. */
  imagePath?: string;
}

/** A request to show a physical address in the RAM Map of a kernel view. */
export interface RamMapRequest {
  viewPath: string;
  physical: string;
  seq: number;
}

interface ImageState {
  imagePath: string;
  isfPath: string;
  caseDir: string;
  kernelViewPath: string;
  /** Process hex opened inside an image-scoped RAM Map investigation. */
  ramMapProcessViewPath: string;
  /** The physical view last opened for this image ("" until one is opened). */
  physicalViewPath: string;
  /** Image-only sessions whose physical evidence is shown in a sibling view. */
  physicalViewSources: Record<string, string>;
  /** Newly created profiled kernel whose banner should be shown when it activates. */
  pendingBannerView: string;
  /** Process views opened inside this image, keyed by their `.mdview` path. */
  imageSubViews: Record<string, ImageSubView>;
  addImageSubView: (viewPath: string, subView: ImageSubView) => void;
  removeImageSubView: (viewPath: string) => void;
  ramMapRequest: RamMapRequest | null;
  requestRamMap: (viewPath: string, physical: string) => void;
  clearRamMapRequest: () => void;
  wizardImageMode: boolean;
  /** Last probe per image path, so a reopened tab keeps its scanned banners. */
  probes: Record<string, ImageProbe>;
  /** Whether each opened `.mdview` carries a kernel profile (from its descriptor). */
  viewHasProfile: Record<string, boolean>;
  setViewHasProfile: (viewPath: string, has: boolean) => void;
  setImagePath: (path: string) => void;
  setIsfPath: (path: string) => void;
  setCaseDir: (dir: string) => void;
  setKernelViewPath: (path: string) => void;
  setRamMapProcessViewPath: (path: string) => void;
  setPhysicalViewPath: (path: string) => void;
  setPhysicalViewSource: (physicalPath: string, sourcePath: string) => void;
  setPendingBannerView: (viewPath: string) => void;
  setWizardImageMode: (on: boolean) => void;
  setProbe: (path: string, probe: ImageProbe | null) => void;
  reset: () => void;
}

const INITIAL = {
  imagePath: "",
  isfPath: "",
  caseDir: "",
  kernelViewPath: "",
  ramMapProcessViewPath: "",
  physicalViewPath: "",
  physicalViewSources: {} as Record<string, string>,
  pendingBannerView: "",
  imageSubViews: {} as Record<string, ImageSubView>,
  ramMapRequest: null as RamMapRequest | null,
  wizardImageMode: false,
  probes: {} as Record<string, ImageProbe>,
  viewHasProfile: {} as Record<string, boolean>,
};

/** Monotonic across clears, so every request is a new value for its consumers. */
let ramMapRequestSeq = 0;

export const useImageStore = create<ImageState>((set) => ({
  ...INITIAL,
  // Another image invalidates the ISF adopted for the previous one.
  // The image's own views (physical, process sub-views, a pending RAM-map request) are
  // forgotten only on a REAL change: re-setting the same path keeps them.
  setImagePath: (imagePath) => set((state) => ({
    imagePath, kernelViewPath: "", ramMapProcessViewPath: "",
    ...(imagePath !== state.imagePath
      ? { isfPath: "", physicalViewPath: "", physicalViewSources: {}, pendingBannerView: "",
        imageSubViews: {}, ramMapRequest: null } : {}),
  })),
  setIsfPath: (isfPath) => set({ isfPath }),
  setCaseDir: (caseDir) => set({ caseDir }),
  setKernelViewPath: (kernelViewPath) => set({ kernelViewPath }),
  setRamMapProcessViewPath: (ramMapProcessViewPath) => set({ ramMapProcessViewPath }),
  setPhysicalViewPath: (physicalViewPath) => set({ physicalViewPath }),
  setPhysicalViewSource: (physicalPath, sourcePath) =>
    set((state) => ({ physicalViewSources: { ...state.physicalViewSources, [physicalPath]: sourcePath } })),
  setPendingBannerView: (pendingBannerView) => set({ pendingBannerView }),
  addImageSubView: (viewPath, subView) =>
    set((state) => ({ imageSubViews: { ...state.imageSubViews, [viewPath]: subView } })),
  removeImageSubView: (viewPath) =>
    set((state) => {
      const { [viewPath]: _closed, ...rest } = state.imageSubViews;
      return { imageSubViews: rest };
    }),
  requestRamMap: (viewPath, physical) =>
    set({ ramMapRequest: { viewPath, physical, seq: ++ramMapRequestSeq } }),
  clearRamMapRequest: () => set({ ramMapRequest: null }),
  setWizardImageMode: (wizardImageMode) => set({ wizardImageMode }),
  setViewHasProfile: (viewPath, has) =>
    set((state) => ({ viewHasProfile: { ...state.viewHasProfile, [viewPath]: has } })),
  setProbe: (path, probe) =>
    set((state) => {
      const { [path]: _dropped, ...rest } = state.probes;
      return { probes: probe ? { ...rest, [path]: probe } : rest };
    }),
  reset: () => set(INITIAL),
}));

/**
 * A view removed from the workspace (Dumps tab, `removeDump`, `clearAll`) is no longer an
 * open sub-view or the remembered physical view: no ghost in the switcher to re-open.
 */
export function forgetClosedViews(closed: ReadonlySet<string>): void {
  if (closed.size === 0) return;
  const { imageSubViews, physicalViewPath, physicalViewSources } = useImageStore.getState();
  const kept = Object.fromEntries(Object.entries(imageSubViews).filter(([path]) => !closed.has(path)));
  const physicalClosed = closed.has(physicalViewPath);
  const sources = Object.fromEntries(Object.entries(physicalViewSources)
    .filter(([physical, source]) => !closed.has(physical) && !closed.has(source)));
  if (Object.keys(kept).length === Object.keys(imageSubViews).length &&
      Object.keys(sources).length === Object.keys(physicalViewSources).length && !physicalClosed) return;
  useImageStore.setState({ imageSubViews: kept, physicalViewSources: sources,
    ...(physicalClosed ? { physicalViewPath: "" } : {}) });
}

useDumpStore.subscribe((state, previous) => {
  if (state.dumps === previous.dumps) return;
  const open = new Set(state.dumps.map((dump) => dump.path));
  forgetClosedViews(new Set(previous.dumps.map((dump) => dump.path).filter((path) => !open.has(path))));
});

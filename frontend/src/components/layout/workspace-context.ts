import { useActiveDump } from "@/hooks/useActiveDump";
import { useImageViewFacts, viewFactsOf } from "@/hooks/useImageViewFacts";
import { isMdview, isMslImage } from "@/components/image/open-view-in-workspace";
import type { ImageViewFacts } from "@/api/types";
import { useImageStore, type ImageSubView } from "@/stores/image-store";

/**
 * Which layout the workspace is showing: a process capture (dumps, heap,
 * pipeline...) or a whole memory image (image panel, vol3 over the kernel).
 * A process opened INSIDE an image keeps the image layout (it is a sub-view
 * of the image session); only a stand-alone capture gets the process layout.
 */
export type WorkspaceKind = "process" | "image";

export function workspaceKindOf(imageSession: boolean): WorkspaceKind {
  return imageSession ? "image" : "process";
}

interface SubViewFacts {
  activePath: string;
  view: ImageViewFacts | null;
  registered: ImageSubView | undefined;
  /** The name a registered sub-view of the same image already knows for the view's pid ("" if none). */
  knownComm?: string;
  imagePath: string;
  kernelViewPath: string;
  ramMapProcessViewPath: string;
}

/**
 * The image sub-view the active path is, or `null`. A view registered when it was
 * opened (Processes list, RAM Map) counts; so does a process `.mdview` of the open
 * image reopened some other way (Sessions, Dumps tab), or the RAM Map's process view.
 */
export function imageSubViewOf(facts: SubViewFacts): ImageSubView | null {
  const { activePath, view, registered, knownComm = "", imagePath, kernelViewPath, ramMapProcessViewPath } = facts;
  if (!activePath) return null;
  if (registered && (registered.imagePath === undefined || registered.imagePath === imagePath)) return registered;
  if (view?.kind !== "process") return null;
  const fromRamMap = activePath === ramMapProcessViewPath;
  if (!fromRamMap && (!imagePath || view.image_path !== imagePath)) return null;
  const pid = view.pid ?? 0;
  return { pid, comm: knownComm, sourceView: kernelViewPath,
    origin: fromRamMap ? "ram-map" : "processes" };
}

/** The name a registered view of the same image already knows for `pid` ("" if none). */
function knownCommOf(known: Record<string, ImageSubView>, pid: number, imagePath: string): string {
  return Object.values(known).find((sub) => sub.pid === pid && sub.comm
    && (sub.imagePath === undefined || sub.imagePath === imagePath))?.comm ?? "";
}

/**
 * Whether an `.mdview` is a whole-image view (kernel / physical). While its facts are
 * still loading only a view this image session opened as one counts: an unregistered
 * process view of another image must not flash the image layout.
 */
function isWholeImageView(facts: {
  pending: boolean; kind: string | null | undefined; activePath: string; knownWholeViews: readonly string[];
}): boolean {
  if (facts.pending) return facts.knownWholeViews.includes(facts.activePath);
  return facts.kind !== "process";
}

/** Whether a kernel view carries a profile: its descriptor facts, else what its opener primed. */
function useKernelHasProfile(kernelViewPath: string): boolean {
  const facts = viewFactsOf(useImageViewFacts(kernelViewPath));
  const primed = useImageStore((state) => state.viewHasProfile[kernelViewPath]);
  return facts?.has_profile ?? primed ?? false;
}

/** What the workspace is looking at: the active dump, or a whole memory image. */
export function useWorkspaceMemoryContext() {
  const activeDump = useActiveDump();
  const activePath = activeDump?.path ?? "";
  const storedImagePath = useImageStore((state) => state.imagePath);
  const kernelViewPath = useImageStore((state) => state.kernelViewPath);
  const ramMapProcessViewPath = useImageStore((state) => state.ramMapProcessViewPath);
  const registered = useImageStore((state) => state.imageSubViews[activePath]);
  const physicalViewPath = useImageStore((state) => state.physicalViewPath);
  const imageOnlySource = useImageStore((state) => state.physicalViewSources[activePath]);
  const descriptor = isMdview(activePath);
  const facts = useImageViewFacts(descriptor ? activePath : "");
  const view = viewFactsOf(facts);
  const primedProfile = useImageStore((state) => state.viewHasProfile[activePath]);
  const kind = view?.kind ?? (facts.status === "ready" ? facts.preview.view_kind : null);
  const pending = facts.status === "loading" || facts.status === "idle";
  const fullImage = (!activePath && storedImagePath !== "") || (descriptor && !registered && isWholeImageView({
    pending, kind, activePath, knownWholeViews: [kernelViewPath, physicalViewPath].filter(Boolean),
  }));
  // A primitive, not the whole sub-view map: only a process view without its own entry needs a name.
  const viewPid = view?.kind === "process" && !registered ? view.pid ?? 0 : null;
  const knownComm = useImageStore((state) =>
    viewPid === null ? "" : knownCommOf(state.imageSubViews, viewPid, storedImagePath));
  const subView = imageSubViewOf({
    activePath, view, registered, knownComm, imagePath: storedImagePath, kernelViewPath, ramMapProcessViewPath,
  });
  const hasProfile = view?.has_profile ?? primedProfile ?? false;
  const borrowed = borrowedKernelViewOf(kind, subView, kernelViewPath);
  const kernelHasProfile = useKernelHasProfile(borrowed);
  return {
    activePath,
    /** A whole-image view (kernel / physical), or an image with nothing open yet. */
    fullImage,
    /** The active process view when it is a sub-view of the open image, else `null`. */
    subView,
    /** The workspace is in an image session: a whole-image view or one of its sub-views. */
    imageSession: fullImage || subView !== null,
    imagePath: descriptor ? view?.image_path ?? storedImagePath : storedImagePath,
    msl: activeDump?.format === "msl" || isMslImage(activePath),
    kind,
    hasProfile,
    /** Volatility uses the image-only descriptor, even while its physical evidence is shown. */
    imageOnly: kind === "image" || Boolean(imageOnlySource),
    /** vol3 can run over the image: the kernel or image view (borrowed, or the active one) has a profile. */
    kernelWithProfile: Boolean(imageOnlySource) ||
      (borrowed ? kernelHasProfile : (kind === "kernel" || kind === "image") && hasProfile),
    /** The `.mdview` vol3 and the process list read (see `imageToolsViewOf`). */
    vol3ViewPath: imageOnlySource ||
      imageToolsViewOf({ activePath, subView, borrowed, borrowedHasProfile: kernelHasProfile }),
  };
}

/**
 * The kernel view a non-kernel image view borrows the image tools from ("" when none):
 * a process sub-view's source, or for the physical view the image's kernel view.
 */
export function borrowedKernelViewOf(kind: string | null | undefined, subView: ImageSubView | null, kernelViewPath: string): string {
  if (subView) return subView.sourceView || kernelViewPath;
  return kind === "physical" ? kernelViewPath : "";
}

/**
 * The view vol3 and the process list must read. A process sub-view always reads its kernel
 * view (a process `.mdview` is no vol3 target); the physical view reads the kernel view only
 * when that one is profiled, else stays itself (so the tools explain what is missing).
 * Anything else: the active `.mdview`, or "".
 */
export function imageToolsViewOf({ activePath, subView, borrowed, borrowedHasProfile }: {
  activePath: string; subView: ImageSubView | null; borrowed: string; borrowedHasProfile: boolean;
}): string {
  if (subView || (borrowed && borrowedHasProfile)) return borrowed;
  return isMdview(activePath) ? activePath : "";
}

/** The vol3 target view of the current workspace (see `vol3ViewPathOf`). */
export function useVol3ViewPath(): string {
  return useWorkspaceMemoryContext().vol3ViewPath;
}

export type WorkspaceMemoryContext = ReturnType<typeof useWorkspaceMemoryContext>;

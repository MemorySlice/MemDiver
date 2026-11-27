import { useActiveDump } from "@/hooks/useActiveDump";
import { useImageViewFacts, viewFactsOf } from "@/hooks/useImageViewFacts";
import { isMdview, isMslImage } from "@/components/image/open-view-in-workspace";
import { useImageStore } from "@/stores/image-store";

/**
 * Which layout the workspace is showing: a process capture (dumps, heap,
 * pipeline...) or a whole memory image (image panel, vol3 over the kernel).
 * `fullImage` stays the boolean the sub-components branch on; this is the
 * name the tab registry keys its per-layout order by.
 */
export type WorkspaceKind = "process" | "image";

export function workspaceKindOf(fullImage: boolean): WorkspaceKind {
  return fullImage ? "image" : "process";
}

/** What the workspace is looking at: the active dump, or a whole memory image. */
export function useWorkspaceMemoryContext() {
  const activeDump = useActiveDump();
  const activePath = activeDump?.path ?? "";
  const imagePath = useImageStore((state) => state.imagePath);
  const ramMapProcessViewPath = useImageStore((state) => state.ramMapProcessViewPath);
  const descriptor = isMdview(activePath);
  const facts = useImageViewFacts(descriptor ? activePath : "");
  const view = viewFactsOf(facts);
  const primedProfile = useImageStore((state) => state.viewHasProfile[activePath]);
  const kind = view?.kind ?? (facts.status === "ready" ? facts.preview.view_kind : null);
  return {
    activePath,
    fullImage: (!activePath && imagePath !== "") ||
      (descriptor && (kind !== "process" || activePath === ramMapProcessViewPath)),
    imagePath: descriptor ? view?.image_path ?? imagePath : imagePath,
    msl: activeDump?.format === "msl" || isMslImage(activePath),
    kind,
    hasProfile: view?.has_profile ?? primedProfile ?? false,
  };
}

export type WorkspaceMemoryContext = ReturnType<typeof useWorkspaceMemoryContext>;

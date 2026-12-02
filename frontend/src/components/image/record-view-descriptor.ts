import { invalidateImageViewFacts } from "@/hooks/useImageViewFacts";
import { useImageStore } from "@/stores/image-store";

/**
 * A view was just (re)opened: drop its cached facts (the descriptor may have been rewritten
 * under the same path) and prime `viewHasProfile` from the answer's descriptor.
 *
 * The backend's `ViewDescriptor.to_dict()` OMITS `profile` when the view has none, so a
 * descriptor without the key (or with `profile: null`) is a profile-less view.
 */
export function recordViewDescriptor(viewPath: string, descriptor: Record<string, unknown> | undefined): void {
  invalidateImageViewFacts(viewPath);
  if (!descriptor) return;
  const image = useImageStore.getState();
  image.setViewHasProfile(viewPath, Boolean(descriptor.profile));
  image.setPendingBannerView(descriptor.view === "kernel" && descriptor.profile ? viewPath : "");
}

import { useEffect, useRef } from "react";

import { getImageBanner } from "@/api/image";
import { useImageStore } from "@/stores/image-store";
import { focusImageLocation, imageFocusGuard } from "./focus-image-location";

/** Focus the banner once after a wizard or image-panel kernel view opens. */
export function KernelBannerFocus({ activePath }: { activePath: string }) {
  const target = useImageStore((s) => s.pendingBannerView);
  const previous = useRef("");

  useEffect(() => {
    const activeBefore = previous.current;
    previous.current = activePath;
    if (!target) return;
    const clearTarget = () => {
      const state = useImageStore.getState();
      if (state.pendingBannerView === target) state.setPendingBannerView("");
    };
    if (activePath !== target) {
      if (activeBefore === target) clearTarget();
      return;
    }

    let active = true;
    const focusUnchanged = imageFocusGuard();
    void getImageBanner(target).then((banner) => {
      if (!active || useImageStore.getState().pendingBannerView !== target) return;
      clearTarget();
      if (banner.banner !== null && focusUnchanged()) {
        void focusImageLocation(target, banner.location, banner.length);
      }
    }).catch(() => { if (active) clearTarget(); });
    return () => { active = false; };
  }, [activePath, target]);

  return null;
}

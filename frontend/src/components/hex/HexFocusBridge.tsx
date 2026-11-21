import { useEffect } from "react";
import { useAppStore } from "@/stores/app-store";
import { useHexStore } from "@/stores/hex-store";

export function HexFocusBridge() {
  const hexFocus = useAppStore((s) => s.hexFocus);
  const setHexFocus = useAppStore((s) => s.setHexFocus);
  const scrollToOffset = useHexStore((s) => s.scrollToOffset);

  const dumpPath = useHexStore((s) => s.dumpPath);
  const availableViews = useHexStore((s) => s.availableViews);
  const showView = useHexStore((s) => s.showView);

  useEffect(() => {
    if (!hexFocus || (hexFocus.dumpPath && hexFocus.dumpPath !== dumpPath)) return;
    if (hexFocus.view) {
      if (!availableViews.length) return;
      if (!availableViews.includes(hexFocus.view)) {
        setHexFocus(null);
        return;
      }
      showView(hexFocus.view);
    }
    scrollToOffset(hexFocus.offset);
    setHexFocus(null);
  }, [hexFocus, dumpPath, availableViews, showView, scrollToOffset, setHexFocus]);

  return null;
}

import { notifyError } from "@/utils/errorNotifier";
import { useKeyFinderStore } from "@/stores/keyfinder-store";
import { useEffect, useRef } from "react";
import { useAppStore } from "@/stores/app-store";
import { useHexStore } from "@/stores/hex-store";
import { sameFilePath } from "@/utils/path";

/**
 * Applies a pending `hexFocus` (app-store) to the hex viewer once the viewer
 * can honour it.
 *
 * A focus that names a `dumpPath` is issued right after the active dump is
 * switched (the consensus reference check's jump), so at that moment the hex
 * store still holds the PREVIOUS dump. That dump says nothing about the jump;
 * only what the hex store does AFTER the focus was issued does:
 *   - the target loads                         -> apply it
 *   - a different dump loads instead           -> drop it
 *   - the target fails while views are pending -> drop it
 * Without the two drops a focus outlived its moment and scrolled the target the
 * next time it was opened for an unrelated reason. Paths are compared by
 * `sameFilePath`, so `/d//a.msl/` still reaches `/d/a.msl`.
 *
 * A focus without a `dumpPath` means "whatever dump is shown" and behaves as it
 * always has.
 */
export function HexFocusBridge() {
  const hexFocus = useAppStore((s) => s.hexFocus);
  const setHexFocus = useAppStore((s) => s.setHexFocus);
  const scrollToOffset = useHexStore((s) => s.scrollToOffset);

  const dumpPath = useHexStore((s) => s.dumpPath);
  const availableViews = useHexStore((s) => s.availableViews);
  const loadFailed = useHexStore((s) => s.chunkError !== null);
  const showView = useHexStore((s) => s.showView);

  // The hex store's dump when this bridge first saw the current focus: the
  // dump the focus was issued over, which must not count as "went elsewhere".
  const issuedOver = useRef<{ focus: typeof hexFocus; dumpPath: string | null }>({
    focus: null,
    dumpPath: null,
  });

  useEffect(() => {
    if (!hexFocus) return;
    if (issuedOver.current.focus !== hexFocus) issuedOver.current = { focus: hexFocus, dumpPath };
    const target = hexFocus.dumpPath;
    if (target && !sameFilePath(target, dumpPath)) {
      const loadedElsewhere = dumpPath !== null && !sameFilePath(dumpPath, issuedOver.current.dumpPath);
      if (loadedElsewhere) setHexFocus(null);
      return;
    }
    if (hexFocus.view) {
      if (!availableViews.length) {
        if (target && loadFailed) {
          if (hexFocus.restoreSelection) notifyError("The referenced source could not be opened.", "finding-reference");
          setHexFocus(null);
        }
        return;
      }
      if (!availableViews.includes(hexFocus.view)) {
        if (hexFocus.restoreSelection) notifyError("The referenced address space is unavailable.", "finding-reference");
        setHexFocus(null);
        return;
      }
      showView(hexFocus.view);
    }
    if (hexFocus.restoreSelection) {
      const hex = useHexStore.getState();
      if (hexFocus.offset + hexFocus.length > hex.fileSize) {
        notifyError("The referenced range exceeds this address space.", "finding-reference");
        setHexFocus(null);
        return;
      }
      hex.selectRange(hexFocus.offset, hexFocus.offset + hexFocus.length - 1);
      if (hexFocus.openVerification) useKeyFinderStore.getState().requestVerifyTab();
    }
    scrollToOffset(hexFocus.offset);
    setHexFocus(null);
  }, [hexFocus, dumpPath, availableViews, loadFailed, showView, scrollToOffset, setHexFocus]);

  return null;
}

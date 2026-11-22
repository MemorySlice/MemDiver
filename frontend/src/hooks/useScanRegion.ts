import { useEffect, useState } from "react";

import { scanAddressOf } from "@/components/hex/scan-hit-layer";
import { useHexStore, type HexViewMode } from "@/stores/hex-store";

/** What a scanner panel scans: the whole view, or the hex selection. */
export type ScanRegion = "view" | "selection";

/** The view/offset/length part of a scan request (fields absent = backend default). */
export interface ScanTarget {
  view?: HexViewMode;
  offset?: number;
  length?: number;
}

/**
 * Shared region state of the scanner panels (key finders, YARA): the region
 * radio, the view to scan, and the selection as a scan-address span.
 */
export function useScanRegion() {
  const selection = useHexStore((s) => s.selection);
  const viewMode = useHexStore((s) => s.viewMode);
  const multiView = useHexStore((s) => s.availableViews.length > 1);
  const vaSpanStart = useHexStore((s) => s.vaSpanStart);
  const pageStatesLoaded = useHexStore((s) => s.pageStatesLoaded);
  const [region, setRegion] = useState<ScanRegion>("view");
  const hasSelection = selection !== null;
  const effectiveRegion: ScanRegion = hasSelection ? region : "view";

  /** The request's target, or `null` when the selection cannot be addressed exactly. */
  const scanTarget = (): ScanTarget | null => {
    // A packed dump's "raw" file view is not a scannable address space: omit the view so the
    // backend scans the captured bytes (its default, "va").
    const rawOfPacked = multiView && viewMode === "raw";
    const view = multiView && !rawOfPacked ? viewMode : undefined;
    const span = effectiveRegion === "selection" && selection
      ? { start: Math.min(selection.anchor, selection.active),
          length: Math.abs(selection.active - selection.anchor) + 1 }
      : null;
    const offset = span && !rawOfPacked
      ? scanAddressOf(span.start, view ?? "raw", useHexStore.getState().vaSpanStart) : null;
    if (span && offset === null) return null;
    return { ...(view ? { view } : {}), ...(span && offset !== null ? { offset, length: span.length } : {}) };
  };

  /** A `va` result cannot be placed until the page states (and so the span start) are loaded. */
  const notReadyFor = (resultView: string | undefined) => resultView === "va" && !pageStatesLoaded;

  return {
    region: effectiveRegion, setRegion, hasSelection, viewMode, vaSpanStart, scanTarget, notReadyFor,
  };
}

/**
 * The `va` view's span start arrives with the page states; hits placed before then were
 * rebased by 0. Re-paint `result` once it is known (the highlight store is external state).
 */
export function useRepaintOnVaSpan<R extends { view: string }>(
  result: R | null, vaSpanStart: number, paint: (result: R) => void,
): void {
  useEffect(() => {
    if (result?.view === "va" && vaSpanStart !== 0) paint(result);
  }, [vaSpanStart]); // eslint-disable-line react-hooks/exhaustive-deps
}

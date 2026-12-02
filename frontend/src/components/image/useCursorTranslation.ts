import { useEffect, useState } from "react";

import { readableFailure } from "@/api/client";
import { translateImageRange, type TranslateCoordinate, type TranslateResult } from "@/api/image";
import { useDebounced } from "@/hooks/useDebounced";
import { useLatestRequest } from "@/hooks/useLatestRequest";
import { useHexStore } from "@/stores/hex-store";

/** Cursor moves are typed key by key: only a resting cursor is translated. */
export const TRANSLATE_DEBOUNCE_MS = 250;
/** A selection is translated up to this many bytes (a few pages, not a whole mapping). */
export const MAX_TRANSLATED_BYTES = 16 * 1024;

/**
 * The hex range under the cursor (or selection) in the hex view's OWN coordinate.
 * W1: the client never turns it into an address; the server maps it (and says which VA).
 */
export interface ViewRange {
  offset: number;
  coordinate: TranslateCoordinate;
  length: number;
  /** The selection was longer than `MAX_TRANSLATED_BYTES` and was cut. */
  capped: boolean;
}

const isTranslatable = (viewMode: string): viewMode is TranslateCoordinate => viewMode === "va" || viewMode === "vas";

/** The cursor/selection range of a Memory (VAS) or VA hex view; `null` for the raw file view. */
export function useCursorViewRange(): ViewRange | null {
  const cursor = useHexStore((state) => state.cursorOffset);
  const selection = useHexStore((state) => state.selection);
  const viewMode = useHexStore((state) => state.viewMode);
  if (cursor === null || !isTranslatable(viewMode)) return null;
  const offset = selection ? Math.min(selection.anchor, selection.active) : cursor;
  const selected = selection ? Math.abs(selection.active - selection.anchor) + 1 : 1;
  return {
    offset,
    coordinate: viewMode,
    length: Math.min(selected, MAX_TRANSLATED_BYTES),
    capped: selected > MAX_TRANSLATED_BYTES,
  };
}

export type TranslationState =
  | { status: "idle" }
  | { status: "loading" }
  | { status: "error"; error: string }
  | { status: "ready"; result: TranslateResult };

/**
 * The translation of `range` in `viewPath`, asked once the range has rested. Until the
 * hex view's page states are loaded its layout is not final: the answer is "loading",
 * never a translation of a provisional offset.
 */
export function useViewRangeTranslation(viewPath: string, range: ViewRange | null): TranslationState {
  const layoutReady = useHexStore((state) => state.pageStatesLoaded);
  const key = viewPath && range && layoutReady ? JSON.stringify([viewPath, range.coordinate, range.offset, range.length]) : "";
  const settled = useDebounced(key, TRANSLATE_DEBOUNCE_MS);
  const [answer, setAnswer] = useState<{ key: string; state: TranslationState }>();
  const latest = useLatestRequest();
  useEffect(() => {
    if (!settled) return;
    const [path, coordinate, offset, length] = JSON.parse(settled) as [string, TranslateCoordinate, number, number];
    const request = latest.begin();
    translateImageRange(path, { offset, coordinate }, length, request.signal)
      .then((result) => { if (request.isCurrent()) setAnswer({ key: settled, state: { status: "ready", result } }); })
      .catch((err) => {
        if (request.isCurrent()) setAnswer({ key: settled, state: { status: "error", error: readableFailure(err) } });
      });
    return latest.abort;
  }, [settled, latest]);
  if (!viewPath || !range) return { status: "idle" };
  return key && answer?.key === key ? answer.state : { status: "loading" };
}

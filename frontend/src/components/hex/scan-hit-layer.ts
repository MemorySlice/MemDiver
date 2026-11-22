import { placeRow, type HexPlace, type WireInt } from "@/api/lossless-json";
import { applyAnnotations, type AnnotationEntry } from "@/utils/apply-hits";
import { useHexStore, type HexViewMode, type HighlightRegion } from "@/stores/hex-store";
import type { HighlightLayerId, KnownHighlightKind } from "@/utils/highlight-types";

/**
 * Shared highlight layer for scanner hits (key finders, YARA, the next scanner):
 * place each hit in the viewer, paint it as one registry kind, and jump to it.
 * A scanner supplies only a {@link HitLayerSpec}.
 */

/** The fields every scanner hit row carries (backend `addr` is in the scanned view). */
export interface ScanHitRow {
  addr: WireInt;
  space: string;
  length: number;
  vas_offset?: number;
}

/** What makes one scanner's highlight layer its own. */
export interface HitLayerSpec<R extends ScanHitRow> {
  /** The registry kind (and owning layer) every hit paints as. */
  kind: KnownHighlightKind & HighlightLayerId;
  /** Prefix of the per-hit annotation id. */
  idPrefix: string;
  /** The cell tooltip of one hit. */
  label: (row: R) => string;
}

const asView = (view: string): HexViewMode | undefined =>
  view === "raw" || view === "vas" || view === "va" ? view : undefined;

/** A viewer offset as a scan-request address: `va` offsets are rebased by the span start. */
export function scanAddressOf(offset: number, scanView: string, vaSpanStart: number): number | null {
  const addr = scanView === "va" ? offset + vaSpanStart : offset;
  return Number.isSafeInteger(addr) && addr >= 0 ? addr : null;
}

/** Where `row` lands in the viewer now, or `null` when the address is not exact. */
export function placeHit(row: ScanHitRow, scanView: string): HexPlace | null {
  const hex = useHexStore.getState();
  return placeRow(row, scanView, hex.vaSpanStart, hex.availableViews);
}

/** Every placeable hit as a highlight region of `spec.kind` spanning the whole hit. */
export function planHitHighlights<R extends ScanHitRow>(
  rows: readonly R[], scanView: string, vaSpanStart: number, dumpPath: string, spec: HitLayerSpec<R>,
): { regions: HighlightRegion[]; skipped: number } {
  const regions: HighlightRegion[] = [];
  const availableViews = useHexStore.getState().availableViews;
  rows.forEach((row, n) => {
    const place = placeRow(row, scanView, vaSpanStart, availableViews);
    if (place === null) return;
    const entry: AnnotationEntry = {
      id: `${spec.idPrefix}:${n}`, kind: spec.kind, label: spec.label(row),
      length: row.length,
      locations: [{ space: row.space, value: Number(row.addr), offset: place.offset }],
    };
    regions.push(...applyAnnotations([entry], {
      space: row.space, toOffset: (loc) => loc.offset as number,
      dumpPath, view: asView(place.view) as HexViewMode,
    }));
  });
  return { regions, skipped: rows.length - regions.length };
}

/** Paint `regions` as `kind`'s layer, replacing its earlier hits and keeping every other layer. */
export function paintHitLayer(kind: HighlightLayerId, regions: readonly HighlightRegion[]): void {
  useHexStore.getState().replaceHighlightsOfKind(kind, regions);
}

/** Put the viewer on a hit: its view, the cursor, and the hit bytes selected. */
export function goToHitRow(row: ScanHitRow, scanView: string): boolean {
  const hex = useHexStore.getState();
  const place = placeHit(row, scanView);
  if (place === null) return false;
  if (place.view !== hex.viewMode) hex.showView(place.view);
  hex.scrollToOffset(place.offset);
  hex.selectRange(place.offset, place.offset + Math.max(row.length, 1) - 1);
  return true;
}

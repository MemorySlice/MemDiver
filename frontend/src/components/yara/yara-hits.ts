import type { YaraHitRow } from "@/api/yara";
import {
  goToHitRow, paintHitLayer, planHitHighlights, type HitLayerSpec,
} from "@/components/hex/scan-hit-layer";
import type { HighlightRegion } from "@/stores/hex-store";
import { useYaraStore } from "@/stores/yara-store";
import { HIGHLIGHT_LAYERS } from "@/utils/highlight-types";

/** The highlight kind of every YARA hit (a workbench kind with its own colour slot). */
export const YARA_HIT_KIND = HIGHLIGHT_LAYERS.yaraHits;

const YARA_HIT_LAYER: HitLayerSpec<YaraHitRow> = {
  kind: YARA_HIT_KIND, idPrefix: "yara", label: (row) => `${row.rule} ${row.string_id}`,
};

/** Every placeable hit as a `yara_hit` highlight region spanning the whole match. */
export function planYaraHighlights(
  rows: readonly YaraHitRow[], scanView: string, vaSpanStart: number, dumpPath: string,
): { regions: HighlightRegion[]; skipped: number } {
  return planHitHighlights(rows, scanView, vaSpanStart, dumpPath, YARA_HIT_LAYER);
}

/** Paint `regions`, replacing this panel's earlier highlights and keeping all others. */
export function paintYaraHits(regions: HighlightRegion[]): void {
  paintHitLayer(YARA_HIT_KIND, regions);
  useYaraStore.getState().setPainted(regions);
}

/** Put the viewer on a hit: its view, the cursor, and the matched bytes selected. */
export function goToYaraHit(row: YaraHitRow, scanView: string): boolean {
  return goToHitRow(row, scanView);
}

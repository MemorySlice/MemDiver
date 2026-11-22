import { useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { useHexStore } from "@/stores/hex-store";
import { selectHeapLayerEnabled, useHeapStore } from "@/stores/heap-store";
import { PAGE_STATE_ABSENCES } from "@/utils/absence-classes";
import { usePageStateTintsActive } from "@/hooks/usePageStateTintsActive";
import { buildHighlightLegend } from "./highlight-legend";
import { HeapLegend } from "./HeapLegend";
import { AbsenceLegend } from "./AbsenceLegend";

export function HexLegend() {
  const { t } = useTranslation("hex");
  const regions = useHexStore((s) => s.highlightedRegions);
  const dumpPath = useHexStore((s) => s.dumpPath);
  const heapLayerOn = useHeapStore(selectHeapLayerEnabled(dumpPath));
  const [collapsed, setCollapsed] = useState(false);
  // The single-dump grid tints FAILED / UNMAPPED / NOT_RESIDENT bytes in the
  // "va" view; without these entries those tints were a private notation.
  const pageStateTintsActive = usePageStateTintsActive();

  // Every range layer, counted and labelled from the highlight registry
  // (utils/highlight-types.ts): no per-kind case lives here.
  const entries = useMemo(() => buildHighlightLegend(regions), [regions]);

  if (entries.length === 0 && !heapLayerOn && !pageStateTintsActive) return null;

  return (
    <div className="flex items-center gap-1 px-2 py-0.5 border-b border-[var(--md-border)] text-[10px] md-text-secondary">
      <button
        onClick={() => setCollapsed(!collapsed)}
        className="hover:bg-[var(--md-bg-hover)] rounded px-0.5"
        title={collapsed ? t("legend.show") : t("legend.hide")}
      >
        {collapsed ? "\u25B6" : "\u25BC"}
      </button>
      {!collapsed && (
        <div className="flex items-center gap-2 flex-wrap">
          {entries.map((entry) => (
            <span key={entry.id} data-testid={entry.testId} data-highlight-id={entry.id}
              className="flex items-center gap-1">
              <span
                className={`inline-block w-3 h-3 rounded-sm ${entry.swatchClass}`}
                style={{ background: entry.swatchColor }}
              />
              <span>{t(entry.labelKey, entry.labelParams)}</span>
              <span className="md-text-muted">({entry.count})</span>
            </span>
          ))}
          {heapLayerOn && dumpPath && <HeapLegend dumpPath={dumpPath} />}
          {pageStateTintsActive && (
            <span data-testid="hex-page-state-legend" className="flex items-center gap-2">
              <AbsenceLegend pageStates kinds={PAGE_STATE_ABSENCES} />
            </span>
          )}
        </div>
      )}
    </div>
  );
}

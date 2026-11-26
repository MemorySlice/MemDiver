import { heapUnit, useHeapAllocator } from "@/components/heap/heap-vocabulary";
/**
 * The heap-mode bottom panel: chunk table, size histogram and free-list tree
 * on the left, the selected chunk's inspector on the right, and the heap role
 * legend on top.
 */

import { useState } from "react";
import { useTranslation } from "react-i18next";

import { SegmentedControl } from "@/components/common/SegmentedControl";
import { HeapLegend } from "@/components/hex/HeapLegend";
import { useHeapOverviewData } from "@/hooks/useHeapData";
import { selectHeapDump, useHeapStore } from "@/stores/heap-store";
import { HeapChunkInspector } from "./HeapChunkInspector";
import { HeapChunkTable } from "./HeapChunkTable";
import { HeapFreeLists } from "./HeapFreeLists";
import { HeapSizeHistogram } from "./HeapSizeHistogram";

type HeapView = "chunks" | "histogram" | "freeLists";
const HEAP_VIEWS: readonly HeapView[] = ["chunks", "histogram", "freeLists"];

interface Props {
  dumpPath: string;
}

export function HeapPanel({ dumpPath }: Props) {
  const { t } = useTranslation("heap");
  const unit = heapUnit(useHeapAllocator(dumpPath));
  const [view, setView] = useState<HeapView>("chunks");
  useHeapOverviewData(dumpPath);

  if (!dumpPath) {
    return <p className="p-3 text-sm md-text-muted">{t("overview.noDump")}</p>;
  }

  return (
    <div className="h-full flex flex-col min-h-0" data-testid="heap-panel">
      <div className="flex flex-wrap items-center gap-3 px-3 py-1 border-b border-[var(--md-border)] text-xs">
        <SegmentedControl
          aria-label={t("panels.views")}
          selected={view}
          onSelect={(id) => setView(id as HeapView)}
          options={HEAP_VIEWS.map((id) => ({ id, label: id === "chunks" ? t(`vocabulary.units.${unit}.many`) : t(`panels.${id}`), testId: `heap-view-${id}` }))}
        />
        <HeapLegend dumpPath={dumpPath} />
      </div>
      <div className="flex-1 flex flex-wrap lg:flex-nowrap min-h-0 overflow-auto">
        <div className="flex-1 min-w-0 min-h-36 lg:min-h-0 overflow-auto">
          {view === "chunks" && <HeapChunkTable dumpPath={dumpPath} />}
          {view === "histogram" && <HistogramView dumpPath={dumpPath} />}
          {view === "freeLists" && <HeapFreeLists dumpPath={dumpPath} />}
        </div>
        {view === "chunks" && <aside className="hidden xl:flex flex-col w-64 shrink-0 min-h-0 overflow-auto border-l border-[var(--md-border)]">
          <section aria-label={t("panels.histogram")} className="border-b border-[var(--md-border)]">
            <h4 className="px-3 pt-2 text-xs font-semibold">{t("panels.histogram")}</h4>
            <HistogramView dumpPath={dumpPath} />
          </section>
          <section aria-label={t("panels.freeLists")}>
            <h4 className="px-3 pt-2 text-xs font-semibold">{t("panels.freeLists")}</h4>
            <HeapFreeLists dumpPath={dumpPath} />
          </section>
        </aside>}
        <aside aria-label={t("vocabulary.inspector", { unit: t(`vocabulary.units.${unit}.title`) })} className="w-full lg:w-72 shrink-0 border-t lg:border-t-0 lg:border-l border-[var(--md-border)] overflow-auto md-bg-secondary">
          <HeapChunkInspector dumpPath={dumpPath} />
        </aside>
      </div>
    </div>
  );
}

function HistogramView({ dumpPath }: Props) {
  const { t } = useTranslation("heap");
  const unit = heapUnit(useHeapAllocator(dumpPath));
  const buckets = useHeapStore((s) => selectHeapDump(dumpPath)(s).summary?.size_histogram);
  const status = useHeapStore((s) => selectHeapDump(dumpPath)(s).summaryStatus);
  const error = useHeapStore((s) => selectHeapDump(dumpPath)(s).summaryError);
  if (error) return <p role="alert" className="p-2 text-xs md-text-error">{error}</p>;
  if (!buckets) {
    return (
      <p role="status" className="p-2 text-xs md-text-muted">
        {status === "loading" ? t("overview.loading") : t("histogram.empty")}
      </p>
    );
  }
  return <HeapSizeHistogram buckets={buckets} units={t(`vocabulary.units.${unit}.many`)} />;
}

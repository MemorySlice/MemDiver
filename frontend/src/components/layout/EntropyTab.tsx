import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { ENTROPY_ENVELOPE_BUCKETS, getEntropy } from "@/api/client";
import type { EntropyData } from "@/api/types";
import { EntropyChart } from "@/components/charts/EntropyChart";
import { preloadEntropyChart } from "@/components/charts/entropy-chart-loaders";
import { useDumpStore } from "@/stores/dump-store";
import { notifyError } from "@/utils/errorNotifier";

/**
 * The bottom bar's entropy tab: owns its fetch and refine state (moved
 * verbatim out of `BottomTabs`). It stays mounted, hidden, once shown so
 * returning to the tab does not rebuild the chart; `active` says whether it is
 * the visible tab.
 */
export function EntropyTab({ dumpPath, active }: { dumpPath: string; active: boolean }) {
  const { t } = useTranslation("layout");
  const [entropyData, setEntropyData] = useState<EntropyData | null>(null);
  const [entropyLoading, setEntropyLoading] = useState(false);
  // The dump path whose entropy was last requested; fetched at most once per path.
  const [entropyPath, setEntropyPath] = useState("");
  // Progressive loading: a sampled profile renders first, then a follow-up
  // full-resolution request replaces it ("refining"); "refineFailed" keeps
  // the sampled chart and says so.
  const [entropyRefine, setEntropyRefine] = useState<"idle" | "refining" | "refineFailed">("idle");

  // Request entropy the first time the tab is shown for a dump; the loading
  // flag is raised here so the fetch effect below only does the I/O.
  if (active && dumpPath && entropyPath !== dumpPath) {
    setEntropyPath(dumpPath);
    setEntropyLoading(true);
    setEntropyRefine("idle");
  }

  useEffect(() => {
    if (!entropyPath) return;
    let cancelled = false;
    // Aborts an in-flight full-resolution refinement once the dump changes.
    const refineAbort = new AbortController();
    const key = useDumpStore.getState().getKeyMaterialByPath(entropyPath);
    const refine = () => {
      setEntropyRefine("refining");
      getEntropy(entropyPath, 0, 0, key, {
        resolution: "full",
        buckets: ENTROPY_ENVELOPE_BUCKETS,
        signal: refineAbort.signal,
      })
        .then((full) => {
          if (cancelled) return;
          setEntropyData(full);
          setEntropyRefine("idle");
        })
        .catch(() => { if (!cancelled) setEntropyRefine("refineFailed"); });
    };
    // Fetch the chart code in parallel with the data, not after it.
    void preloadEntropyChart();
    getEntropy(entropyPath, 0, 0, key, { buckets: ENTROPY_ENVELOPE_BUCKETS })
      .then((d) => {
        if (cancelled) return;
        setEntropyData(d);
        if (d?.full_resolution_available && d.resolution !== "full") refine();
      })
      .catch((err) => {
        if (!cancelled) setEntropyData(null);
        notifyError(
          t("entropyFetchFailed", { error: err instanceof Error ? err.message : String(err) }),
          "entropy",
          { severity: "warning" },
        );
      })
      .finally(() => { if (!cancelled) setEntropyLoading(false); });
    return () => {
      cancelled = true;
      refineAbort.abort();
    };
  }, [entropyPath, t]);

  // Plotly's responsive handler skips hidden plots, so nudge it to re-measure
  // in case the layout changed while the tab was hidden.
  useEffect(() => {
    if (active) window.dispatchEvent(new Event("resize"));
  }, [active]);

  return (
    <div aria-live="polite" hidden={!active} data-testid="entropy-panel">
      {!dumpPath ? (
        <p className="p-3 text-sm md-text-muted">{t("loadDumpForEntropy")}</p>
      ) : entropyLoading ? (
        <p className="p-3 text-sm md-text-muted">{t("loadingEntropy")}</p>
      ) : entropyData ? (
        <>
          {entropyRefine === "refining" && (
            <p role="status" data-testid="entropy-refining" className="px-3 pt-2 text-xs md-text-muted">
              {t("entropyRefining")}
            </p>
          )}
          {entropyRefine === "refineFailed" && (
            <p role="status" data-testid="entropy-refine-failed" className="px-3 pt-2 text-xs md-text-warning">
              {t("entropyRefineFailed")}
            </p>
          )}
          <EntropyChart data={entropyData} />
        </>
      ) : (
        <p className="p-3 text-sm md-text-muted">{t("entropyLoadFailed")}</p>
      )}
    </div>
  );
}

import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { getVasRegions } from "@/api/client";
import type { VasEntry } from "@/components/charts/types";
import { VasChart } from "@/components/charts/VasChart";
import { useDumpStore } from "@/stores/dump-store";
import { notifyError } from "@/utils/errorNotifier";

/**
 * The bottom bar's VAS tab: owns its fetch state (moved verbatim out of
 * `BottomTabs`). It stays mounted once shown so the regions fetched for a dump
 * are kept while other tabs are open, and draws nothing while `active` is false.
 */
export function VasTab({ dumpPath, active }: { dumpPath: string; active: boolean }) {
  const { t } = useTranslation("layout");
  // VAS entries are tagged with the dump path they were fetched for, so the
  // chart never briefly renders a previous dump's regions while the new
  // dump's fetch is still in flight (there is no VAS loading placeholder).
  const [vasData, setVasData] = useState<{ path: string; entries: VasEntry[] }>({
    path: "",
    entries: [],
  });
  const vasPathRef = useRef("");

  useEffect(() => {
    if (!active || !dumpPath) return;
    if (vasPathRef.current === dumpPath) return;
    vasPathRef.current = dumpPath;
    let cancelled = false;
    let settled = false;
    getVasRegions(dumpPath, useDumpStore.getState().getKeyMaterialByPath(dumpPath))
      .then((d) => { if (!cancelled) setVasData({ path: dumpPath, entries: d.vas_entries }); })
      .catch((err) => {
        if (!cancelled) setVasData({ path: dumpPath, entries: [] });
        notifyError(
          t("vasFetchFailed", { error: err instanceof Error ? err.message : String(err) }),
          "vas",
          { severity: "warning" },
        );
      })
      .finally(() => { settled = true; });
    return () => {
      cancelled = true;
      // A fetch cancelled before it settled stored nothing, so the next run
      // must fetch again. This tab mounts on first show, so StrictMode's
      // mount -> cleanup -> mount otherwise left the chart at "No VAS data".
      if (!settled) vasPathRef.current = "";
    };
  }, [active, dumpPath, t]);

  if (!active) return null;
  return <VasChart entries={vasData.path === dumpPath ? vasData.entries : []} />;
}

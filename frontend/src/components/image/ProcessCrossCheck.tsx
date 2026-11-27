import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";

import { listImageProcesses, type ProcessList, type ProcessSource } from "@/api/image";
import { Modal } from "@/components/common/Modal";
import { downloadCsv } from "@/utils/download-csv";

const SOURCES = ["pslist", "pstree", "psscan", "pidhashtable"] as const;
const ROW_LIMIT = 2000;
type Presence = "present" | "absent" | "unknown";

function complete(result: PromiseSettledResult<ProcessList>): boolean {
  return result.status === "fulfilled" && !result.value.truncated && !result.value.stop_reason
    && result.value.count < ROW_LIMIT;
}

export function ProcessCrossCheck({ viewPath, onClose, inline = false }: { viewPath: string; onClose: () => void; inline?: boolean }) {
  const { t } = useTranslation("image");
  const [results, setResults] = useState<PromiseSettledResult<ProcessList>[] | null>(null);
  const [onlyDisagreements, setOnlyDisagreements] = useState(false);

  const [query, setQuery] = useState("");
  const [revision, setRevision] = useState(0);

  useEffect(() => {
    let current = true;
    void Promise.allSettled(SOURCES.map((source) => listImageProcesses(viewPath, ROW_LIMIT, source)))
      .then((inventories) => { if (current) setResults(inventories); });
    return () => { current = false; };
  }, [viewPath, revision]);

  const processes = new Map<number, { comm: string; sources: Set<ProcessSource> }>();
  results?.forEach((entry, index) => {
    if (entry.status !== "fulfilled") return;
    for (const row of entry.value.processes) {
      const process = processes.get(row.pid) ?? { comm: row.comm, sources: new Set<ProcessSource>() };
      process.sources.add(SOURCES[index]);
      processes.set(row.pid, process);
    }
  });
  const rows = Array.from(processes.entries()).sort(([left], [right]) => left - right).map(([pid, row]) => {
    const bySource = SOURCES.map((source, index): Presence => {
      if (row.sources.has(source)) return "present";
      const entry = results?.[index];
      return entry && complete(entry) ? "absent" : "unknown";
    });
    return { pid, comm: row.comm, bySource, disagrees: bySource.includes("absent") };
  });
  const search = query.trim().toLowerCase();
  const matching = rows.filter(({ pid, comm }) => String(pid).includes(search) || comm.toLowerCase().includes(search));
  const disagreements = matching.filter((row) => row.disagrees);
  const visible = onlyDisagreements ? disagreements : matching;

  function exportRows() {
    downloadCsv("process-cross-check.csv", [
      ["PID", "Process", ...SOURCES],
      ...visible.map(({ pid, comm, bySource }) => [pid, comm, ...bySource]),
    ]);
  }

  const incomplete = results?.flatMap((entry, i) => complete(entry) ? [] : [SOURCES[i]]) ?? [];

  const content = results === null ? <p role="status">{t("processes.loading")}</p> : <div className="space-y-3 text-sm">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p role="status" className="md-text-secondary">{t("processes.crossCheckCount", { shown: visible.length, total: rows.length })}</p>
        <div className="flex flex-wrap items-center gap-2">
          <button type="button" aria-pressed={onlyDisagreements}
            className="rounded border border-[var(--md-border)] px-2 py-1 aria-pressed:bg-[color-mix(in_srgb,var(--md-accent-orange)_18%,transparent)]"
            onClick={() => setOnlyDisagreements(!onlyDisagreements)}>
            {t("processes.onlyDisagreements")} · {disagreements.length}
          </button>
          <input type="search" aria-label={t("processes.crossCheckFilter")} placeholder={t("processes.crossCheckFilter")}
            value={query} onChange={(event) => setQuery(event.target.value)}
            className="w-40 rounded border border-[var(--md-border)] px-2 py-1" />
          <button type="button" className="rounded border border-[var(--md-border)] px-2 py-1" onClick={() => {
            setResults(null);
            setRevision((previous) => previous + 1);
          }}>{t("processes.crossCheckRerun")}</button>
          <button type="button" className="rounded border border-[var(--md-border)] px-2 py-1 disabled:opacity-50"
            disabled={visible.length === 0} onClick={exportRows}>{t("processes.crossCheckExport")}</button>
        </div>
      </div>
      {incomplete.length > 0 && <p role="status" className="md-text-warning">{t("processes.crossCheckIncomplete", { sources: incomplete.join(", ") })}</p>}
      <div className="overflow-auto">
        <table className="w-full min-w-[560px] text-left text-xs">
          <thead className="border-b border-[var(--md-border)] md-bg-secondary">
            <tr>
              <th scope="col" className="p-2">PID</th>
              <th scope="col" className="p-2">{t("processes.col.comm")}</th>
              {SOURCES.map((source) => <th key={source} scope="col" className="p-2 font-mono">{source}</th>)}
            </tr>
          </thead>
          <tbody>
            {visible.map(({ pid, comm, bySource, disagrees }) => <tr key={pid}
              className={disagrees ? "md-bg-warning-subtle" : "border-b border-[var(--md-border)]"}>
              <th scope="row" className="p-2 font-mono font-medium">{pid}</th>
              <td className="p-2">{comm}</td>
              {bySource.map((presence, i) => <td key={SOURCES[i]} className="p-2">{t(`processes.presence.${presence}`)}</td>)}
            </tr>)}
          </tbody>
        </table>
      </div>
      {visible.length === 0 && <p className="md-text-secondary">{t("processes.crossCheckEmpty")}</p>}
    </div>;
  if (!inline) return <Modal title={t("processes.crossCheckTitle")} onClose={onClose} wide topAligned>{content}</Modal>;
  return <section className="space-y-3 p-3" aria-label={t("processes.crossCheckTitle")}>
    <div className="flex justify-between gap-2">
      <h3 className="text-sm font-semibold">{t("processes.crossCheckTitle")}</h3>
      <button type="button" className="rounded border border-[var(--md-border)] px-2 text-xs" onClick={onClose}>{t("common:close")}</button>
    </div>
    {content}
  </section>;
}

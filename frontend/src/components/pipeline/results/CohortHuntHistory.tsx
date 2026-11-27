import { useEffect, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";

import { listCohortHuntRuns, type CohortHuntRun } from "@/api/pipeline";
import { useAppStore } from "@/stores/app-store";
import { usePipelineStore } from "@/stores/pipeline-store";

export function CohortHuntHistory() {
  const { t } = useTranslation("pipeline");
  const folder = useAppStore((state) => state.captureFolder);
  const taskId = usePipelineStore((state) => state.taskId);
  const status = usePipelineStore((state) => state.status);
  const sourcePaths = usePipelineStore((state) => state.form.sourcePaths);
  const paths = useMemo(() => folder?.extraction_pending ? [] : folder
    ? folder.captures.filter((entry) => entry.selected && !entry.excluded)
      .map((entry) => entry.extraction_path ?? entry.path)
    : sourcePaths, [folder, sourcePaths]);
  const [result, setResult] = useState<{ paths: string[]; runs: CohortHuntRun[]; failed: boolean }>();
  useEffect(() => {
    if (!paths.length) return;
    let current = true;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const refresh = () => void listCohortHuntRuns(paths).then(({ runs }) => {
      if (!current) return;
      setResult({ paths, runs, failed: false });
      if (runs.some((run) => run.status === "pending" || run.status === "running")) {
        timer = setTimeout(refresh, 5000);
      }
    }).catch(() => {
      if (current) setResult({ paths, runs: [], failed: true });
    });
    refresh();
    return () => { current = false; clearTimeout(timer); };
  }, [paths, taskId, status]);

  const current = result?.paths === paths ? result : null;
  const viewingLiveRun = status === "pending" || status === "running";
  const runs = current?.runs ?? [];
  return <section aria-label={t("history.title")} className="space-y-2 p-3 text-xs">
    <h2 className="text-sm font-semibold">{t("panel.title")}</h2>
    <h3 className="font-medium md-text-secondary">{t("history.title")}</h3>
    {current?.failed && <p role="status" className="md-text-secondary">{t("history.unavailable")}</p>}
    {!paths.length && <p className="md-text-secondary">{t("history.chooseCaptures")}</p>}
    {current && !current.failed && !runs.length && <p className="md-text-secondary">{t("history.empty")}</p>}
    {runs.length > 0 && <ul className="space-y-1">
      {runs.map((run) => <li key={run.task_id}>
        <button type="button" aria-current={taskId === run.task_id ? "true" : undefined}
          disabled={viewingLiveRun && taskId !== run.task_id}
          onClick={() => {
            if (taskId !== run.task_id) usePipelineStore.getState().setTaskId(run.task_id);
          }}
          className="md-panel flex w-full flex-wrap justify-between gap-1 rounded-md p-2 text-left hover:bg-[var(--md-bg-hover)]! aria-current:border-[var(--md-accent-blue)]! disabled:opacity-50">
          <span className="font-mono">{run.task_id.slice(0, 8)}</span>
          <strong>{t(`history.status.${run.status}`)}</strong>
          <time className="w-full md-text-secondary" dateTime={new Date(run.created_at * 1000).toISOString()}>
            {new Date(run.created_at * 1000).toLocaleString()}
          </time>
        </button>
      </li>)}
    </ul>}
  </section>;
}

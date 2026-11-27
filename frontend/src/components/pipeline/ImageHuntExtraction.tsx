import { useCallback, useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";

import { getTask } from "@/api/client";
import { startCaptureFolderJob, startExtractFolderJob, type CaptureFolderResult, type ExtractFolderResult } from "@/api/image";
import { getTaskPayload } from "@/api/lossless-json";
import type { CaptureFolderSession } from "@/api/types";
import { JobStatus } from "@/components/image/JobStatus";
import { useImageJob } from "@/components/image/useImageJob";
import { useAppStore } from "@/stores/app-store";
import { useDumpStore } from "@/stores/dump-store";
import { usePipelineStore } from "@/stores/pipeline-store";
import { formatBytes } from "@/utils/format-bytes";
import { baseName } from "@/utils/path";

const button = "rounded-md border border-[var(--md-border)] px-3 py-1.5 hover:bg-[var(--md-bg-hover)] disabled:opacity-50";
type CaptureProgress = {
  status: "running" | "ready" | "failed";
  captured_bytes?: number;
  reused?: boolean;
  error?: string;
};

type Capture = CaptureFolderSession["captures"][number];

const eligible = (capture: Capture) => capture.pid != null && capture.check !== "incompatible" &&
  (!capture.contribution_issue || capture.contribution_issue.kind === "extraction_failed");
const included = (capture: Capture) => capture.selected && !capture.excluded;
const extracted = (capture: Capture) => capture.check === "ready" && !!capture.extraction_path && !!capture.view_path;

function openHuntInputs(folder: CaptureFolderSession) {
  const captures = folder.captures.filter(included);
  const paths = captures.flatMap((capture) => capture.extraction_path ? [capture.extraction_path] : []);
  if (captures.length < 2 || !captures.every(extracted) || paths.length !== captures.length) return;
  const dumps = useDumpStore.getState();
  const ids = paths.map((path, index) => dumps.addDump({ path, name: baseName(captures[index].path), size: 0, format: "msl" }));
  dumps.setSelectedDumps(ids);
  dumps.setActiveDump(ids[0]);
  usePipelineStore.getState().updateForm({ sourcePaths: paths });
  useAppStore.getState().setCaptureFolder({ ...folder, extraction_pending: false, extraction_task_id: null });
}

export function ImageHuntExtraction({ folder }: { folder: CaptureFolderSession }) {
  const { t } = useTranslation("wizard");
  const [initialTask] = useState(folder.extraction_task_id);
  const task = useRef(initialTask);
  const [restoring, setRestoring] = useState(Boolean(initialTask));
  const [restoreError, setRestoreError] = useState(false);
  const [reviewPath, setReviewPath] = useState<string | null>(null);
  const review = useImageJob<CaptureFolderResult>();
  const reviewMatch = review.state.result?.captures.find((capture) => capture.path === reviewPath);
  const receiveResult = useCallback((result: ExtractFolderResult) => {
    const current = useAppStore.getState().captureFolder;
    if (!current?.extraction_pending || current.path !== folder.path ||
      !current.extraction_task_id || current.extraction_task_id !== task.current) return;
    const byPath = new Map(result.captures.map((row) => [row.path, row]));
    const failures: Record<string, string> = {};
    const captures = current.captures.map((capture): Capture => {
      const row = byPath.get(capture.path);
      if (!row || !included(capture)) return capture;
      if (row.error !== null || row.size !== capture.size ||
        (capture.mtime_ns != null && capture.mtime_ns !== row.mtime_ns) || capture.pid !== row.pid) {
        failures[capture.path] = row.error ?? t("imageFolder.huntExtractChanged");
        return { ...capture, check: "failed", extraction_path: null, view_path: null,
          captured_bytes: undefined, reused: undefined,
          contribution_issue: {
            kind: row.error === null || row.error_code === "capture_input_changed" ? "source_changed"
              : row.error_code === "capture_process_ambiguous" ? "preflight"
                : row.error_code === "capture_no_pages" ? "no_pages" : "extraction_failed",
            message: failures[capture.path],
          } };
      }
      return { ...capture, check: "ready", view_path: row.view_path, extraction_path: row.output_path, captured_bytes: row.captured_bytes, reused: row.reused, contribution_issue: null };
    });
    task.current = null;
    const updated = { ...current, captures, extraction_task_id: null };
    useAppStore.getState().setCaptureFolder(updated);
    if (Object.keys(failures).length === 0 && result.complete) openHuntInputs(updated);
  }, [folder.path, t]);
  const [progress, setProgress] = useState<Record<string, CaptureProgress>>({});
  const job = useImageJob<ExtractFolderResult>(receiveResult, undefined, (extra) => {
    const item = (extra as { capture?: unknown } | null)?.capture;
    if (!item || typeof item !== "object") return;
    const capture = item as Partial<CaptureProgress> & { path?: unknown };
    const { path, status } = capture;
    if (typeof path !== "string" || !status || !["running", "ready", "failed"].includes(status)) return;
    setProgress((current) => ({ ...current, [path]: { ...capture, status } }));
  });
  const selected = folder.captures.filter(included);
  const pending = selected.filter((capture) => !extracted(capture));
  const busy = restoring || job.state.status === "running";
  const canExtract = selected.length >= 2 && selected.every(eligible) &&
    Boolean(folder.profile_path && folder.process_name && folder.executable_path);


  const attach = job.attach;
  useEffect(() => {
    const taskId = initialTask;
    if (!taskId) return;
    let active = true;
    void getTask(taskId).then(async (record) => {
      if (!active) return;
      if (record.kind !== "image" || record.params.job !== "extract_folder") throw new Error("unexpected task");
      if (record.status === "pending" || record.status === "running") {
        attach(taskId);
        return;
      }
      if (record.status !== "succeeded") throw new Error("extraction did not finish");
      const result = await getTaskPayload<ExtractFolderResult>(taskId);
      if (!result || !Array.isArray(result.captures)) throw new Error("missing extraction result");
      if (active) receiveResult(result);
    }).catch(() => {
      if (!active) return;
      const app = useAppStore.getState();
      if (app.captureFolder?.extraction_task_id === taskId) {
        app.setCaptureFolder({ ...app.captureFolder, extraction_task_id: null });
      }
      task.current = null;
      setRestoreError(true);
    }).finally(() => {
      if (active) setRestoring(false);
    });
    return () => { active = false; };
  }, [attach, initialTask, receiveResult]);

  const extract = (targets = pending) => {
    const isf = folder.profile_path;
    const processName = folder.process_name;
    const binaryPath = folder.executable_path;
    if (!canExtract || !isf || !processName || !binaryPath || !targets.length) return;
    setRestoreError(false);
    setProgress({});
    void job.start(async () => {
      const ticket = await startExtractFolderJob({
        path: folder.path, captures: targets.map((capture) => capture.path), isf,
        process_name: processName, binary_path: binaryPath, include_ambiguous: folder.include_ambiguous ?? false,
      });
      const app = useAppStore.getState();
      if (app.captureFolder === folder) {
        task.current = ticket.task_id;
        app.setCaptureFolder({ ...folder, extraction_task_id: ticket.task_id });
      }
      return ticket;
    });
  };

  const cancel = () => {
    task.current = null;
    void job.cancel();
    useAppStore.getState().setCaptureFolder({ ...folder, extraction_task_id: null });
  };

  return <section className="@container space-y-4 p-4 text-sm" aria-labelledby="hunt-image-extraction">
    <header className="space-y-1">
      <h2 id="hunt-image-extraction" className="text-lg font-semibold">{t("imageFolder.huntExtractTitle")}</h2>
      <p className="md-text-secondary">{t("imageFolder.huntExtractHint")}</p>
    </header>
    <ol aria-label={t("imageFolder.extractionTimeline")} className="grid gap-2 @min-[580px]:grid-cols-4">
      {(["extract", "consensus", "reduce", "verify"] as const).map((stage, index) => (
        <li key={stage} aria-current={index === 0 ? "step" : undefined}
          className={`rounded-lg border px-3 py-2 ${index === 0
            ? "border-[var(--md-accent-blue)] md-bg-selected" : "border-[var(--md-border)] md-bg-secondary"}`}>
          <p className="text-xs font-semibold">{t(`imageFolder.timeline.${stage}`)}</p>
          <p className="text-xs md-text-secondary">{index === 0
            ? busy ? t("imageFolder.extracting") : t("imageFolder.timeline.ready", { count: selected.length })
            : t("imageFolder.timeline.waiting")}</p>
        </li>
      ))}
    </ol>
    <div className="grid items-start gap-3 @min-[680px]:grid-cols-[minmax(0,1fr)_minmax(14rem,0.62fr)]">
      <div className="md-panel space-y-3 rounded-lg p-4">
        <dl className="grid gap-x-4 gap-y-1 text-xs sm:grid-cols-[max-content_minmax(0,1fr)]">
          <dt>{t("imageFolder.processName")}</dt><dd className="break-all font-mono">{folder.process_name}</dd>
          <dt>{t("imageFolder.binaryPath")}</dt><dd className="break-all font-mono">{folder.executable_path}</dd>
          <dt>{t("image:profile.isfLabel")}</dt><dd className="break-all font-mono">{folder.profile_path}</dd>
        </dl>
        {restoring && <p role="status">{t("imageFolder.huntExtractResuming")}</p>}
        {restoreError && <p role="alert" className="md-text-error">{t("imageFolder.huntExtractLost")}</p>}
        {!canExtract && <p className="md-text-secondary">{t("imageFolder.huntExtractNeedTwo")}</p>}
        <JobStatus state={job.state} label={t("imageFolder.extracting")} testId="image-folder-extract"
          onCancel={job.taskId ? cancel : undefined} />
        <button type="button" className={button} disabled={!canExtract || busy}
          onClick={() => pending.length ? extract() : openHuntInputs(folder)}>
          {pending.length ? t(job.state.status === "error" || restoreError || pending.some((capture) => capture.check === "failed")
            ? "imageFolder.huntExtractRetry" : "imageFolder.extract") : t("common:next")}
        </button>
      </div>
      <div className="md-panel rounded-lg p-4">
        <fieldset>
          <legend className="mb-2 font-semibold">{t("step.goal.captures")}</legend>
          <ul className="divide-y divide-[var(--md-border)]">
            {folder.captures.map((capture) => {
              const detail = busy && included(capture) ? progress[capture.path] : undefined;
              const issue = capture.contribution_issue;
              const state = !included(capture) ? "huntExtractExcluded"
                : !eligible(capture) ? "targetMismatch"
                  : detail?.status === "running" ? "huntExtractActive"
                    : detail?.status === "ready" || extracted(capture) ? "huntExtractReady"
                      : detail?.status === "failed" ? "huntExtractFailed"
                        : busy ? "huntExtractQueued"
                          : capture.check === "failed" ? "huntExtractFailed" : "huntExtractWaiting";
              return <li key={capture.path} className="py-2">
                <label className="flex items-center gap-2">
                  <input type="checkbox" checked={included(capture)} disabled={busy || (!included(capture) && !eligible(capture))}
                    onChange={(event) => {
                      const checked = event.target.checked;
                      useAppStore.getState().setCaptureFolder({
                        ...folder,
                        captures: folder.captures.map((entry) => entry.path === capture.path
                          ? { ...entry, selected: checked, excluded: !checked } : entry),
                      });
                    }} />
                  <span className="break-all font-mono">{baseName(capture.path)}</span>
                </label>
                <div className="flex flex-wrap items-center gap-x-2 pl-6 text-xs md-text-secondary">
                  <span>{formatBytes(capture.size)}</span>
                  {detail?.status === "ready" && typeof detail.captured_bytes === "number" && <span>{t(detail.reused ? "imageFolder.huntExtractReused" : "imageFolder.huntExtractCaptured", {
                    size: formatBytes(detail.captured_bytes),
                  })}</span>}
                </div>
                <p className="md-text-secondary pl-6 text-xs">{t(`imageFolder.${state}`, { pid: capture.pid })}</p>
                {(detail?.error || (issue && detail?.status !== "running" && detail?.status !== "ready")) && <p className="pl-6 text-xs md-text-error">
                  {detail?.error ?? t(`imageFolder.contribution.${issue?.kind}`, { detail: issue?.message ?? "" })}
                </p>}
                {!issue && !included(capture) && <p className="pl-6 text-xs md-text-secondary">
                  {t("imageFolder.excludedReason")}
                </p>}
                {!busy && capture.check === "failed" && included(capture) && canExtract &&
                  (!issue || issue.kind === "extraction_failed") &&
                  <button type="button" className={`${button} ml-6 mt-1 text-xs`} onClick={() => extract([capture])}>
                    {t("imageFolder.retryImage")}
                  </button>}
                {!busy && (issue?.kind === "source_changed" || issue?.kind === "preflight" || !eligible(capture)) &&
                  folder.profile_path && folder.process_name && folder.executable_path &&
                  <button type="button" className={`${button} ml-6 mt-1 text-xs`} disabled={review.state.status === "running"}
                    onClick={() => {
                      setReviewPath(capture.path);
                      void review.start(() => startCaptureFolderJob({
                        path: folder.path, isf: folder.profile_path ?? undefined,
                        process_name: folder.process_name ?? undefined, binary_path: folder.executable_path ?? undefined,
                        include_ambiguous: folder.include_ambiguous ?? false,
                      }));
                    }}>
                    {t("imageFolder.reviewTarget")}
                  </button>}
                {reviewPath === capture.path && <div className="ml-6 mt-2 rounded border p-2 text-xs">
                  <JobStatus state={review.state} label={t("imageFolder.reviewTarget")} testId="review-image-target" />
                  {review.state.status === "done" && <p>{reviewMatch?.error || (reviewMatch
                    ? t("imageFolder.reviewTargetResult", { pids: reviewMatch.pids.join(", ") || "—",
                      bytes: reviewMatch.page_availability ? formatBytes(reviewMatch.page_availability.captured) : "—" })
                    : t("imageFolder.reviewTargetMissing"))}</p>}
                  <p className="md-text-secondary">{t("imageFolder.reviewTargetNext")}</p>
                </div>}
              </li>;
            })}
          </ul>
        </fieldset>
      </div>
    </div>
  </section>;
}

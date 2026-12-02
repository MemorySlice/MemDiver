import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";

import type { Vol3Plugin } from "@/api/vol3";
import { ApiErrorHint } from "@/components/common/ApiErrorHint";
import { ExecExportList } from "./ExecExportList";
import { SynthExecResult } from "./SynthExecResult";
import { buttonClass, inputClass } from "./styles";
import {
  buildExecViewRequest, EXEC_VIEW_DEFAULT_TIMEOUT_S, EXEC_VIEW_MAX_TIMEOUT_S, timeoutProblem,
} from "./vol3-exec-view";
import { useVol3ExecView } from "./useVol3ExecView";

/**
 * Run a subprocess plugin (MemDiver's own, a case plugin, or any stock plugin by name) on the
 * image behind the active view, under stock `vol`. Subprocess plugins have no argument schema,
 * so the arguments are one free-form line. The view's ISF is the symbol directory unless the
 * collapsed override names another.
 */
export function Vol3ExecViewForm({ plugin, viewPath, pidScoped, caseDir, defaultArgs = "" }: {
  plugin: Vol3Plugin;
  /** The view the run targets (see `execViewTarget`). */
  viewPath: string;
  /** The run targets a process view, so the backend adds `--pid`. */
  pidScoped: boolean;
  /** The open case: a `case` plugin runs from its registered-plugin folder. */
  caseDir?: string;
  /** The argument line the form starts with (an image view pre-fills the selected `--pid`). */
  defaultArgs?: string;
}) {
  const { t } = useTranslation("vol3");
  const [args, setArgs] = useState(defaultArgs);
  const [symbolDirs, setSymbolDirs] = useState("");
  const [timeoutS, setTimeoutS] = useState(String(EXEC_VIEW_DEFAULT_TIMEOUT_S));
  const [asJob, setAsJob] = useState(true);
  const { state, run, cancel, reset, errorCode } = useVol3ExecView();
  // Leaving (another plugin or target, another tab, closing the panel) must not leave a vol process
  // running on the server for up to 15 minutes: `reset` cancels the followed job.
  useEffect(() => reset, [reset]);
  const timeoutIssue = timeoutProblem(timeoutS);
  const running = state.status === "running" || state.status === "cancelling";
  const result = state.result;
  const pct = state.pct === null ? null : Math.round(state.pct * 100);

  const start = () => void run(buildExecViewRequest({
    plugin: plugin.name, viewPath, args, symbolDirs, timeoutS, asJob,
    caseDir: plugin.source === "case" ? caseDir : undefined,
  }));

  return (
    <section className="space-y-2" data-testid="vol3-exec-view-form" aria-label={t("execView.title")}>
      <p className="font-medium">{t("execView.title", { plugin: plugin.name })}</p>
      <p className="md-text-muted">{t("execView.hint")}</p>
      {pidScoped && <p className="md-text-muted" data-testid="vol3-exec-view-pid-note">{t("execView.pidScoped")}</p>}
      <p className="font-mono md-text-secondary break-all" data-testid="vol3-exec-view-target">{viewPath}</p>
      <label className="block space-y-0.5"><span className="md-text-secondary">{t("exec.args")}</span>
        <input type="text" className={`${inputClass} font-mono`} value={args}
          placeholder={t("execView.argsPlaceholder")}
          onChange={(e) => setArgs(e.target.value)} data-testid="vol3-exec-view-args" /></label>
      <details data-testid="vol3-exec-view-symbols">
        <summary className="cursor-pointer md-text-secondary">{t("execView.symbolOverride")}</summary>
        <p className="md-text-muted">{t("execView.symbolOverrideHint")}</p>
        <textarea rows={2} className={`${inputClass} font-mono`} value={symbolDirs} aria-label={t("execView.symbolOverride")}
          onChange={(e) => setSymbolDirs(e.target.value)} data-testid="vol3-exec-view-symbol-dirs" />
      </details>
      <div className="grid grid-cols-2 gap-2">
        <label className="space-y-0.5"><span className="md-text-secondary">{t("execView.timeout")}</span>
          <input type="text" className={inputClass} value={timeoutS}
            onChange={(e) => setTimeoutS(e.target.value)} data-testid="vol3-exec-view-timeout"
            aria-invalid={timeoutIssue === "invalid"} />
          {timeoutIssue && <span role={timeoutIssue === "invalid" ? "alert" : "status"} data-testid="vol3-exec-view-timeout-note"
            style={timeoutIssue === "invalid" ? { color: "var(--md-accent-red)" } : undefined}>
            {t(`execView.timeout${timeoutIssue === "invalid" ? "Invalid" : "Clamped"}`, { max: EXEC_VIEW_MAX_TIMEOUT_S })}</span>}
        </label>
        <label className="flex items-end gap-1 pb-1"><input type="checkbox" checked={asJob}
          onChange={(e) => setAsJob(e.target.checked)} data-testid="vol3-exec-view-async" />
          <span>{t("run.async")}</span></label>
      </div>
      <div className="flex gap-2">
        <button type="button" className={buttonClass} disabled={running || timeoutIssue === "invalid"} onClick={start}
          data-testid="vol3-exec-view-run">{running ? t("exec.busy") : t("execView.run")}</button>
        {state.status === "running" && state.taskId && <button type="button" className={buttonClass}
          onClick={() => void cancel()} data-testid="vol3-exec-view-cancel">{t("run.cancel")}</button>}
      </div>
      {state.status === "running" && (
        <p role="status" data-testid="vol3-exec-view-progress">
          {state.msg ?? t("execView.running", { plugin: plugin.name })}{pct !== null && ` ${t("run.progress", { pct })}`}</p>
      )}
      {state.status === "cancelled" && <p role="status">{t("run.cancelled")}</p>}
      {state.status === "error" && (
        <>
          <p role="alert" data-testid="vol3-exec-view-error" style={{ color: "var(--md-accent-red)" }}>
            {errorCode ? `${errorCode}: ${state.error}` : state.error}</p>
          <ApiErrorHint code={errorCode} />
        </>
      )}
      {result && (
        <>
          <SynthExecResult result={result} />
          <ExecExportList exports={result.exports} />
          <p className="md-text-muted break-all" data-testid="vol3-exec-view-facts">
            {t("execView.facts", { seconds: result.elapsed_s.toFixed(1), source: t(`execView.symbolSource.${result.view.symbol_source}`) })}
            {result.view.pid !== null && ` ${t("execView.factsPid", { pid: result.view.pid })}`}
          </p>
          <pre className="text-[10px] p-1 rounded border border-[var(--md-border)] overflow-auto max-h-24 whitespace-pre-wrap break-all"
            data-testid="vol3-exec-view-command">{result.vol_command}</pre>
        </>
      )}
    </section>
  );
}

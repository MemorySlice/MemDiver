import { useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";

import { ApiErrorHint } from "@/components/common/ApiErrorHint";
import { useImageViewFacts, viewFactsOf } from "@/hooks/useImageViewFacts";
import { useVol3ExecView } from "@/components/vol3/useVol3ExecView";
import { useImageStore } from "@/stores/image-store";
import { useSelectionStore } from "@/stores/selection-store";
import { ImageOnlyGroupCard } from "./ImageOnlyGroupCard";
import {
  caseDirOfView, processPluginFor, processesOfPslist, siblingGroupsOf, supportsSiblingDiscovery,
  type ImageOnlyProcess,
} from "./image-only";

const buttonClass =
  "px-2 py-1 text-xs rounded border border-[var(--md-border)] hover:bg-[var(--md-bg-hover)] disabled:opacity-40";
const inputClass =
  "w-full px-2 py-1 text-xs rounded border border-[var(--md-border)] bg-[var(--md-bg-secondary)]";

/** The pslist run of *viewPath*: a job, so a slow first symbol load cannot time out. */
const processListRequest = (plugin: string, viewPath: string) =>
  ({ plugin, view_path: viewPath, async: true, timeout_s: 900 });

/**
 * The OS family of the view's ISF, from the view facts: `undefined` while they load,
 * `null` when it is unknown (no readable ISF, a failed request, or an older server).
 */
function useViewOsFamily(viewPath: string): string | null | undefined {
  const facts = useImageViewFacts(viewPath);
  if (facts.status === "idle" || facts.status === "loading") return undefined;
  return viewFactsOf(facts)?.os_family ?? null;
}

/** The image section: what the image view is and why there is no hex view. */
function ImageOnlySummary({ imagePath, isf, viewPath }: { imagePath: string; isf: string; viewPath: string }) {
  const { t } = useTranslation("image");
  return (
    <section className="space-y-1" data-testid="image-only-summary">
      <h3 className="font-semibold">{t("imageOnly.title")}</h3>
      <p className="md-text-secondary" data-testid="image-only-notice">{t("imageOnly.notice")}</p>
      <dl className="grid grid-cols-[auto_1fr] gap-x-2 font-mono break-all">
        <dt className="md-text-muted">{t("imageOnly.image")}</dt><dd>{imagePath}</dd>
        <dt className="md-text-muted">{t("imageOnly.isf")}</dt><dd>{isf || "—"}</dd>
        <dt className="md-text-muted">{t("imageOnly.view")}</dt><dd>{viewPath}</dd>
      </dl>
    </section>
  );
}

/** The `windows.pslist` rows: read-only, each with "Run a plugin on this pid". */
function ImageOnlyProcessTable({ processes, onRunOnPid }: {
  processes: ImageOnlyProcess[]; onRunOnPid: (pid: number) => void;
}) {
  const { t } = useTranslation("image");
  const [filter, setFilter] = useState("");
  const needle = filter.trim().toLowerCase();
  const shown = needle ? processes.filter((p) => p.name.toLowerCase().includes(needle) || String(p.pid) === needle) : processes;
  return (
    <div className="space-y-1">
      <input className={inputClass} value={filter} placeholder={t("imageOnly.filter")} aria-label={t("imageOnly.filter")}
        onChange={(e) => setFilter(e.target.value)} data-testid="image-only-process-filter" />
      <div className="max-h-72 overflow-auto">
        <table className="w-full text-[11px] border-collapse" data-testid="image-only-process-table">
          <caption className="sr-only">{t("imageOnly.processesCaption")}</caption>
          <thead>
            <tr className="md-text-muted text-left border-b border-[var(--md-border)]">
              <th scope="col" className="py-1 pr-2 font-medium">{t("siblings.col.pid")}</th>
              <th scope="col" className="py-1 pr-2 font-medium">{t("imageOnly.ppid")}</th>
              <th scope="col" className="py-1 pr-2 font-medium">{t("siblings.col.comm")}</th>
              <th scope="col" className="py-1 font-medium"><span className="sr-only">{t("imageOnly.actions")}</span></th>
            </tr>
          </thead>
          <tbody>
            {shown.map((p) => (
              <tr key={p.pid} data-testid="image-only-process-row" data-pid={p.pid}>
                <td className="py-0.5 pr-2">{p.pid}</td>
                <td className="py-0.5 pr-2">{p.ppid ?? "—"}</td>
                <td className="py-0.5 pr-2">{p.name}</td>
                <td className="py-0.5 text-right">
                  <button type="button" className={buttonClass} onClick={() => onRunOnPid(p.pid)}
                    aria-label={t("imageOnly.runOnPidLabel", { pid: p.pid, name: p.name })}
                    data-testid="image-only-run-on-pid">{t("imageOnly.runOnPid")}</button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

/** The processes section: the OS's pslist under stock vol, then sibling groups for key discovery. */
function ImageOnlyProcesses({ imagePath, storedIsf, viewPath, onProcessPlugin }: {
  imagePath: string; storedIsf: string; viewPath: string; onProcessPlugin?: (plugin: string) => void;
}) {
  const { t } = useTranslation("image");
  const { state, run, errorCode } = useVol3ExecView();
  // The view's own ISF (the listing ran with it), else the wizard's: the store may hold another image's.
  const isf = state.result?.view.isf || storedIsf;
  const [showGroups, setShowGroups] = useState(false);
  const processes = useMemo(() => processesOfPslist(state.result?.rows ?? []), [state.result]);
  const groups = useMemo(() => siblingGroupsOf(processes), [processes]);
  const running = state.status === "running" || state.status === "cancelling";
  const osFamily = useViewOsFamily(viewPath);
  const plugin = processPluginFor(osFamily);
  const list = () => void run(processListRequest(plugin, viewPath));
  // List once per view; a failure or a finished list is never re-run by itself.
  const listedView = useRef("");
  useEffect(() => {
    if (!viewPath || !plugin || listedView.current === viewPath || state.status !== "idle") return;
    listedView.current = viewPath;
    void run(processListRequest(plugin, viewPath));
  }, [viewPath, plugin, state.status, run]);
  const runOnPid = (pid: number) => {
    useSelectionStore.getState().setPid(pid);
    onProcessPlugin?.("");
  };
  const caseDir = caseDirOfView(viewPath);
  return (
    <section className="space-y-2" data-testid="image-only-processes">
      <div className="flex gap-2 items-center flex-wrap">
        <h3 className="font-semibold">{t("processes.title")}</h3>
        <button type="button" className={buttonClass} disabled={running || !viewPath || !plugin} onClick={list}
          data-testid="image-only-list-processes">{t("imageOnly.listProcesses")}</button>
        {plugin && <span className="md-text-muted">{t("imageOnly.listSource", { plugin })}</span>}
      </div>
      {osFamily === null && <p className="md-text-muted" data-testid="image-only-no-listing">{t("imageOnly.noListing")}</p>}
      {running && <p role="status" data-testid="image-only-processes-progress">{t("processes.loading")}</p>}
      {state.status === "error" && (
        <>
          <p role="alert" data-testid="image-only-processes-error">{errorCode ? `${errorCode}: ${state.error}` : state.error}</p>
          <ApiErrorHint code={errorCode} />
        </>
      )}
      {state.result && !state.result.ok && (
        <p role="alert" data-testid="image-only-processes-failed">{t("imageOnly.listFailed", { stderr: state.result.stderr_tail.slice(-400) })}</p>
      )}
      {processes.length > 0 && <ImageOnlyProcessTable processes={processes} onRunOnPid={runOnPid} />}
      {processes.length > 0 && (supportsSiblingDiscovery(osFamily) ? (
        <button type="button" className={buttonClass} onClick={() => setShowGroups(true)}
          data-testid="image-only-find-siblings">{t("imageOnly.findSiblings")}</button>
      ) : <p className="md-text-muted" data-testid="image-only-no-discovery">{t("imageOnly.noDiscovery", { os: osFamily })}</p>)}
      {showGroups && groups.length === 0 && <p className="md-text-muted" data-testid="image-only-no-groups">{t("imageOnly.noGroups")}</p>}
      {showGroups && groups.map((group) => (
        <ImageOnlyGroupCard key={group.name} group={group} imagePath={imagePath} isf={isf} caseDir={caseDir}
          onRunPlugin={(plugin, pid) => { useSelectionStore.getState().setPid(pid); onProcessPlugin?.(plugin); }} />
      ))}
    </section>
  );
}

/**
 * The image panel of an "image" view: a memory image MemDiver does not page itself (e.g. a
 * Windows image with its ISF). Volatility 3 plugins run on it as `vol` subprocesses; there
 * are no kernel, physical or process hex views.
 */
export function ImageOnlyPanel({ section, imagePath, viewPath, onProcessPlugin }: {
  section: "image" | "processes";
  imagePath: string;
  viewPath: string;
  onProcessPlugin?: (plugin: string) => void;
}) {
  const isf = useImageStore((s) => s.isfPath);
  return (
    <div className="p-2 space-y-3 text-xs" data-testid="image-panel" data-view-kind="image">
      {/* Both sections stay mounted: switching tabs keeps the process list and running jobs. */}
      <div hidden={section !== "image"}><ImageOnlySummary imagePath={imagePath} isf={isf} viewPath={viewPath} /></div>
      <div hidden={section !== "processes"}>
        <ImageOnlyProcesses imagePath={imagePath} storedIsf={isf} viewPath={viewPath} onProcessPlugin={onProcessPlugin} />
      </div>
    </div>
  );
}

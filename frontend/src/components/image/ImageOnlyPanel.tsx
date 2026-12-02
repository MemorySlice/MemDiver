import { useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";

import { ApiErrorHint } from "@/components/common/ApiErrorHint";
import { useImageStore } from "@/stores/image-store";
import { useSelectionStore } from "@/stores/selection-store";
import { ImageOnlyGroupCard } from "./ImageOnlyGroupCard";
import { cancelPendingImageFocus, focusImageLocation } from "./focus-image-location";
import { useProcessInventory } from "./useProcessInventory";
import {
  caseDirOfView, siblingGroupsOf, supportsSiblingDiscovery,
  type ImageOnlyProcess,
} from "./image-only";

const buttonClass =
  "px-2 py-1 text-xs rounded border border-[var(--md-border)] hover:bg-[var(--md-bg-hover)] disabled:opacity-40";
const inputClass =
  "w-full px-2 py-1 text-xs rounded border border-[var(--md-border)] bg-[var(--md-bg-secondary)]";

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

function ImageOnlyProcessTable({ processes, onSelect, onRunOnPid }: {
  processes: ImageOnlyProcess[];
  onSelect: (process: ImageOnlyProcess) => void;
  onRunOnPid?: (pid: number) => void;
}) {
  const { t } = useTranslation("image");
  const [filter, setFilter] = useState("");
  const selectedPid = useSelectionStore((s) => s.pid);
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
              <tr key={p.pid} data-testid="image-only-process-row" data-pid={p.pid}
                className={`cursor-pointer ${selectedPid === p.pid ? "bg-[var(--md-bg-selected)]" : "hover:bg-[var(--md-bg-hover)]"}`}
                onClick={() => onSelect(p)} onContextMenu={onRunOnPid ? (event) => {
                  event.preventDefault();
                  onRunOnPid(p.pid);
                } : undefined}>
                <td className="py-0.5 pr-2"><button type="button" className="underline"
                  aria-label={`${t("processes.select")} ${p.pid}`} aria-pressed={selectedPid === p.pid}
                  onClick={(event) => { event.stopPropagation(); onSelect(p); }}>{p.pid}</button></td>
                <td className="py-0.5 pr-2">{p.ppid ?? "—"}</td>
                <td className="py-0.5 pr-2">{p.name}</td>
                <td className="py-0.5 text-right">
                  {onRunOnPid && <button type="button" className={buttonClass}
                    onClick={(event) => { event.stopPropagation(); onRunOnPid(p.pid); }}
                    aria-label={t("imageOnly.runOnPidLabel", { pid: p.pid, name: p.name })}
                    data-testid="image-only-run-on-pid">{t("imageOnly.runOnPid")}</button>}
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
function ImageOnlyProcesses({ imagePath, storedIsf, viewPath, active, onProcessPlugin }: {
  imagePath: string; storedIsf: string; viewPath: string; active: boolean; onProcessPlugin?: (plugin: string) => void;
}) {
  const { t } = useTranslation("image");
  const {
    status, inventory, execResult, error, errorCode, plugin, osFamily, canLoad, load, visit,
  } = useProcessInventory(viewPath, { imageOnly: true });
  useEffect(() => {
    if (active) visit();
  }, [active, visit]);
  // The view's own ISF (the listing ran with it), else the wizard's: the store may hold another image's.
  const isf = execResult?.view.isf || storedIsf;
  const [showGroups, setShowGroups] = useState(false);
  const [unavailableAt, setUnavailableAt] = useState("");
  const navigationCount = useRef(0);
  const processes = useMemo(() => (inventory?.processes ?? []).map(({ pid, ppid, comm, location }) => ({
    pid, ppid, name: comm, location: location ?? undefined,
  })), [inventory]);
  const groups = useMemo(() => siblingGroupsOf(processes), [processes]);
  const running = status === "running";
  const selectPid = (pid: number) => {
    const selection = useSelectionStore.getState();
    if (inventory?.capture_id) selection.setCaptureId(inventory.capture_id);
    selection.setPid(pid);
  };
  const selectProcess = (process: ImageOnlyProcess) => {
    cancelPendingImageFocus();
    selectPid(process.pid);
    const request = ++navigationCount.current;
    setUnavailableAt("");
    const unavailable = () => {
      if (request === navigationCount.current) setUnavailableAt(viewPath);
    };
    if (!process.location) {
      unavailable();
      return;
    }
    void focusImageLocation(viewPath, process.location).then((opened) => {
      if (!opened) unavailable();
    }).catch(unavailable);
  };
  const runOnPid = (pid: number) => {
    navigationCount.current += 1;
    setUnavailableAt("");
    selectPid(pid);
    onProcessPlugin?.("");
  };
  const caseDir = caseDirOfView(viewPath);
  return (
    <section className="space-y-2" data-testid="image-only-processes">
      <div className="flex gap-2 items-center flex-wrap">
        <h3 className="font-semibold">{t("processes.title")}</h3>
        <button type="button" className={buttonClass} disabled={running || !canLoad} onClick={load}
          data-testid="image-only-list-processes">{t("imageOnly.listProcesses")}</button>
        {plugin && <span className="md-text-muted">{t("imageOnly.listSource", { plugin })}</span>}
      </div>
      {osFamily === null && <p className="md-text-muted" data-testid="image-only-no-listing">{t("imageOnly.noListing")}</p>}
      {running && <p role="status" data-testid="image-only-processes-progress">{t("processes.loading")}</p>}
      {status === "error" && (
        <>
          <p role="alert" data-testid="image-only-processes-error">{errorCode ? `${errorCode}: ${error}` : error}</p>
          <ApiErrorHint code={errorCode} />
        </>
      )}
      {execResult && !execResult.ok && (
        <p role="alert" data-testid="image-only-processes-failed">{t("imageOnly.listFailed", { stderr: execResult.stderr_tail.slice(-400) })}</p>
      )}
      {processes.length > 0 && <ImageOnlyProcessTable processes={processes}
        onSelect={selectProcess} onRunOnPid={onProcessPlugin ? runOnPid : undefined} />}
      {unavailableAt && unavailableAt === viewPath &&
        <p role="status" className="md-text-muted">{t("processes.locationUnavailable")}</p>}
      {processes.length > 0 && (supportsSiblingDiscovery(osFamily) ? (
        <button type="button" className={buttonClass} onClick={() => setShowGroups(true)}
          data-testid="image-only-find-siblings">{t("imageOnly.findSiblings")}</button>
      ) : <p className="md-text-muted" data-testid="image-only-no-discovery">{t("imageOnly.noDiscovery", { os: osFamily })}</p>)}
      {showGroups && groups.length === 0 && <p className="md-text-muted" data-testid="image-only-no-groups">{t("imageOnly.noGroups")}</p>}
      {showGroups && groups.map((group) => (
        <ImageOnlyGroupCard key={group.name} group={group} imagePath={imagePath} isf={isf} caseDir={caseDir}
          onRunPlugin={(plugin, pid) => { selectPid(pid); onProcessPlugin?.(plugin); }} />
      ))}
    </section>
  );
}

/**
 * The image panel of an "image" view: a memory image MemDiver does not page itself (e.g. a
 * Windows image with its ISF). Volatility 3 plugins run on it as `vol` subprocesses; there
 * is no in-process virtual paging for this view.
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
        <ImageOnlyProcesses imagePath={imagePath} storedIsf={isf} viewPath={viewPath}
          active={section === "processes"} onProcessPlugin={onProcessPlugin} />
      </div>
    </div>
  );
}

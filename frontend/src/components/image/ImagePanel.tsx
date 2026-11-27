import { useCallback, useEffect, useRef, useState } from "react";
import { Trans, useTranslation } from "react-i18next";

import { readableFailure } from "@/api/client";
import {
  listImageProcesses, probeImage, startExtractProcessJob, startOpenViewJob, startProfileJob,
  type ExtractResult, type ImageProbe, type ImageViewKind, type OpenViewResult,
  type OpenViewArgs, type ProcessList, type ProcessRow, type ProcessSource, type ProfileResult,
} from "@/api/image";
import { useActiveDump } from "@/hooks/useActiveDump";
import { useDebounced } from "@/hooks/useDebounced";
import { invalidateImageViewFacts, useImageViewFacts, viewFactsOf } from "@/hooks/useImageViewFacts";
import { useImageStore } from "@/stores/image-store";
import { useSelectionStore } from "@/stores/selection-store";
import { KernelViewVariants } from "./KernelViewVariants";
import { ImageError } from "./ImageError";
import { RamMap } from "./RamMap";
import { JobStatus } from "./JobStatus";
import { ProbeCard } from "./ProbeCard";
import { failureCode } from "./failure-details";
import { ProcessTable } from "./ProcessTable";
import { ProcessCrossCheck } from "./ProcessCrossCheck";
import type { SiblingsResult } from "@/api/image-siblings";
import { isMdview, openViewInWorkspace } from "./open-view-in-workspace";
import { processListGate } from "./process-list-gate";
import { SiblingsSection } from "./SiblingsSection";
import { PAKUNODA_REPO_URL } from "./third-party";
import { useImageJob } from "./useImageJob";

/** The image path is typed key by key: only a path that has rested is probed. */
const PROBE_DEBOUNCE_MS = 300;

type Intent = ({ kind: "open" } | { kind: "kernel" } | { kind: "extract"; pid: number }) & { sourceView?: string };

const inputClass =
  "w-full px-2 py-1 text-xs rounded border border-[var(--md-border)] bg-[var(--md-bg-secondary)]";
const buttonClass =
  "px-2 py-1 text-xs rounded border border-[var(--md-border)] hover:bg-[var(--md-bg-hover)] disabled:opacity-40";

/** Probe, profile and view actions for a full memory image, plus its process list. */
export function ImagePanel({ section = "all", sourcePath = "", onProcessPlugin, onCrossCheck }: {
  section?: "all" | "image" | "processes";
  sourcePath?: string;
  onProcessPlugin?: (plugin: string) => void;
  onCrossCheck?: (viewPath: string) => void;
} = {}) {
  const { t } = useTranslation("image");
  const configuredImagePath = useImageStore((s) => s.imagePath);
  const imagePath = configuredImagePath || sourcePath;
  const isfPath = useImageStore((s) => s.isfPath);
  const caseDir = useImageStore((s) => s.caseDir);
  const storedKernelView = useImageStore((s) => s.kernelViewPath);
  const selectedPid = useSelectionStore((s) => s.pid);
  const { setImagePath, setIsfPath, setCaseDir, setKernelViewPath } = useImageStore.getState();
  const activePath = useActiveDump()?.path ?? "";
  // The process list reads a kernel/process view: the one opened here, or the active .mdview.
  const kernelView = isMdview(activePath) ? activePath : storedKernelView;

  const probe: ImageProbe | null = useImageStore((s) => s.probes[imagePath.trim()]) ?? null;
  const [probing, setProbing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [source, setSource] = useState<ProcessSource>("pslist");
  const [processList, setProcessList] = useState<ProcessList | null>(null);
  const [baseline, setBaseline] = useState<ProcessList | null>(null);
  const [processError, setProcessError] = useState<string | null>(null);
  const [retry, setRetry] = useState(0);
  const [dismissedCheck, setDismissedCheck] = useState("");
  const [crossCheckView, setCrossCheckView] = useState("");
  const [siblings, setSiblings] = useState<{ path: string; result: SiblingsResult } | null>(null);
  const [useSiblings, setUseSiblings] = useState(false);
  const group = siblings?.path === imagePath && selectedPid !== null
    ? siblings.result.groups.find(({ members }) => members.some(({ pid }) => pid === selectedPid))
    : undefined;
  const siblingPids = group?.members.map(({ pid }) => pid);
  const launchProcessPlugin = (plugin: string) => {
    useSelectionStore.getState().setPluginPids(useSiblings && siblingPids?.length ? siblingPids : null);
    onProcessPlugin?.(plugin);
  };
  const inventory = processList?.view_path === kernelView && processList.row_source === source ? processList : null;
  const rows = inventory?.processes ?? [];
  const comparison = baseline?.view_path === kernelView && inventory && source !== "pslist" ? baseline : null;
  const currentPids = new Set(rows.map(({ pid }) => pid));
  const baselinePids = new Set(comparison?.processes.map(({ pid }) => pid));
  const missing = comparison?.processes.filter(({ pid }) => !currentPids.has(pid)) ?? [];
  const extra = comparison ? rows.filter(({ pid }) => !baselinePids.has(pid)) : [];
  const checkKey = `${kernelView}:${source}`;
  const [isfDraft, setIsfDraft] = useState(isfPath);
  const intent = useRef<Intent>({ kind: "open" });
  const latestProbe = useRef(0);

  const runProbe = useCallback(async (banners: boolean) => {
    if (section === "processes" || !imagePath.trim()) return;
    // Only the newest probe may write: a slow answer for an older path is dropped.
    const ticket = ++latestProbe.current;
    const live = () => ticket === latestProbe.current && (useImageStore.getState().imagePath || sourcePath) === imagePath;
    setProbing(true);
    setError(null);
    try {
      const next = await probeImage(imagePath.trim(), banners, isfPath || undefined);
      if (!live()) return;
      // A re-probe without the (slow) banner scan, e.g. after "Use ISF", must not
      // wipe banners already scanned for the same image.
      const prev = useImageStore.getState().probes[imagePath.trim()];
      useImageStore.getState().setProbe(imagePath.trim(), !banners && prev?.banners && prev.image === next.image
        ? { ...next, banners: prev.banners } : next);
    } catch (err) {
      if (!live()) return;
      useImageStore.getState().setProbe(imagePath.trim(), null);
      setError(readableFailure(err));
    } finally {
      if (live()) setProbing(false);
    }
  }, [imagePath, isfPath, section, sourcePath]);

  useEffect(() => {
    latestProbe.current += 1;
    setError(null);
    setProbing(false);
  }, [imagePath, isfPath]);

  // Auto-probe once the typed path has rested; an ISF change re-probes at once.
  const restedPath = useDebounced(imagePath.trim(), PROBE_DEBOUNCE_MS);
  const pathRested = restedPath === imagePath.trim();
  useEffect(() => { if (pathRested) void runProbe(false); }, [pathRested, runProbe]);

  const profileJob = useImageJob<ProfileResult>(() => { void runProbe(false); });
  const extractJob = useImageJob<ExtractResult>();
  const viewJob = useImageJob<OpenViewResult>((result) => {
    const current = intent.current;
    if (current.sourceView && current.sourceView !== kernelView) return;
    // The backend's `ViewDescriptor.to_dict()` OMITS `profile` when the view has none, so
    // a descriptor without the key (or with `profile: null`) is a profile-less view.
    invalidateImageViewFacts(result.view_path);
    if (result.descriptor) {
      useImageStore.getState().setViewHasProfile(result.view_path, Boolean(result.descriptor.profile));
    }
    if (current.kind === "extract") {
      void extractJob.start(() => startExtractProcessJob(
        result.view_path, result.view_path.replace(/\.mdview$/i, ".msl")));
      return;
    }
    if (current.kind === "kernel") setKernelViewPath(result.view_path);
    void openViewInWorkspace(result.view_path);
  });

  // The view's own facts decide whether it can list processes (physical views and
  // profile-less kernel views cannot: the backend answers 400 `kernel_view_required`).
  // The signal is the VIEW's descriptor, not the image probe: an image can have a cached
  // profile while this view has none. `viewHasProfile` (primed by this panel's open-view
  // job) is the fast path; when the facts request fails the list is requested anyway and
  // that answer is shown as the note.
  const [needsProfile, setNeedsProfile] = useState(false);
  const primedProfile = useImageStore((s) => s.viewHasProfile[kernelView]);
  const facts = useImageViewFacts(kernelView);
  const gate = processListGate(kernelView, facts, primedProfile);
  useEffect(() => {
    setNeedsProfile(false);
    setProcessError(null);
    setProcessList(null);
    if (section === "image" || gate !== "list") return;
    let cancelled = false;
    (source === "pslist" ? listImageProcesses(kernelView) : listImageProcesses(kernelView, undefined, source))
      .then((list) => {
        if (cancelled) return;
        if (list.capture_id) useSelectionStore.getState().setCaptureId(list.capture_id);
        const inventory = { ...list, view_path: kernelView, row_source: source };
        setProcessList(inventory);
        if (source === "pslist") setBaseline(inventory);
      })
      .catch((err) => {
        if (cancelled) return;
        setProcessList(null);
        if (failureCode(err) === "kernel_view_required") setNeedsProfile(true);
        else setProcessError(readableFailure(err));
      });
    return () => { cancelled = true; };
  }, [kernelView, gate, section, source, retry]);

  useEffect(() => {
    if (section === "image" || gate !== "list" || source === "pslist" || baseline?.view_path === kernelView) return;
    let cancelled = false;
    void listImageProcesses(kernelView).then((list) => {
      if (!cancelled) setBaseline({ ...list, view_path: kernelView, row_source: "pslist" });
    }).catch(() => { /* The alternate inventory can still be used on its own. */ });
    return () => { cancelled = true; };
  }, [kernelView, gate, section, source, baseline]);

  const openView = (view: ImageViewKind, next: Intent, pid?: number, extra: Partial<OpenViewArgs> = {}) => {
    intent.current = next;
    void viewJob.start(() => startOpenViewJob({
      image_path: imagePath.trim(), view, pid, isf: isfPath || undefined, case_dir: caseDir.trim(), ...extra,
    }));
  };
  const openProcess = (row: ProcessRow, next: Intent) => {
    intent.current = { ...next, sourceView: kernelView };
    void viewJob.start(() => startOpenViewJob({ view_path: kernelView, view: "process", pid: row.pid }));
  };
  const rowOpen = (row: ProcessRow) => openProcess(row, { kind: "open" });
  const rowExtract = (row: ProcessRow) => openProcess(row, { kind: "extract", pid: row.pid });
  const busy = viewJob.state.status === "running" || extractJob.state.status === "running";
  const [ramMap, setRamMap] = useState<string | null>(null);
  const [showProfileControls, setShowProfileControls] = useState(false);
  const profileAction = useRef<HTMLButtonElement>(null);
  const focusProfile = useRef(false);
  const ramMapFacts = viewFactsOf(useImageViewFacts(ramMap ?? ""));
  useEffect(() => {
    if (!ramMap && focusProfile.current) {
      focusProfile.current = false;
      profileAction.current?.focus();
    }
  }, [showProfileControls, ramMap]);
  const hasImage = imagePath.trim() !== "";
  const extracted = extractJob.state.result;

  async function closeRamMap() {
    const image = useImageStore.getState();
    if (ramMap && activePath === image.ramMapProcessViewPath && activePath !== ramMap) {
      await openViewInWorkspace(ramMap);
    }
    image.setRamMapProcessViewPath("");
    setRamMap(null);
  }

  if (ramMap) return <div className="p-3 overflow-auto h-full text-sm">
    <RamMap key={ramMap} viewPath={ramMap} onClose={() => void closeRamMap()} onResolveProfile={() => {
      if (ramMapFacts && ramMapFacts.image_path !== imagePath) {
        setImagePath(ramMapFacts.image_path);
        setIsfPath("");
        setIsfDraft("");
      }
      focusProfile.current = true;
      setShowProfileControls(true);
      void closeRamMap();
    }} />
  </div>;

  return (
    <div data-testid="image-panel" className="p-3 space-y-3 overflow-auto h-full text-sm">
      {kernelView && <button type="button" className={buttonClass}
        onClick={() => setRamMap(kernelView)}>{t("ramMap.open")}</button>}
      {(section !== "processes" || showProfileControls) && <>
      <h3 className="font-semibold md-text-accent">{t("title")}</h3>
      <label className="block space-y-1">
        <span className="md-text-secondary">{t("pathLabel")}</span>
        <input type="text" value={imagePath} onChange={(e) => setImagePath(e.target.value)}
          placeholder={t("pathPlaceholder")} className={inputClass} data-testid="image-path-input" />
      </label>
      {probing && <p role="status" className="md-text-muted">{t("probe.loading")}</p>}
      {probe && <ProbeCard probe={probe} onScanBanners={() => void runProbe(true)} />}
      {error && <ImageError message={error} />}

      <div className="space-y-1">
        <div className="flex gap-2 flex-wrap items-center">
          {/* aria-label keeps the full name ("... with pakunoda"); it contains the visible text (WCAG 2.5.3). */}
          <button ref={profileAction} disabled={!hasImage || profileJob.state.status === "running"} className={buttonClass}
            aria-label={t("profile.extract")}
            onClick={() => void profileJob.start(() => startProfileJob(imagePath.trim(), isfPath || undefined))}>
            {t("profile.extractAction")}
          </button>
          {/*
            pakunoda is a third-party open-source project (https://github.com/monkeywave/pakunoda)
            that MemDiver integrates optionally to build Linux kernel profiles (ISF). It is not part
            of MemDiver and is never vendored. The link is a sibling of the button, never inside it:
            an <a> in a <button> is invalid HTML and clicking it would start the job.
            The i18n tag is <repo>, not <link>: <link> is an HTML void element and Trans would
            render the text outside the anchor.
          */}
          <span className="md-text-secondary whitespace-nowrap">
            <Trans t={t} i18nKey="profile.extractWith" components={{
              repo: <a href={PAKUNODA_REPO_URL} target="_blank" rel="noopener noreferrer"
                title={t("profile.pakunodaNote")} data-testid="pakunoda-link"
                className="text-xs px-2 py-1 rounded hover:bg-[var(--md-bg-hover)] transition-colors md-text-secondary" />,
            }} />
          </span>
        </div>
        <JobStatus state={profileJob.state} label={t("profile.running")} testId="profile-progress"
          onCancel={() => void profileJob.cancel()} />
        {profileJob.state.status === "cancelled" && (
          <p role="status" data-testid="profile-cancelled" className="md-text-secondary">
            {t("profile.cancelled")}</p>
        )}
        {profileJob.state.result?.isf && (
          <p data-testid="profile-done" className="md-text-secondary">
            {t("profile.done", { isf: profileJob.state.result.isf })}</p>
        )}
        <div className="flex gap-1">
          <input type="text" value={isfDraft} onChange={(e) => setIsfDraft(e.target.value)}
            aria-label={t("profile.isfLabel")} placeholder={t("profile.isfPlaceholder")}
            className={inputClass} data-testid="isf-input" />
          <button className={buttonClass} disabled={!isfDraft.trim()}
            onClick={() => setIsfPath(isfDraft.trim())}>{t("profile.isfApply")}</button>
        </div>
      </div>

      <label className="block space-y-1">
        <span className="md-text-secondary">{t("case.label")}</span>
        <input type="text" value={caseDir} onChange={(e) => setCaseDir(e.target.value)}
          placeholder={t("case.placeholder")} className={inputClass} data-testid="case-dir-input" />
      </label>
      <div className="flex gap-2">
        <button disabled={!hasImage || busy} className={buttonClass}
          onClick={() => openView("kernel", { kind: "kernel" })}>{t("views.openKernel")}</button>
        <button disabled={!hasImage || busy} className={buttonClass}
          onClick={() => openView("physical", { kind: "open" })}>{t("views.openPhysical")}</button>
      </div>
      <KernelViewVariants disabled={!hasImage || busy} caseDir={caseDir}
        onOpen={(extra) => openView("kernel", { kind: "kernel" }, undefined, extra)} />
      </>}
      {error && section === "processes" && <ImageError message={error} />}
      <JobStatus state={viewJob.state} label={t("views.opening")} testId="view-progress" />
      <JobStatus state={extractJob.state} label={t("extract.running", {
        pid: intent.current.kind === "extract" ? intent.current.pid : "" })} testId="extract-progress" />
      {extracted && (
        <p data-testid="extract-result" className="md-text-secondary">
          {t("extract.done", { regions: extracted.regions_written, path: extracted.output_path })}{" "}
          <button className="underline md-text-accent"
            onClick={() => void openViewInWorkspace(extracted.output_path)}>{t("extract.open")}</button>
        </p>
      )}

      {section !== "image" && <>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h4 className="font-semibold md-text-secondary">{t("processes.title")}</h4>
        {gate === "list" && !needsProfile &&
          <button type="button" onClick={() => onCrossCheck ? onCrossCheck(kernelView) : setCrossCheckView(kernelView)} className={buttonClass}>
            {t("processes.crossCheckTitle")}
          </button>}
        {onProcessPlugin && <button type="button" onClick={() => launchProcessPlugin("")} className={buttonClass}>{t("processes.openVol3")}</button>}
      </div>
      {crossCheckView && crossCheckView === kernelView &&
        <ProcessCrossCheck key={crossCheckView} viewPath={crossCheckView} onClose={() => setCrossCheckView("")} />}
      {gate === "wait" && <p role="status" className="md-text-muted">{t("processes.loading")}</p>}
      {(gate === "needProfile" || (gate === "list" && needsProfile)) &&
        <p className="md-text-muted" data-testid="processes-need-profile">{t("processes.needProfile")}</p>}
      {gate === "list" && !needsProfile &&
        <div className="space-y-2">
          <label className="flex items-center justify-between gap-2 text-xs md-text-secondary">
            {t("processes.source")}
            <select value={source} onChange={(event) => setSource(event.target.value as ProcessSource)}
              className="rounded-md border border-[var(--md-border)] md-bg-secondary px-2 py-1 font-mono">
              {(["pslist", "pstree", "psscan", "pidhashtable"] satisfies ProcessSource[]).map((id) =>
                <option value={id} key={id}>linux.{id}</option>)}
            </select>
          </label>
          {processError ? <div role="alert" className="rounded-md border border-[var(--md-border)] p-2">
            <p>{processError}</p>
            <button className={buttonClass} onClick={() => setRetry((value) => value + 1)}>{t("processes.retry")}</button>
          </div> : !inventory ? <p role="status" className="md-text-muted">{t("processes.loading")}</p> :
            <ProcessTable key={source} rows={rows} onOpen={rowOpen} onExtract={rowExtract} busy={busy}
              defaultArrangement={source === "pstree" ? "tree" : "flat"}
              selectedPid={selectedPid} onSelect={(row) => {
                setUseSiblings(false);
                useSelectionStore.getState().setPid(row.pid);
              }} />}
          {inventory?.truncated && <p role="status" className="md-text-muted">{t("processes.partial")}</p>}
          {dismissedCheck !== checkKey && (missing.length > 0 || extra.length > 0) &&
            <div role="status" className="rounded-md border border-[var(--md-border)] md-bg-tertiary p-2">
              <details>
                <summary>{t("processes.crossCheck", { missing: missing.length, extra: extra.length })}</summary>
                <p>{t("processes.pslistOnly")} <span className="font-mono">{missing.map(({ pid }) => pid).join(", ") || "—"}</span></p>
                <p>{t("processes.sourceOnly", { source })} <span className="font-mono">{extra.map(({ pid }) => pid).join(", ") || "—"}</span></p>
              </details>
              <button type="button" className={buttonClass} onClick={() => setDismissedCheck(checkKey)}>{t("processes.dismiss")}</button>
            </div>}
        </div>}
      {(gate === "none" || gate === "physical") &&
        <p className="md-text-muted" data-testid="processes-need-kernel-view">{t("processes.needKernelView")}</p>}
      {selectedPid !== null && !needsProfile && gate === "list" && onProcessPlugin && (
        <section className="rounded-md border border-[var(--md-border)] p-2">
          <h5 className="mb-2 text-xs font-semibold">{t("processes.vol3ForPid", { pid: selectedPid })}</h5>
          {siblingPids && siblingPids.length > 1 && <label className="mb-2 flex items-center gap-2">
            {t("processes.scope")}
            <select value={useSiblings ? "siblings" : "process"} onChange={(event) => setUseSiblings(event.target.value === "siblings")}
              className="rounded-md border border-[var(--md-border)] md-bg-secondary px-2 py-1">
              <option value="process">{t("processes.scopeProcess")}</option>
              <option value="siblings">{t("processes.scopeSiblings", { count: siblingPids.length })}</option>
            </select>
          </label>}
          <div className="flex flex-wrap gap-1">
            {["linux.proc.Maps", "linux.elfs.Elfs", "linux.lsof.Lsof"].map((plugin) => (
              <button type="button" key={plugin} className={buttonClass} onClick={() => launchProcessPlugin(plugin)}>
                {plugin.replace(/^linux\./, "").replace(/\.(Elfs|Lsof)$/, "")}
              </button>
            ))}
            <button type="button" className={buttonClass} onClick={() => launchProcessPlugin("")}>{t("processes.showMore")}</button>
          </div>
        </section>
      )}
      {hasImage && (!sourcePath || configuredImagePath === sourcePath) &&
        <SiblingsSection key={imagePath} onFound={(result) => setSiblings({ path: imagePath, result })} />}
      </>}
    </div>
  );
}

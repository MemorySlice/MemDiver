import { imagePreflightIssue } from "@/components/pipeline/image-contribution";
import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";

import { startCaptureFolderJob, startExtractFolderJob, startOpenViewJob,
  type CaptureFolderResult, type ExtractFolderResult, type OpenViewResult } from "@/api/image";
import { JobStatus } from "@/components/image/JobStatus";
import { openViewInWorkspace } from "@/components/image/open-view-in-workspace";
import { useImageJob } from "@/components/image/useImageJob";
import { useAppStore } from "@/stores/app-store";
import { useDumpStore } from "@/stores/dump-store";
import { usePipelineStore } from "@/stores/pipeline-store";
import { useImageStore } from "@/stores/image-store";
import { formatBytes } from "@/utils/format-bytes";
import { baseName } from "@/utils/path";

const field = "rounded-md border border-[var(--md-border)] md-bg-secondary px-2 py-1.5";
const button = `${field} hover:bg-[var(--md-bg-hover)]! disabled:opacity-50`;

export function WizardImageFolder({ path, step, includeAmbiguous, onCanAdvanceChange }: {
  path: string;
  step: "Image captures" | "Goal";
  includeAmbiguous: boolean;
  onCanAdvanceChange: (canAdvance: boolean) => void;
}) {
  const { t } = useTranslation("wizard");
  const [isf, setIsf] = useState("");
  const [name, setName] = useState("");
  const [binary, setBinary] = useState("");
  const [submitted, setSubmitted] = useState({ isf: "", name: "", binary: "" });
  const [chosenPath, setChosenPath] = useState("");
  const [openingPath, setOpeningPath] = useState("");
  const [excluded, setExcluded] = useState<Set<string>>(() => new Set());
  const [extractionInputs, setExtractionInputs] = useState<typeof submitted | null>(null);
  const extraction = useImageJob<ExtractFolderResult>();
  const job = useImageJob<CaptureFolderResult>();
  const latest = job.state.result;
  const captures = latest?.captures ?? [];
  const chosen = captures.find((capture) => capture.path === chosenPath) ?? captures[0];
  const current = submitted.isf === isf.trim() && submitted.name === name.trim() && submitted.binary === binary.trim();
  const busy = job.state.status === "running";
  const canAdvance = current && !busy && captures.length > 0;
  useLayoutEffect(() => onCanAdvanceChange(canAdvance), [canAdvance, onCanAdvanceChange]);
  const selected = captures.filter((capture) => !excluded.has(capture.path));
  const extracted = new Map((extractionInputs === submitted ? extraction.state.result?.captures : [])
    ?.map((capture) => [capture.path, capture]));
  const ready = selected.length >= 2 && selected.every((capture) => {
    const row = extracted.get(capture.path);
    return row?.error === null && row.mtime_ns === capture.mtime_ns && row.size === capture.size;
  });
  const canExtract = current && Boolean(submitted.isf && submitted.name && submitted.binary) &&
    selected.length >= 2 && selected.every((capture) =>
      !capture.error && capture.pids.length === 1 && Boolean(capture.page_availability?.captured)) &&
    new Set(selected.map((capture) => capture.profile_sha256)).size === 1 &&
    new Set(selected.flatMap((capture) => capture.banner ? [capture.banner] : [])).size <= 1;

  const toggleExclusion = (capture: string) => setExcluded((previous) => {
    const next = new Set(previous);
    if (next.has(capture)) next.delete(capture);
    else next.add(capture);
    return next;
  });

  const extract = () => {
    setExtractionInputs(submitted);
    void extraction.start(() => startExtractFolderJob({
      path, captures: selected.map((capture) => capture.path), isf: submitted.isf,
      process_name: submitted.name, binary_path: submitted.binary, include_ambiguous: includeAmbiguous,
    }));
  };

  const enterHunt = () => {
    if (!canExtract) return;
    const app = useAppStore.getState();
    const checkedProfile = selected[0].profile_sha256;
    const checkedBanner = selected.find((capture) => capture.banner)?.banner;
    app.setCaptureFolder({
      path, kind: "memory-images", last_view: "hunt", extraction_pending: true,
      include_ambiguous: includeAmbiguous,
      profile_path: submitted.isf, process_name: submitted.name, executable_path: submitted.binary,
      captures: captures.map((capture) => {
        const issue = imagePreflightIssue(capture, checkedProfile, checkedBanner);
        return {
          path: capture.path, size: capture.size ?? 0, mtime_ns: capture.mtime_ns,
          selected: !excluded.has(capture.path), excluded: excluded.has(capture.path),
          check: issue ? "incompatible" : "unchecked",
          contribution_issue: issue,
          pid: capture.pids.length === 1 ? capture.pids[0] : null,
        };
      }),
    });
    const pipeline = usePipelineStore.getState();
    pipeline.resetRun();
    pipeline.updateForm({ sourcePaths: [] });
    app.setInputMode("directory");
    app.setAnalysisApproach("inspect");
    app.setPendingWorkspaceTool("key-hunt");
    app.completeWizard();
  };

  const openCohort = () => {
    if (!ready || !current) return;
    const app = useAppStore.getState();
    const dumps = useDumpStore.getState();
    const ids: string[] = [];
    for (const capture of selected) {
      const artifact = extracted.get(capture.path);
      if (artifact?.error !== null) return;
      ids.push(dumps.addDump({ path: artifact.output_path, name: baseName(capture.path), size: 0, format: "msl" }));
    }
    app.setCaptureFolder({
      path, kind: "memory-images", last_view: "compare", profile_path: submitted.isf,
      process_name: submitted.name, executable_path: submitted.binary,
      captures: captures.map((capture) => {
        const artifact = extracted.get(capture.path);
        return {
          path: capture.path, size: capture.size ?? 0, mtime_ns: capture.mtime_ns,
          selected: !excluded.has(capture.path), excluded: excluded.has(capture.path),
          pid: capture.pids.length === 1 ? capture.pids[0] : null,
          view_path: artifact?.error === null ? artifact.view_path : null,
          extraction_path: artifact?.error === null ? artifact.output_path : null,
          check: artifact?.error === null ? "ready" : capture.error || artifact?.error ? "failed" : "unchecked",
        };
      }),
    });
    dumps.setSelectedDumps(ids);
    dumps.setActiveDump(ids[0]);
    app.setInputMode("directory");
    app.setAnalysisApproach("inspect");
    app.setMode("exploration");
    app.setPendingWorkspaceTool("consensus");
    app.completeWizard();
  };
  const viewJob = useImageJob<OpenViewResult>((result) => {
    const app = useAppStore.getState();
    if (app.appView !== "wizard" || app.inputPath.trim() !== path || app.wizardStep !== 2) return;
    app.setCaptureFolder({
      kind: "memory-images",
      path,
      last_view: "one",
      profile_path: submitted.isf || null,
      process_name: submitted.name || null,
      executable_path: submitted.binary || null,
      captures: captures.map((capture) => ({
        path: capture.path,
        size: capture.size ?? 0,
        mtime_ns: capture.mtime_ns,
        selected: capture.path === openingPath,
        excluded: false,
        check: capture.error ? "failed" : capture.profile_sha256 ? "ready" : "unchecked",
        pid: capture.pids.length === 1 ? capture.pids[0] : null,
        view_path: capture.path === openingPath ? result.view_path : null,
      })),
    });
    const image = useImageStore.getState();
    image.setImagePath(openingPath);
    image.setIsfPath(submitted.isf);
    image.setViewHasProfile(result.view_path, Boolean(result.descriptor?.profile));
    app.setInputMode("file");
    app.setInputPath("");
    app.setPendingWorkspaceTool(null);
    app.setAnalysisApproach("inspect");
    void openViewInWorkspace(result.view_path).then(() => useAppStore.getState().completeWizard());
  });
  const start = job.start;
  const requestedInventory = useRef<string | null>(null);
  useEffect(() => {
    if (requestedInventory.current === path) return;
    requestedInventory.current = path;
    void start(() => startCaptureFolderJob({ path, include_ambiguous: includeAmbiguous }));
  }, [path, includeAmbiguous, start]);

  const check = () => {
    const next = { isf: isf.trim(), name: name.trim(), binary: binary.trim() };
    setSubmitted(next);
    void start(() => startCaptureFolderJob({
      path, include_ambiguous: includeAmbiguous, isf: next.isf || undefined,
      process_name: next.name || undefined, binary_path: next.binary || undefined,
    }));
  };
  const open = (view: "physical" | "kernel" | "process") => {
    if (!chosen) return;
    setOpeningPath(chosen.path);
    void viewJob.start(() => startOpenViewJob({
      image_path: chosen.path, view,
      isf: view === "physical" ? undefined : submitted.isf || undefined,
      pid: view === "process" ? chosen.pids[0] : undefined,
    }));
  };
  if (step === "Goal") {
    const opening = viewJob.state.status === "running";
    const extracting = extraction.state.status === "running";
    return <div className="space-y-3 text-sm">
      <fieldset className="space-y-2">
        <legend className="font-semibold">{t("step.goal.captures")}</legend>
        <ul className="max-h-48 overflow-y-auto">
          {captures.map((capture) => {
            const row = extracted.get(capture.path);
            return <li key={capture.path} className="space-y-1 py-1">
              <label className="flex items-center gap-2">
                <input type="checkbox" checked={!excluded.has(capture.path)} disabled={extracting}
                  onChange={() => toggleExclusion(capture.path)} />
                <span>{baseName(capture.path)}</span>
              </label>
              {row?.error && <p className="md-text-error">{row.error}</p>}
              {row?.error === null && <p className="md-text-secondary">
                {t("imageFolder.extracted", { pid: row.pid, size: formatBytes(row.captured_bytes) })}
              </p>}
            </li>;
          })}
        </ul>
        <div className="flex flex-wrap gap-2">
          <button type="button" className={button} disabled={opening || extracting || !canExtract}
            onClick={enterHunt}>{t("step.goal.hunt.action")}</button>
          <button type="button" className={button} disabled={opening || extracting || !canExtract || ready}
            onClick={extract}>{t("imageFolder.prepareCompare")}</button>
          <button type="button" className={button} disabled={opening || extracting || !ready || !current}
            onClick={openCohort}>{t("step.goal.compare.action")}</button>
        </div>
        <JobStatus state={extraction.state} label={t("imageFolder.extracting")} testId="image-folder-extract"
          onCancel={() => void extraction.cancel()} />
      </fieldset>
      <label className="grid gap-1">{t("imageFolder.selectCapture")}
        <select className={field} value={chosen?.path ?? ""} disabled={opening}
          onChange={(event) => setChosenPath(event.target.value)}>
          {captures.map((capture) => <option key={capture.path} value={capture.path}>{baseName(capture.path)}</option>)}
        </select>
      </label>
      <div className="flex flex-wrap gap-2">
        <button type="button" className={button} disabled={opening || extracting || !chosen}
          onClick={() => open("physical")}>{t("imageFolder.openPhysical")}</button>
        <button type="button" className={button} disabled={opening || extracting || !current || !chosen?.profile_sha256 || Boolean(chosen.error)}
          onClick={() => open("kernel")}>{t("imageFolder.openKernel")}</button>
        <button type="button" className={button} disabled={opening || extracting || !current || !submitted.binary || !chosen?.page_availability?.captured}
          onClick={() => open("process")}>{t("imageFolder.openProcess")}</button>
      </div>
      <JobStatus state={viewJob.state} label={t("imageFolder.opening")} testId="image-folder-open"
        onCancel={() => void viewJob.cancel()} />
    </div>;
  }
  return <div className="space-y-3 text-sm">
    <h2 className="text-lg font-semibold">{t("imageFolder.title")}</h2>
    <div className="grid gap-2 sm:grid-cols-2">
      <label className="grid gap-1 sm:col-span-2">{t("image:profile.isfLabel")}
        <input className={field} value={isf} onChange={(event) => setIsf(event.target.value)} />
      </label>
      <label className="grid gap-1">{t("imageFolder.processName")}
        <input className={field} value={name} onChange={(event) => setName(event.target.value)} />
      </label>
      <label className="grid gap-1">{t("imageFolder.binaryPath")}
        <input className={field} value={binary} onChange={(event) => setBinary(event.target.value)} />
      </label>
    </div>
    <button type="button" className={button} disabled={busy || Boolean(binary.trim() && !name.trim())}
      onClick={check}>{t("imageFolder.check")}</button>
    <JobStatus state={job.state} label={t("imageFolder.checking")} testId="image-folder-check"
      onCancel={() => void job.cancel()} />
    {current && latest && <div className="md-panel space-y-2 rounded-lg p-3">
      <p>{t("imageFolder.count", { count: captures.length })}</p>
      {latest.truncated && <p role="status">{t("imageFolder.truncated")}</p>}
      {latest.profile_compatible !== null && <p>{t(latest.profile_compatible ?
        "imageFolder.profileCompatible" : "imageFolder.profileMismatch")}</p>}
      {latest.target_unambiguous !== null && <p>{t(latest.target_unambiguous ?
        "imageFolder.targetReady" : "imageFolder.targetMismatch")}</p>}
      <ul className="max-h-48 divide-y divide-[var(--md-border)] overflow-y-auto">
        {captures.map((capture) => <li key={capture.path} className="py-1.5">
          <div className="flex flex-wrap justify-between gap-2">
            <strong className="font-mono" title={capture.path}>{baseName(capture.path)}</strong>
            {capture.size !== null && <span className="font-mono">{formatBytes(capture.size)}</span>}
          </div>
          {capture.error ? <p className="md-text-error">{capture.error}</p> : <>
            {capture.banner && <p className="md-text-secondary">{capture.banner}</p>}
            {submitted.name && <p className="font-mono">{t("imageFolder.pids", { pids: capture.pids.join(", ") || "—" })}</p>}
            {capture.page_availability && <p>{t("imageFolder.pages", {
              captured: formatBytes(capture.page_availability.captured),
              notResident: formatBytes(capture.page_availability.not_resident),
              unreadable: formatBytes(capture.page_availability.failed),
            })}</p>}
          </>}
        </li>)}
      </ul>
    </div>}
    <button type="button" className={button} disabled={!canAdvance}
      onClick={() => useAppStore.getState().setWizardStep(2)}>{t("common:next")}</button>
  </div>;
}

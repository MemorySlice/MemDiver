import { useCallback, useEffect, useId, useRef, useState } from "react";
import { useShallow } from "zustand/react/shallow";
import { useTranslation } from "react-i18next";
import { WizardImageSetup, type WizardProfileStatus } from "./WizardImageSetup";
import { WizardImageFolder } from "./WizardImageFolder";
import { FileBrowser } from "@/components/wizard/FileBrowser";
import { discoverDumps, getPathInfo, postJson, readableFailure } from "@/api/client";
import { probeImage, type ImageProbe } from "@/api/image";
import { listOracles, type OracleEntry } from "@/api/oracles";
import { useAppStore, VERIFICATION_ALGORITHMS, EXPLORATION_ALGORITHMS } from "@/stores/app-store";
import { useDebounced } from "@/hooks/useDebounced";
import { AllocatorSelector } from "@/components/heap/HeapOverview";
import { useHeapStore } from "@/stores/heap-store";
import { ModeBanner } from "@/components/analysis/ModeBanner";
import { Modal } from "@/components/common/Modal";
import { SessionLanding } from "@/components/landing/SessionLanding";
import { SessionIcon } from "@/components/common/SessionIcon";
import { categoriesToSpec } from "@/components/import/region-categories";
import { formatBytes } from "@/utils/format-bytes";
import { getAlgorithmAvailability, type AlgorithmAvailability } from "@/api/algorithms";
import { PIPELINE_RECIPES, recipeFormPatch, type PipelineRecipe } from "@/components/pipeline/stages/recipes";
import { usePipelineStore } from "@/stores/pipeline-store";
import { runRequestFromForm } from "@/stores/pipeline-run-request";
import type { DiscoverDumpsResult, ImportPreview, PathInfo } from "@/api/types";
import { StepRegions, type WizardDecryption } from "@/components/wizard/StepRegions";
import { applyRegionSelection } from "@/components/wizard/apply-region-selection";
import { useRegionSelectionStore } from "@/stores/region-selection-store";
import { notifyError } from "@/utils/errorNotifier";
import { useDumpStore } from "@/stores/dump-store";
import { baseName } from "@/utils/path";
import { useImageStore } from "@/stores/image-store";
import i18n from "@/i18n";

const ALGO_AVAILABLE_PENDING: AlgorithmAvailability = { available: true, reason: null };

const STEP_INDICATOR_KEYS: Record<string, string> = {
  "Select Data": "step.indicator.selectData",
  "Regions": "import:step.indicator",
  "Directory Type": "step.indicator.directoryType",
  "Image captures": "imageFolder.title",
  Goal: "step.goal.title",
  "Analysis": "step.indicator.analysis",
  "Kernel profile": "image:wizard.profileTitle",
  "View": "image:wizard.viewTitle",
};

function StepIndicator({ steps, current, summaries, profileApplied, canJump, onJump }: {
  steps: string[];
  current: number;
  summaries: Record<string, string>;
  profileApplied: boolean;
  canJump: (step: string) => boolean;
  onJump: (index: number) => void;
}) {
  const { t } = useTranslation("wizard");
  const summaryId = useId();
  return (
    <ol className="mb-5 flex flex-wrap gap-2 border-b border-[var(--md-border)] pb-3">
      {steps.map((step, index) => {
        const active = index === current;
        const label = t(STEP_INDICATOR_KEYS[step] ?? step);
        const descriptionId = summaries[step] ? `${summaryId}-${index}` : undefined;
        const complete = !active && (step === "Kernel profile" ? profileApplied : index < current);
        const content = <>
          <span aria-hidden="true" className={`grid h-6 w-6 shrink-0 place-items-center rounded-full text-xs ${complete ? "wizard-step-complete" : active ? "bg-[var(--md-accent-blue)] md-text-on-accent" : "bg-[var(--md-bg-secondary)]"}`}>
            {complete ? <SessionIcon name="check" size={12} /> : index + 1}
          </span>
          <span className="min-w-0 text-xs"><strong className="block">{label}</strong>
            {descriptionId && <span id={descriptionId} className="block max-w-64 truncate md-text-muted" title={summaries[step]}>{summaries[step]}</span>}</span>
        </>;
        const className = `flex max-w-full items-center gap-2 rounded-lg border px-3 py-2 text-left ${active ? "border-[var(--md-accent-blue)]" : "border-transparent"}`;
        return <li key={step} className="min-w-0" aria-current={active ? "step" : undefined}>
          {!active && canJump(step)
            ? <button type="button" aria-label={label} aria-describedby={descriptionId}
                className={`${className} hover:bg-[var(--md-bg-hover)]`} onClick={() => onJump(index)}>{content}</button>
            : <span className={className}>{content}</span>}
        </li>;
      })}
    </ol>
  );
}

type InputOverride = "auto" | "dump" | "image";
type WizardSource = { path: string; override: InputOverride; info: PathInfo };

const EMPTY_PROFILE: WizardProfileStatus = { status: "idle", draft: false };

function isImageFolder(info: PathInfo | undefined, override: InputOverride): boolean {
  return Boolean(info?.is_directory &&
    (override === "image" || (override === "auto" && info.image_count && !info.dump_count)));
}

function isMemoryImage(info: PathInfo | undefined, override: InputOverride): boolean {
  return !info?.is_directory && (override === "image" ||
    (override === "auto" && info?.memory_kind === "image"));
}

function StepSelectData({ error, override, setOverride, onInspect }: {
  error: string | null;
  override: InputOverride;
  setOverride: (kind: InputOverride) => void;
  onInspect: (inspection: { path: string; info: PathInfo }) => void;
}) {
  const { t } = useTranslation("wizard");
  const { inputPath, setInputPath, keylogFilename } = useAppStore(
    useShallow((s) => ({
      inputPath: s.inputPath,
      setInputPath: s.setInputPath,
      keylogFilename: s.keylogFilename,
    })),
  );
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [showBrowser, setShowBrowser] = useState(false);
  const imageMode = override === "image";

  const restingPath = useDebounced(inputPath.trim(), 250);
  const [inspection, setInspection] = useState<{ path: string; info: PathInfo }>();
  useEffect(() => {
    if (!restingPath) return;
    let current = true;
    void getPathInfo(restingPath, true).then((info) => {
      if (current && info?.exists) {
        const inspected = { path: restingPath, info };
        setInspection(inspected);
        onInspect(inspected);
      }
    }).catch(() => {});
    return () => { current = false; };
  }, [restingPath, onInspect]);
  const detected = inspection?.path === inputPath.trim() ? inspection?.info : undefined;
  const detectedKind = detected?.is_directory ? "directory"
    : detected?.memory_kind === "image" ? "memory-image"
      : detected?.memory_kind === "dump" ? "process-dump" : undefined;
  const format = detected?.memory_format === "msl" ? t("step.selectData.memSliceFormat")
    : detected?.extension || undefined;
  const imageSummaryPath = detected?.is_file && (override === "image" || (override === "auto" && detectedKind === "memory-image"))
    ? restingPath : "";
  const [imageSummary, setImageSummary] = useState<{ path: string; probe: ImageProbe }>();
  useEffect(() => {
    if (!imageSummaryPath) return;
    let current = true;
    void probeImage(imageSummaryPath, false).then((probe) => {
      if (current) setImageSummary({ path: imageSummaryPath, probe });
    }).catch(() => {});
    return () => { current = false; };
  }, [imageSummaryPath]);
  const imageProbe = imageSummaryPath && imageSummary?.path === imageSummaryPath ? imageSummary.probe : null;
  const overrideChoices: { value: InputOverride; label: string }[] = [
    { value: "auto", label: t("step.selectData.detect") },
    { value: "dump", label: t("step.selectData.processDump") },
    { value: "image", label: t("image:wizard.choice") },
  ];
  const handleBrowseSelect = (path: string) => {
    setInputPath(path);
    setShowBrowser(false);
  };

  return (
    <div className="space-y-4">
      <h2 className="text-sm font-semibold">{t("step.selectData.pathLabel")}</h2>

      <div className="flex gap-2">
        <input
          type="text"
          aria-label={t("step.selectData.pathLabel")}
          value={inputPath}
          onChange={(e) => setInputPath(e.target.value)}
          placeholder={t("step.selectData.pathPlaceholder")}
          className="flex-1 px-3 py-2 rounded border border-[var(--md-border)] bg-[var(--md-bg-secondary)] text-[var(--md-text-primary)] focus:border-[var(--md-accent-blue)]"
        />
        <button
          onClick={() => setShowBrowser(true)}
          className="rounded border border-[var(--md-border)] md-bg-secondary px-4 py-2 font-medium transition-colors hover:bg-[var(--md-bg-hover)]!"
        >
          {t("landing:browse")}
        </button>
      </div>

      <div className="flex flex-wrap items-center gap-3">
        {detected && <p className={`min-w-64 flex-1 rounded border border-[var(--md-border)] p-3 text-sm
          ${detectedKind ? "md-bg-success-subtle md-text-success" : "bg-[var(--md-bg-secondary)] md-text-secondary"}`}>
          <SessionIcon name={detectedKind ? "status-success" : "status-info"} />{" "}
          {detectedKind ? t("step.selectData.detected", { type: t(`landing:kind.${detectedKind}`) })
            : t("step.selectData.ambiguous")}
          {detected.memory_format === "msl" && <span> · {format}</span>}
          {detected.is_directory && Boolean(detected.image_count) && <span> · {t("imageFolder.count", { count: detected.image_count })}</span>}
          {detected.is_directory && Boolean(detected.dump_count) && <span> · {t("landing:context.dumps", { count: detected.dump_count })}</span>}
          {detected.has_keylog && <span> · {t("landing:context.keylog")}</span>}
        </p>}
        <div className="ml-auto flex flex-wrap items-center gap-2 text-sm" role="group" aria-label={t("step.selectData.treatAs")}>
          <span className="md-text-secondary">{t("step.selectData.treatAs")}</span>
          <div className="flex flex-wrap gap-1 rounded-lg border border-[var(--md-border)] bg-[var(--md-bg-secondary)] p-1">
            {overrideChoices.map(({ value, label }) => (
              <button type="button" key={value} aria-pressed={override === value}
                className={`rounded px-2 py-1 text-xs ${override === value
                  ? "bg-[var(--md-bg-primary)] font-semibold text-[var(--md-text-primary)] shadow-sm"
                  : "md-text-secondary hover:bg-[var(--md-bg-hover)]"}`}
                onClick={() => setOverride(value)}>{label}</button>
            ))}
          </div>
        </div>
      </div>
      {detected?.is_file && Number.isFinite(detected.file_size) && (
        <dl className="grid gap-2 sm:grid-cols-2">
          {(format || imageProbe) && <div className="rounded border border-[var(--md-border)] p-3">
            <dt className="text-xs md-text-muted">{t("step.selectData.format")}</dt>
            <dd className="mt-1 font-mono text-sm">{imageProbe?.physical_layer_chain.join(" → ") || format}</dd>
          </div>}
          <div className="rounded border border-[var(--md-border)] p-3">
            <dt className="text-xs md-text-muted">{t("step.selectData.size")}</dt>
            <dd className="mt-1 font-mono text-sm">{formatBytes(detected.file_size)}</dd>
          </div>
          {imageSummaryPath && <>
            <div className="rounded border border-[var(--md-border)] px-3 py-2">
              <dt className="text-xs md-text-muted">{t("image:probe.banner")}</dt>
              <dd className="break-words font-mono text-xs">{imageProbe?.banners?.[0] || imageProbe?.profile.banner || t("image:probe.bannerNone")}</dd>
            </div>
            <div className="rounded border border-[var(--md-border)] px-3 py-2">
              <dt className="text-xs md-text-muted">{t("image:probe.sha256")}</dt>
              <dd className="break-all font-mono text-xs">{imageProbe?.image_sha256 || t("image:probe.sha256Unknown")}</dd>
            </div>
          </>}
        </dl>
      )}

      {error && <p className="text-sm" style={{ color: "var(--md-accent-red)" }}>{error}</p>}

      {/* Collapsible reference data section */}
      <button
        onClick={() => setShowAdvanced(!showAdvanced)}
        className="text-sm md-text-secondary hover:text-[var(--md-text-primary)]! transition-colors"
      >
        {showAdvanced ? "\u25BE" : "\u25B8"} {t("step.selectData.referenceData")}
      </button>

      {showAdvanced && (
        <div className="ml-4 space-y-2 text-sm">
          <div>
            <label className="md-text-secondary">{t("step.selectData.keylogLabel")}</label>
            <input
              type="text"
              value={keylogFilename}
              onChange={(e) => useAppStore.setState({ keylogFilename: e.target.value })}
              placeholder={t("step.selectData.keylogPlaceholder")}
              className="ml-2 px-2 py-1 rounded border border-[var(--md-border)] bg-[var(--md-bg-secondary)] text-[var(--md-text-primary)]"
            />
          </div>
          <p className="text-xs md-text-muted">
            {t("step.selectData.referenceNote")}
          </p>
        </div>
      )}


      {showBrowser && (
        <FileBrowser
          onSelect={handleBrowseSelect}
          onClose={() => setShowBrowser(false)}
          allFiles={imageMode}
          memoryFiles
          allowDirectorySelection={!imageMode}
        />
      )}
    </div>
  );
}

function StepDirectoryType({ source, onCaptureInventory }: {
  source: WizardSource;
  onCaptureInventory: (data: DiscoverDumpsResult | null) => void;
}) {
  const { t } = useTranslation("wizard");
  const { inputMode, setInputMode } = useAppStore(
    useShallow((s) => ({
      inputMode: s.inputMode,
      setInputMode: s.setInputMode,
    })),
  );
  const { path, info: pathInfo } = source;
  const detectedMode = pathInfo.detected_mode;
  const [preflight, setPreflight] = useState<{ path: string; data?: DiscoverDumpsResult; message?: string }>();
  const currentPreflight = preflight?.path === path ? preflight : undefined;
  useEffect(() => {
    let current = true;
    onCaptureInventory(null);
    void discoverDumps(path, ["msl", "gcore", "gdb_raw", "lldb_raw", "raw", "minidump"], true)
      .then((data) => {
        if (!current) return;
        setPreflight({ path, data, message: data.error });
        if (!data.error) onCaptureInventory(data);
      })
      .catch((error) => { if (current) setPreflight({ path, message: readableFailure(error) }); });
    return () => { current = false; };
  }, [onCaptureInventory, path]);

  // Auto-select on mount based on backend detection
  useEffect(() => {
    if (detectedMode === "run_directory") {
      setInputMode("directory");
    } else if (detectedMode === "dataset") {
      setInputMode("dataset");
    }
  }, [detectedMode, setInputMode]);

  const options = [
    {
      value: "directory" as const,
      label: t("step.directoryType.library.label"),
      desc: t("step.directoryType.library.desc"),
      detected: detectedMode === "run_directory",
    },
    {
      value: "dataset" as const,
      label: t("step.directoryType.dataset.label"),
      desc: t("step.directoryType.dataset.desc"),
      detected: detectedMode === "dataset",
    },
  ];

  return (
    <div className="space-y-4">
      <h2 className="text-lg font-semibold md-text-accent">{t("step.directoryType.title")}</h2>
      {pathInfo && (
        <p className="text-sm md-text-muted">
          {t("step.directoryType.foundDumps", { count: pathInfo.dump_count })}
          {pathInfo.has_keylog && t("step.directoryType.withKeylog")}
        </p>
      )}
      <div className="md-panel rounded-lg p-3">
        <h3 className="mb-2 text-sm font-semibold">{t("step.directoryType.inventory")}</h3>
        {!currentPreflight && <p role="status" className="text-sm md-text-muted">{t("step.directoryType.scanning")}</p>}
        {currentPreflight?.message && <p role="alert" className="text-sm">{currentPreflight.message}</p>}
        {currentPreflight?.data && !currentPreflight.message && (
          <>
            <p className="text-sm md-text-secondary">{t("step.directoryType.inventoryCount", { count: currentPreflight.data.total })}</p>
            <ul className="mt-2 max-h-40 divide-y divide-[var(--md-border)] overflow-y-auto text-xs">
              {currentPreflight.data.dumps.slice(0, 20).map((dump) => (
                <li key={dump.path} className="flex items-center gap-2 py-1.5">
                  <span className="min-w-0 flex-1 truncate font-mono" title={dump.path}>{baseName(dump.path)}</span>
                  <span className="md-text-secondary">{dump.kind}</span>
                  <span className="font-mono md-text-secondary">{formatBytes(dump.size)}</span>
                </li>
              ))}
            </ul>
            {(currentPreflight.data.truncated || currentPreflight.data.dumps.length > 20) && <p className="mt-2 text-xs md-text-muted">{t("step.directoryType.partialInventory")}</p>}
          </>
        )}
      </div>
      <div className="flex gap-3">
        {options.map((o) => (
          <button
            key={o.value}
            onClick={() => setInputMode(o.value)}
            aria-pressed={inputMode === o.value}
            className={`flex-1 text-left p-4 rounded-lg border transition-colors ${
              inputMode === o.value
                ? "border-[var(--md-accent-blue)] bg-[var(--md-bg-selected)] md-selected-surface"
                : "border-[var(--md-border)] hover:bg-[var(--md-bg-hover)]"
            }`}
          >
            <div className="font-medium">
              {o.label}
              {o.detected && <span className="ml-2 text-xs md-text-muted">{t("step.directoryType.detected")}</span>}
            </div>
            <div className="text-sm md-text-secondary mt-1">{o.desc}</div>
          </button>
        ))}
      </div>
    </div>
  );
}

type FolderGoal = "hunt" | "compare" | "one" | "analysis";

interface ProcessCaptureCheck {
  captures: { path: string; format: string | null; executable: string | null; error: string | null }[];
  binary_identity: "mismatch" | "unverified" | "match";
  platform_compatible: boolean;
  can_align: boolean;
  shared_regions: number;
}

function FolderGoalStep({ goal, onGoal, inventory, capture, onCapture, multiFormatSupported,
  quickStart, onQuickStart, oracles, oracleId, onOracle, recipe, onRecipe, submitting }: {
  goal: FolderGoal;
  onGoal: (goal: FolderGoal) => void;
  inventory: DiscoverDumpsResult | null;
  capture: string;
  onCapture: (path: string) => void;
  multiFormatSupported: boolean;
  quickStart: boolean;
  onQuickStart: (start: boolean) => void;
  oracles: OracleEntry[];
  oracleId: string;
  onOracle: (id: string) => void;
  recipe: PipelineRecipe;
  onRecipe: (recipe: PipelineRecipe) => void;
  submitting: boolean;
}) {
  const { t } = useTranslation("wizard");
  const count = inventory?.dumps.length ?? 0;
  const goals: FolderGoal[] = ["hunt", "compare", "one"];
  return (
    <fieldset disabled={submitting} className="space-y-2">
      <legend className="mb-2 text-lg font-semibold">{t("step.goal.title")}</legend>
      <div className="grid gap-2 sm:grid-cols-3">
      {goals.map((choice) => (
        <label key={choice} className="md-panel flex items-start gap-3 rounded-lg p-3 has-checked:border-[var(--md-accent-blue)]! has-disabled:opacity-50">
          <input type="radio" name="capture-goal" className="mt-1" checked={goal === choice}
            disabled={choice === "one" ? count < 1 : count < 2 || !multiFormatSupported}
            onChange={() => onGoal(choice)} />
          <span><strong className="block text-sm">{t(`step.goal.${choice}.label`)}</strong>
            <span className="text-xs md-text-secondary">{t(`step.goal.${choice}.description`)}</span></span>
        </label>
      ))}
      </div>
      {goal === "hunt" && <fieldset className="md-panel space-y-3 rounded-lg p-3">
        <legend className="px-1 text-sm font-semibold">{t("step.goal.hunt.settings")}</legend>
        <div className="flex flex-wrap gap-2">
          {[false, true].map((start) => <label key={String(start)}
            className="flex items-center gap-2 rounded border border-[var(--md-border)] px-2 py-1 text-sm has-checked:border-[var(--md-accent-blue)]">
            <input type="radio" name="hunt-start" checked={quickStart === start} onChange={() => onQuickStart(start)} />
            {t(start ? "step.goal.hunt.immediate" : "step.goal.hunt.review")}
          </label>)}
        </div>
        <div className="grid gap-2 sm:grid-cols-2">
        <label className="grid gap-1 text-sm">
          {t("step.goal.hunt.recipe")}
          <select className="rounded border border-[var(--md-border)] md-bg-secondary p-2"
            value={recipe} onChange={(event) => onRecipe(event.target.value as PipelineRecipe)}>
            {PIPELINE_RECIPES.map((option) => <option key={option} value={option}>
              {t(`pipeline:stages.recipe.${option}Title`)}
            </option>)}
          </select>
        </label>
        <label className="grid gap-1 text-sm">
          {t("step.goal.hunt.oracle")}
          <select value={oracleId} onChange={(event) => onOracle(event.target.value)}
            className="rounded border border-[var(--md-border)] md-bg-secondary p-2">
            <option value="">{t(oracles.length ? "step.goal.hunt.chooseOracle" : "step.goal.hunt.noOracle")}</option>
            {oracles.map((oracle) => <option key={oracle.id} value={oracle.id}>{oracle.filename}</option>)}
          </select>
        </label>
        </div>
      </fieldset>}
      <label className="inline-flex items-center gap-2 rounded px-1 py-1 text-sm">
        <input type="radio" name="capture-goal" checked={goal === "analysis"} onChange={() => onGoal("analysis")} />
        {t("step.goal.analysis.label")}
      </label>
      {goal === "one" && <label className="grid gap-1 text-sm">
        {t("step.goal.capture")}
        <select className="rounded border border-[var(--md-border)] bg-[var(--md-bg-secondary)] p-2 font-mono"
          value={inventory?.dumps.some((dump) => dump.path === capture) ? capture : inventory?.dumps[0]?.path || ""} onChange={(event) => onCapture(event.target.value)}>
          {inventory?.dumps.map((dump) => <option key={dump.path} value={dump.path}>{dump.run}/{baseName(dump.path)}</option>)}
        </select>
      </label>}
      {(inventory?.truncated ?? false) && goal !== "analysis" && <p className="text-xs md-text-muted">
        {t("step.goal.limited", { count })}
      </p>}
    </fieldset>
  );
}

function StepAnalysis() {
  const { t } = useTranslation("wizard");
  const {
    analysisApproach, setAnalysisApproach,
    selectedAlgorithms, toggleAlgorithm,
    pathInfo, inputMode, keylogFilename,
  } = useAppStore(
    useShallow((s) => ({
      analysisApproach: s.analysisApproach,
      setAnalysisApproach: s.setAnalysisApproach,
      selectedAlgorithms: s.selectedAlgorithms,
      toggleAlgorithm: s.toggleAlgorithm,
      pathInfo: s.pathInfo,
      inputMode: s.inputMode,
      keylogFilename: s.keylogFilename,
    })),
  );

  const isSingleFile = inputMode === "file";

  const dumpCount = pathInfo?.dump_count ?? 1;
  const hasKeylog = pathInfo?.has_keylog ?? !!keylogFilename;
  const modeParam = isSingleFile ? "file" : (inputMode ?? undefined);

  const mode = useAppStore((s) => s.mode);
  const dumpPath = useAppStore((s) => s.inputPath.trim());
  const allocator = useHeapStore((s) => s.dumps[dumpPath]?.allocator ?? "auto");
  const allAlgos = mode === "verification" ? VERIFICATION_ALGORITHMS : EXPLORATION_ALGORITHMS;

  // Algorithm availability is decided server-side (GET
  // /api/algorithms/availability). Fetch the map whenever the input context
  // changes. hasCandidateKeys is always false in the wizard — no analysis has
  // run yet.
  const [availabilityMap, setAvailabilityMap] = useState<Record<string, AlgorithmAvailability>>({});
  useEffect(() => {
    let cancelled = false;
    getAlgorithmAvailability({
      dumpCount,
      hasKeylog,
      hasCandidateKeys: false,
      mode: modeParam,
      algorithms: allAlgos,
    })
      .then((res) => { if (!cancelled) setAvailabilityMap(res.availability); })
      .catch(() => { /* keep prior map; unknown algos treated as available */ });
    return () => { cancelled = true; };
  }, [dumpCount, hasKeylog, modeParam, allAlgos]);

  // Auto-deselect algorithms that are unavailable. Depends on the RESOLVED
  // map (not the raw context) so it never deselects while a fetch is pending.
  useEffect(() => {
    for (const algo of selectedAlgorithms) {
      const availability = availabilityMap[algo];
      if (availability && !availability.available) {
        toggleAlgorithm(algo);
      }
    }
  }, [availabilityMap]); // eslint-disable-line react-hooks/exhaustive-deps

  return (
    <div className="space-y-4">
      <h2 className="text-lg font-semibold md-text-accent">{t("step.analysis.title")}</h2>

      <ModeBanner idPrefix="wizard-mode" />
      {mode === "heap" && isSingleFile && dumpPath && (
        <div className="md-panel rounded-lg p-3 text-sm">
          <AllocatorSelector dumpPath={dumpPath} value={allocator} />
        </div>
      )}
      <div className="grid gap-3 sm:grid-cols-2">
        {/* Auto-Analyze option */}
        <button
          onClick={() => setAnalysisApproach("auto")}
          className={`w-full text-left p-4 rounded-lg border transition-colors ${
            analysisApproach === "auto"
              ? "border-[var(--md-accent-blue)] bg-[var(--md-bg-selected)] md-selected-surface"
              : "border-[var(--md-border)] hover:bg-[var(--md-bg-hover)]"
          }`}
        >
          <div className="font-medium">{t("step.analysis.auto.label")}</div>
          <div className="text-sm md-text-secondary mt-1">
            {t("step.analysis.auto.desc")}
          </div>
        </button>

        {/* Inspect Only option */}
        <button
          onClick={() => setAnalysisApproach("inspect")}
          className={`w-full text-left p-4 rounded-lg border transition-colors ${
            analysisApproach === "inspect"
              ? "border-[var(--md-accent-blue)] bg-[var(--md-bg-selected)] md-selected-surface"
              : "border-[var(--md-border)] hover:bg-[var(--md-bg-hover)]"
          }`}
        >
          <div className="font-medium">{t("step.analysis.inspect.label")}</div>
          <div className="text-sm md-text-secondary mt-1">
            {t("step.analysis.inspect.desc")}
          </div>
        </button>
      </div>
        {analysisApproach === "auto" && (
          <div className="grid gap-3 sm:grid-cols-2">
            {[true, false].map((available) => {
              const algorithms = allAlgos.filter((algo) => (availabilityMap[algo] ?? ALGO_AVAILABLE_PENDING).available === available);
              return algorithms.length > 0 && <fieldset className="md-panel rounded-lg p-2" key={String(available)}>
                <legend className="px-1 text-xs font-semibold">{t(available ? "step.analysis.ready" : "step.analysis.needsInputs")}</legend>
                {algorithms.map((algo) => {
              const availability = availabilityMap[algo] ?? ALGO_AVAILABLE_PENDING;
              const checked = selectedAlgorithms.includes(algo);
              return (
                <label
                  key={algo}
                  title={availability.reason ?? undefined}
                  className={`flex items-start gap-2 text-sm p-1 rounded ${
                    availability.available
                      ? "cursor-pointer hover:bg-[var(--md-bg-hover)]"
                      : "opacity-50 cursor-not-allowed"
                  }`}
                >
                  <input
                    type="checkbox"
                    checked={checked}
                    disabled={!availability.available}
                    onChange={() => toggleAlgorithm(algo)}
                    className="mt-0.5 accent-[var(--md-accent-blue)]"
                  />
                  <div>
                    <span className="font-medium">{t(`algorithms.${algo}.label`)}</span>
                    <span className="ml-2 md-text-muted text-xs">{t(`algorithms.${algo}.desc`)}</span>
                    {!availability.available && availability.reason && (
                      <span className="block text-xs mt-0.5" style={{ color: "var(--md-text-muted)" }}>
                        {availability.reason}
                      </span>
                    )}
                  </div>
                </label>
              );
                })}
              </fieldset>;
            })}
          </div>
        )}


      {/* Info note */}
      <p className="text-xs md-text-muted flex items-center gap-1.5">
        <span style={{ color: "var(--md-accent-blue)" }}>i</span>
        {t("step.analysis.note")}
      </p>
    </div>
  );
}

/** Sticky warning toast for an import that dropped something that matters. */
function notifyImportWarnings(imported: {
  secretsOnlyInExcluded?: number;
  warnings?: string[];
}): void {
  const lines = [
    ...((imported.secretsOnlyInExcluded ?? 0) > 0
      ? [i18n.t("import:warnings.secretsOnlyInExcluded", { count: imported.secretsOnlyInExcluded })]
      : []),
    ...(imported.warnings ?? []),
  ];
  if (lines.length === 0) return;
  notifyError(lines.join(" "), i18n.t("import:warnings.heading"), {
    severity: "warning",
    autoDismissMs: 0,
  });
}

export function Wizard() {
  const { t } = useTranslation("wizard");
  const {
    wizardStep,
    setWizardStep,
    setAppView,
    completeWizard,
    pathInfo,
    inputPath,
    analysisApproach,
  } = useAppStore(
    useShallow((s) => ({
      wizardStep: s.wizardStep,
      setWizardStep: s.setWizardStep,
      setAppView: s.setAppView,
      completeWizard: s.completeWizard,
      pathInfo: s.pathInfo,
      inputPath: s.inputPath,
      // Read here only to name the button below. `StepAnalysis` owns the
      // choice itself; this component just has to stop promising an analysis
      // the user has declined.
      analysisApproach: s.analysisApproach,
    })),
  );
  const [pathError, setPathError] = useState<string | null>(null);
  const [validating, setValidating] = useState(false);
  const [finishing, setFinishing] = useState(false);
  const [finishError, setFinishError] = useState<string | null>(null);
  const [inspection, setInspection] = useState<{ path: string; info: PathInfo }>();
  const [override, setOverrideState] = useState<InputOverride>(() => useImageStore.getState().wizardImageMode ? "image" : "auto");
  const latestOverride = useRef(override);
  const setOverride = (next: InputOverride) => {
    latestOverride.current = next;
    setOverrideState(next);
  };
  const [source, setSource] = useState<WizardSource | null>(() =>
    wizardStep > 0 && pathInfo?.exists ? { path: inputPath.trim(), override, info: pathInfo } : null,
  );
  const [visited, setVisited] = useState<string[]>(["Select Data"]);
  const [profileStatus, setProfileStatus] = useState(EMPTY_PROFILE);
  const [imageFolderCanAdvance, setImageFolderCanAdvance] = useState(false);
  // The "Memory image" choice must not outlive the wizard (Back to sessions).
  useEffect(() => () => useImageStore.getState().setWizardImageMode(false), []);
  const [inventory, setInventory] = useState<DiscoverDumpsResult | null>(null);
  const [capture, setCapture] = useState("");
  const [chosenFormat, setFormat] = useState("");
  const [excludedCaptures, setExcludedCaptures] = useState<Set<string>>(() => new Set());
  const availableFormats = [...new Set(inventory?.dumps.map((dump) => dump.kind) ?? [])];
  const selectedFormat = availableFormats.includes(chosenFormat) ? chosenFormat :
    availableFormats.includes("msl") ? "msl" : availableFormats[0];
  const formatCaptures = inventory?.dumps.filter((dump) => dump.kind === selectedFormat) ?? [];
  const selectedInventory = inventory && {
    ...inventory,
    dumps: formatCaptures.filter((dump) => !excludedCaptures.has(dump.path)),
  };
  const [captureCheck, setCaptureCheck] = useState<{
    paths: string;
    result?: ProcessCaptureCheck;
    error?: string;
  }>();
  const [checkingCaptures, setCheckingCaptures] = useState(false);
  const selectionKey = JSON.stringify(selectedInventory?.dumps.map((dump) => dump.path) ?? []);
  const currentCheck = captureCheck?.paths === selectionKey ? captureCheck : undefined;
  const checkedCohort = Boolean(currentCheck?.result?.can_align && currentCheck.result.binary_identity !== "mismatch");
  const checkSelectedCaptures = async () => {
    setCheckingCaptures(true);
    try {
      const result = await postJson<ProcessCaptureCheck>("/api/path/capture-preflight", {
        paths: selectedInventory?.dumps.map((dump) => dump.path) ?? [],
      });
      setCaptureCheck({ paths: selectionKey, result });
    } catch (error) {
      setCaptureCheck({ paths: selectionKey, error: readableFailure(error) });
    } finally {
      setCheckingCaptures(false);
    }
  };
  const [requestedGoal, setGoal] = useState<FolderGoal>(() => useAppStore.getState().pendingWorkspaceTool === "key-hunt" ? "hunt" : "analysis");
  const [quickStart, setQuickStart] = useState(false);
  const [recipe, setRecipe] = useState<PipelineRecipe>("blank");
  const [armedOracles, setArmedOracles] = useState<OracleEntry[]>([]);
  const [oracleId, setOracleId] = useState("");
  useEffect(() => {
    if (requestedGoal !== "hunt") return;
    let current = true;
    void listOracles().then(({ oracles }) => {
      if (current) setArmedOracles(oracles.filter((oracle) => oracle.armed));
    }).catch((error) => {
      if (current) setFinishError(readableFailure(error));
    });
    return () => { current = false; };
  }, [requestedGoal]);
  const captureCount = selectedInventory?.dumps.length ?? 0;
  const requiredCaptures = requestedGoal === "one" ? 1 : requestedGoal === "analysis" ? 0 : 2;
  const goal = captureCount < requiredCaptures || (requiredCaptures > 1 && selectedFormat !== "msl") ? "analysis" : requestedGoal;
  const [regionPreview, setRegionPreview] = useState<ImportPreview | null>(null);
  // Encrypted-.msl key inputs: component state only (outlives the Regions
  // step, never persisted), sent in the import-path POST body.
  const [decryption, setDecryption] = useState<WizardDecryption>({ keyMaterial: {}, decryptOutput: false });
  const categories = useRegionSelectionStore((s) => s.wizardCategories);
  const regionCount = categories.length;
  const mode = useAppStore((s) => s.mode);
  const algorithmCount = useAppStore((s) => s.selectedAlgorithms.length);

  const currentPath = inputPath.trim();
  const currentSource = source?.path === currentPath && source.override === override ? source : null;
  const inspected = inspection?.path === currentPath ? inspection.info : undefined;
  const currentInfo = currentSource?.info ?? inspected;
  const isDirectory = currentInfo?.is_directory ?? false;
  const imageFolder = isImageFolder(currentInfo, override);
  const hasRegions = currentSource?.info.exists === true;
  const showingImage = isMemoryImage(currentInfo, override);
  const sourceKey = source ? JSON.stringify([source.path, source.override]) : "";
  const steps = imageFolder ? ["Select Data", "Image captures", "Goal"] : showingImage
    ? ["Select Data", "Kernel profile", "View"]
    : isDirectory
      ? ["Select Data", "Directory Type", "Goal", ...(goal === "analysis" ? ["Analysis"] : [])]
      : ["Select Data", ...(hasRegions || (wizardStep === 0 && !!inputPath.trim()) ? ["Regions"] : []), "Analysis"];

  const currentStepName = steps[wizardStep] ?? steps[0];
  const profileBlocked = profileStatus.status === "pending" || profileStatus.draft;
  const jumpToView = useCallback(() => setWizardStep(2), [setWizardStep]);

  useEffect(() => {
    if (currentSource) {
      setVisited((previous) => previous.includes(currentStepName) ? previous : [...previous, currentStepName]);
    }
  }, [currentSource, currentStepName]);

  const canJump = (step: string) => !finishing && !validating &&
    (step === "Select Data" || Boolean(currentSource && visited.includes(step) &&
      !(step === "View" && profileBlocked) &&
      !(step === "Goal" && imageFolder && !imageFolderCanAdvance) &&
      !(step === "Analysis" && steps.includes("Regions") && regionCount === 0)));

  // Clear error when user changes the path
  useEffect(() => {
    setPathError(null);
  }, [inputPath]);

  // Back from step 0 leaves the wizard entirely rather than doing nothing.
  // Without this the wizard is a dead end: it is reached from the session list
  // (and from "New Session"), and every route out of it used to require
  // completing it. Note `escape` is bound to this callback too, so Escape at
  // step 0 now also returns to the session list.
  const goBack = useCallback(() => {
    const step = useAppStore.getState().wizardStep;
    if (step > 0) {
      setWizardStep(step - 1);
    } else {
      setAppView("landing");
    }
  }, [setWizardStep, setAppView]);

  const validateAndAdvance = useCallback(async () => {
    const path = useAppStore.getState().inputPath.trim();
    if (!path) return;
    setValidating(true);
    setPathError(null);
    try {
      const info = await getPathInfo(path, true);
      const store = useAppStore.getState();
      if (path !== store.inputPath.trim() || override !== latestOverride.current || store.appView !== "wizard") return;
      if (!info.exists) {
        setPathError(t("validation.pathNotExist", { path }));
        return;
      }
      if (override === "image" && !info.is_file && !info.is_directory) {
        setPathError(t("image:wizard.pathNotFile"));
        return;
      }
      if (info.is_directory && !isImageFolder(info, override) && info.dump_count === 0 && info.detected_mode === "unknown") {
        setPathError(t("validation.noDumps"));
        return;
      }
      if (!currentSource) {
        setVisited(["Select Data"]);
        setProfileStatus(EMPTY_PROFILE);
        setImageFolderCanAdvance(false);
        setInventory(null);
        setCapture("");
        setFormat("");
        setExcludedCaptures(new Set());
        setCaptureCheck(undefined);
        setRegionPreview(null);
        setDecryption({ keyMaterial: {}, decryptOutput: false });
        setFinishError(null);
        if (source) {
          const regions = useRegionSelectionStore.getState();
          const defaults = useRegionSelectionStore.getInitialState();
          regions.setWizardCategories(defaults.wizardCategories);
          regions.setWizardMaterialize(defaults.wizardMaterialize);
          regions.setWizardMaps(null);
        }
        if (info.is_file) store.setInputMode("file");
      }
      store.setPathInfo(info);
      setSource({ path, override, info });
      setWizardStep(1);
    } catch {
      const store = useAppStore.getState();
      if (path === store.inputPath.trim() && override === latestOverride.current && store.appView === "wizard") {
        setPathError(t("validation.validateFailed"));
      }
    } finally {
      setValidating(false);
    }
  }, [setWizardStep, t, override, currentSource, source]);

  /**
   * Apply the Regions choice, then enter the workspace. A conversion or
   * filtered copy replaces `inputPath` with the imported `.msl` (already
   * registered in the dump store, so `completeWizard` does not add it twice).
   */
  const finishWizard = useCallback(async () => {
    const app = useAppStore.getState();
    const regions = useRegionSelectionStore.getState();
    if (!hasRegions) {
      completeWizard();
      return;
    }
    app.setPendingWorkspaceTool(null);
    setFinishing(true);
    setFinishError(null);
    try {
      const outcome = await applyRegionSelection({
        inputMode: app.inputMode,
        inputPath: app.inputPath.trim(),
        categories: regions.wizardCategories,
        materialize: regions.wizardMaterialize,
        preview: regionPreview,
        keyMaterial: decryption.keyMaterial,
        decryptOutput: decryption.decryptOutput,
      });
      regions.setRegionFilter(outcome.regionFilter);
      if (outcome.imported) {
        const heap = useHeapStore.getState();
        const allocator = heap.dumps[app.inputPath.trim()]?.allocator;
        if (app.mode === "heap" && allocator) heap.setAllocator(outcome.imported.path, allocator);
        app.setInputPath(outcome.imported.path);
        notifyImportWarnings(outcome.imported);
      }
      completeWizard();
    } catch (e) {
      setFinishError(t("import:step.finishFailed", { message: readableFailure(e) }));
    } finally {
      setFinishing(false);
    }
  }, [hasRegions, completeWizard, regionPreview, decryption, t]);

  const selectQuickStart = (start: boolean) => {
    setQuickStart(start);
    setFinishError(null);
  };

  const openFolderGoal = async () => {
    const app = useAppStore.getState();
    const all = selectedInventory?.dumps ?? [];
    const selected = goal === "one"
      ? [all.find((dump) => dump.path === capture) ?? all[0]].filter(Boolean)
      : all;
    if (!selected.length || ((goal === "compare" || goal === "hunt") && !checkedCohort)) return;
    const sourcePaths = selected.map((dump) => dump.path);
    const pipeline = usePipelineStore.getState();
    const oracle = armedOracles.find((entry) => entry.id === oracleId);
    const defaults = usePipelineStore.getInitialState().form;
    // The recipe applies over a FRESH form, not whatever the last hunt left.
    const recipeForm = { ...defaults, ...recipeFormPatch(recipe, defaults.bruteForce) };
    if (goal === "hunt" && quickStart) {
      if (!oracle) return;
      // The wizard offers no plugin, pcap or memory-image controls: a fresh
      // form leaves ``emit`` and ``pcapPath`` unset, and the folder is a
      // process-dump capture, so there is no image-extraction evidence.
      const runForm = { ...recipeForm, sourcePaths, oracleId: oracle.id, oracleSha256: oracle.sha256 };
      setFinishing(true);
      setFinishError(null);
      try {
        // Key material entered on the pipeline's dumps stage (this tab only,
        // never persisted) unlocks encrypted ``.msl`` dumps here too.
        await pipeline.startRun(runRequestFromForm(runForm, { keyInputs: pipeline.keyInputs }));
        pipeline.updateForm(runForm);
      } catch (error) {
        setFinishError(readableFailure(error));
        return;
      } finally {
        setFinishing(false);
      }
    }
    const dumps = useDumpStore.getState();
    const loaded = new Map(dumps.dumps.map((entry) => [entry.path, entry.id]));
    const ids = selected.map((dump) => loaded.get(dump.path) ?? dumps.addDump({
      path: dump.path, name: baseName(dump.path), size: dump.size, format: dump.kind === "msl" ? "msl" : "raw",
    }));
    const selectedPaths = new Set(selected.map((dump) => dump.path));
    app.setCaptureFolder({
      kind: "process-dumps",
      path: app.inputPath.trim(),
      last_view: goal === "analysis" ? "one" : goal,
      executable_path: currentCheck?.result?.captures[0]?.executable,
      captures: (inventory?.dumps ?? []).map((dump) => ({
        path: dump.path,
        size: dump.size,
        selected: selectedPaths.has(dump.path),
        excluded: excludedCaptures.has(dump.path),
        mtime_ns: dump.mtime_ns,
        check: selectedPaths.has(dump.path) && checkedCohort ? "ready" : "unchecked",
      })),
    });
    dumps.setSelectedDumps(ids);
    dumps.setActiveDump(ids[0]);
    if (goal === "compare") app.setMode("exploration");
    if (goal === "hunt" && !quickStart) {
      pipeline.resetRun();
      pipeline.updateForm({ ...recipeForm, sourcePaths, oracleId: oracle?.id ?? null, oracleSha256: oracle?.sha256 ?? null });
    }
    if (goal === "one") {
      app.setInputMode("file");
      app.setInputPath(selected[0].path);
      dumps.setViewMode("single");
    } else {
      app.setInputMode("directory");
    }
    app.setAnalysisApproach("inspect");
    const regions = useRegionSelectionStore.getState();
    regions.setRegionFilter(categoriesToSpec(regions.wizardCategories));
    app.setPendingWorkspaceTool(goal === "hunt" ? "key-hunt" : goal === "compare" ? "consensus" : null);
    completeWizard();
  };

  const goForward = async () => {
    if (currentStepName === "Select Data") {
      await validateAndAdvance();
    } else if (currentStepName === "Goal" && goal !== "analysis") {
      await openFolderGoal();
    } else if (wizardStep < steps.length - 1) {
      setWizardStep(wizardStep + 1);
    } else {
      await finishWizard();
    }
  };

  const isLast = wizardStep === steps.length - 1;
  /**
   * What the final button promises.
   *
   * Both modes land on the workspace; only "auto" goes on to run the
   * algorithms (see the effect in `AnalysisPanel`). Calling it "Start Analysis"
   * after the user has explicitly chosen "Inspect Only" promised the one thing
   * that step exists to decline.
   */
  const finalActionKey = currentStepName === "Goal" && goal !== "analysis"
    ? goal === "hunt" && quickStart ? "step.goal.hunt.startAction" : `step.goal.${goal}.action` :
    analysisApproach === "inspect" ? "nav.openWorkspace" : "nav.startAnalysis";
  const nextDisabled =
    currentStepName === "Select Data"
      ? !inputPath.trim() || validating
      : currentStepName === "Kernel profile"
        ? profileBlocked
      : currentStepName === "Regions"
        ? regionCount === 0
        : finishing || (currentStepName === "Goal" && !imageFolder &&
          (((goal === "hunt" || goal === "compare") && !checkedCohort) ||
            (goal === "hunt" && quickStart && !armedOracles.some((oracle) => oracle.id === oracleId))));

  const kind = showingImage ? "memory-image" : isDirectory ? "directory" : "process-dump";
  const pathSummary = currentSource?.info.is_file ? `${baseName(currentPath)} · ${formatBytes(currentSource.info.file_size)}` : "";
  const kept = regionPreview?.regions.filter((region) => categories.includes(region.category)) ?? [];
  const keptBytes = kept.reduce((size, region) => size + region.captured_bytes, 0);
  const summaries = {
    "Select Data": pathSummary,
    "Kernel profile": currentSource && profileStatus.path ? baseName(profileStatus.path) : "",
    Regions: regionPreview ? t("regionStepSummary", { count: kept.length, total: regionPreview.regions.length }) : "",
    Analysis: t("analysisStepSummary", {
      mode: t(`analysis:modeBanner.${mode}Name`),
      details: analysisApproach === "inspect" ? t("step.analysis.inspect.label") : t("algorithmCount", { count: algorithmCount }),
    }),
  };

  return (
    <>
      <div inert aria-hidden="true"><SessionLanding background /></div>
      <Modal title={t("titleWithKind", { kind: t(`landing:kind.${kind}`) })}
        icon={`kind-${kind}`} iconClassName={`session-kind-tile session-kind-${kind}`}
        description={t(`step.intro.${kind}`)} wide maxWidth={960} topAligned onClose={() => { if (!finishing) setAppView("landing"); }}
        testId="new-session-wizard" closeOnBackdrop={false}
        footer={<div className="flex w-full flex-wrap items-center gap-2">
          <span className="mr-auto text-xs md-text-muted">{regionPreview && t("summary", {
            count: kept.length,
            bytes: formatBytes(keptBytes),
          })}</span>
          {wizardStep > 0 && <button disabled={finishing} onClick={goBack} className="rounded border border-[var(--md-border)] px-3 py-2">{t("common:back")}</button>}
          <button disabled={finishing} onClick={() => setAppView("landing")} className="rounded px-3 py-2">{wizardStep === 0 ? t("nav.backToSessions") : t("common:cancel")}</button>
          {currentStepName !== "View" && !(imageFolder && wizardStep > 0) && <button onClick={goForward} disabled={nextDisabled}
            className="rounded bg-[var(--md-accent-blue)] px-4 py-2 font-semibold md-text-on-accent disabled:opacity-50">
            {validating || finishing ? t("working")
              : currentStepName === "Kernel profile" && !profileStatus.path ? t("image:wizard.continueWithoutProfile")
              : isLast ? t(finalActionKey) : t("common:next")}
          </button>}
        </div>}>
        <StepIndicator steps={steps} current={wizardStep} summaries={summaries}
          profileApplied={Boolean(currentSource && profileStatus.path)} canJump={canJump} onJump={setWizardStep} />
        {currentStepName === "Select Data" && <StepSelectData error={pathError} override={override} setOverride={setOverride} onInspect={setInspection} />}
        {source && (currentStepName === "Regions" || visited.includes("Regions")) &&
          <div key={`regions:${sourceKey}`} hidden={currentStepName !== "Regions"}>
            <StepRegions path={source.path} pathInfo={source.info} onPreviewChange={setRegionPreview}
              decryption={decryption} onDecryptionChange={setDecryption} />
          </div>}
        {source && isImageFolder(source.info, source.override) && (
          <div key={`image-folder:${sourceKey}`} hidden={!imageFolder || wizardStep === 0}>
            <WizardImageFolder path={source.path} step={currentStepName === "Goal" ? "Goal" : "Image captures"}
              includeAmbiguous={source.override === "image"} onCanAdvanceChange={setImageFolderCanAdvance} />
          </div>
        )}
        {source && (currentStepName === "Directory Type" || visited.includes("Directory Type")) && (
          <div key={`directory:${sourceKey}`} hidden={currentStepName !== "Directory Type"} className="space-y-4">
            <StepDirectoryType source={source} onCaptureInventory={setInventory} />
            {availableFormats.length > 0 && <label className="grid gap-1 text-sm">
              {t("step.goal.format")}
              <select className="rounded border border-[var(--md-border)] bg-[var(--md-bg-secondary)] p-2 font-mono"
                value={selectedFormat} onChange={(event) => { setFormat(event.target.value); setCapture(""); }}>
                {availableFormats.map((format) => <option key={format} value={format}>{format}</option>)}
              </select>
            </label>}
            {formatCaptures.length > 0 && <fieldset className="space-y-2">
              <legend className="text-sm font-semibold">{t("step.goal.captures")}</legend>
              <div className="max-h-48 overflow-y-auto">
                {formatCaptures.map((dump) => <label key={dump.path} className="flex items-center gap-2 py-1 text-sm">
                  <input type="checkbox" checked={!excludedCaptures.has(dump.path)}
                    onChange={(event) => {
                      const checked = event.target.checked;
                      setExcludedCaptures((current) => {
                        const next = new Set(current);
                        if (checked) next.delete(dump.path);
                        else next.add(dump.path);
                        return next;
                      });
                    }} />
                  <span className="break-all font-mono" title={dump.path}>{dump.run}/{baseName(dump.path)}</span>
                </label>)}
              </div>
            </fieldset>}
            {selectedFormat === "msl" && captureCount > 1 && <div className="space-y-2 text-sm">
              <button type="button" className="rounded border border-[var(--md-border)] px-3 py-1.5 hover:bg-[var(--md-bg-hover)] disabled:opacity-50"
                disabled={checkingCaptures} onClick={() => void checkSelectedCaptures()}>
                {t(checkingCaptures ? "step.goal.checking" : "step.goal.checkCaptures")}
              </button>
              {currentCheck?.error && <p role="alert">{currentCheck.error}</p>}
              {currentCheck?.result && <div role="status" className="space-y-1">
                <p>{t(currentCheck.result.can_align ? "step.goal.aligned" : "step.goal.noAlignment", {
                  count: currentCheck.result.shared_regions,
                })}</p>
                <p>{t(`step.goal.binary.${currentCheck.result.binary_identity}`)}</p>
                {currentCheck.result.captures.filter((row) => row.error).map((row) =>
                  <p key={row.path}>{baseName(row.path)} · {row.error}</p>)}
              </div>}
            </div>}
          </div>
        )}
        {currentStepName === "Goal" && !imageFolder && <div className="space-y-2">
          {(goal === "hunt" || goal === "compare") && !checkedCohort &&
            <p role="status" className="text-sm md-text-secondary">{t("step.goal.checkBeforeContinuing")}</p>}
          <FolderGoalStep goal={goal} onGoal={setGoal} multiFormatSupported={selectedFormat === "msl"}
            inventory={selectedInventory} capture={capture} onCapture={setCapture} quickStart={quickStart}
            onQuickStart={selectQuickStart} oracles={armedOracles} oracleId={oracleId} onOracle={setOracleId} recipe={recipe} onRecipe={setRecipe}
            submitting={finishing} />
        </div>}
        {currentStepName === "Analysis" && <StepAnalysis />}
        {source && isMemoryImage(source.info, source.override) &&
          <WizardImageSetup key={sourceKey} path={source.path} step={currentStepName}
            onAdvance={jumpToView} onProfileChange={setProfileStatus} />}
        {finishing && <p role="status" className="mt-3 text-sm md-text-muted">{t("import:step.finishing")}</p>}
        {finishError && <p role="alert" className="mt-3 text-sm text-[var(--md-accent-red)]">{finishError}</p>}
      </Modal>
    </>
  );
}

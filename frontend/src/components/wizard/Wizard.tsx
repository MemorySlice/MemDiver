import { useCallback, useEffect, useState } from "react";
import { useShallow } from "zustand/react/shallow";
import { useTranslation } from "react-i18next";
import { WizardImageSetup } from "./WizardImageSetup";
import { FileBrowser } from "@/components/wizard/FileBrowser";
import { getPathInfo } from "@/api/client";
import { useAppStore, VERIFICATION_ALGORITHMS, EXPLORATION_ALGORITHMS } from "@/stores/app-store";
import { useDebounced } from "@/hooks/useDebounced";
import { ModeBanner } from "@/components/analysis/ModeBanner";
import { Modal } from "@/components/common/Modal";
import { SessionLanding } from "@/components/landing/SessionLanding";
import { SessionIcon } from "@/components/common/SessionIcon";
import { formatBytes } from "@/utils/format-bytes";
import { getAlgorithmAvailability, type AlgorithmAvailability } from "@/api/algorithms";
import { readableFailure } from "@/api/client";
import type { ImportPreview, PathInfo } from "@/api/types";
import { StepRegions, type WizardDecryption } from "@/components/wizard/StepRegions";
import { applyRegionSelection } from "@/components/wizard/apply-region-selection";
import { useRegionSelectionStore } from "@/stores/region-selection-store";
import { notifyError } from "@/utils/errorNotifier";
import { useImageStore } from "@/stores/image-store";
import i18n from "@/i18n";

const ALGO_AVAILABLE_PENDING: AlgorithmAvailability = { available: true, reason: null };

const STEP_INDICATOR_KEYS: Record<string, string> = {
  "Select Data": "step.indicator.selectData",
  "Regions": "import:step.indicator",
  "Directory Type": "step.indicator.directoryType",
  "Analysis": "step.indicator.analysis",
  "Kernel profile": "image:wizard.profileTitle",
  "View": "image:wizard.viewTitle",
};

function StepIndicator({ steps, current, summaries }: { steps: string[]; current: number; summaries: Record<string, string> }) {
  const { t } = useTranslation("wizard");
  return (
    <ol className="mb-5 flex flex-wrap gap-2 border-b border-[var(--md-border)] py-3">
      {steps.map((step, index) => (
        <li key={step} aria-current={index === current ? "step" : undefined}
          className={`flex items-center gap-2 rounded-lg border px-3 py-2 ${index === current ? "border-[var(--md-accent-blue)]" : "border-transparent"}`}>
          <span className={`grid h-6 w-6 place-items-center rounded-full text-xs ${index < current ? "wizard-step-complete" : index === current ? "bg-[var(--md-accent-blue)] md-text-on-accent" : "bg-[var(--md-bg-secondary)]"}`}>
            {index < current ? <SessionIcon name="check" size={12} /> : index + 1}
          </span>
          <span className="text-xs"><strong className="block">{t(STEP_INDICATOR_KEYS[step] ?? step)}</strong>
            {summaries[step] && <span className="md-text-muted">{summaries[step]}</span>}</span>
        </li>
      ))}
    </ol>
  );
}

type InputOverride = "auto" | "dump" | "image";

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
      <h2 className="text-lg font-semibold md-text-accent">{t("step.selectData.title")}</h2>
      <p className="text-sm md-text-secondary">
        {t("step.selectData.description")}
      </p>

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
          className="px-4 py-2 rounded font-medium md-text-on-accent transition-all"
          style={{ background: "var(--md-accent-blue)" }}
        >
          {t("step.selectData.open")}
        </button>
      </div>

      <div className="flex flex-wrap items-center gap-3">
        {detected && <p className={`min-w-64 flex-1 rounded border border-[var(--md-border)] p-3 text-sm
          ${detectedKind ? "md-bg-success-subtle md-text-success" : "bg-[var(--md-bg-secondary)] md-text-secondary"}`}>
          <SessionIcon name={detectedKind ? "status-success" : "status-info"} />{" "}
          {detectedKind ? t("step.selectData.detected", { type: t(`landing:kind.${detectedKind}`) })
            : t("step.selectData.ambiguous")}
          {detected.memory_format === "msl" && <span> · {format}</span>}
        </p>}
        {(!detected?.is_directory || override !== "auto") && (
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
        )}
      </div>
      {detected?.is_file && Number.isFinite(detected.file_size) && (
        <dl className="grid gap-2 sm:grid-cols-2">
          {format && <div className="rounded border border-[var(--md-border)] p-3">
            <dt className="text-xs md-text-muted">{t("step.selectData.format")}</dt>
            <dd className="mt-1 font-mono text-sm">{format}</dd>
          </div>}
          <div className="rounded border border-[var(--md-border)] p-3">
            <dt className="text-xs md-text-muted">{t("step.selectData.size")}</dt>
            <dd className="mt-1 font-mono text-sm">{formatBytes(detected.file_size)}</dd>
          </div>
        </dl>
      )}

      {error && <p className="text-sm" style={{ color: "var(--md-accent-red)" }}>{error}</p>}

      {/* Collapsible reference data section */}
      <button
        onClick={() => setShowAdvanced(!showAdvanced)}
        className="text-sm md-text-secondary hover:md-text-primary transition-colors"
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

function StepDirectoryType() {
  const { t } = useTranslation("wizard");
  const { inputMode, setInputMode, pathInfo } = useAppStore(
    useShallow((s) => ({
      inputMode: s.inputMode,
      setInputMode: s.setInputMode,
      pathInfo: s.pathInfo,
    })),
  );
  const detectedMode = pathInfo?.detected_mode;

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
      <div className="flex gap-3">
        {options.map((o) => (
          <button
            key={o.value}
            onClick={() => setInputMode(o.value)}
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
      <div className="space-y-3">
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

        {/* Algorithm checkboxes (only visible when auto is selected) */}
        {analysisApproach === "auto" && (
          <div className="ml-4 space-y-1.5">
            {allAlgos.map((algo) => {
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
          </div>
        )}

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
  const [imageMode, setImageMode] = useState(false);
  const [inspection, setInspection] = useState<{ path: string; info: PathInfo }>();
  const [override, setOverride] = useState<InputOverride>(() => useImageStore.getState().wizardImageMode ? "image" : "auto");
  // The "Memory image" choice must not outlive the wizard (Back to sessions).
  useEffect(() => () => useImageStore.getState().setWizardImageMode(false), []);
  const [regionPreview, setRegionPreview] = useState<ImportPreview | null>(null);
  // Encrypted-.msl key inputs: component state only (outlives the Regions
  // step, never persisted), sent in the import-path POST body.
  const [decryption, setDecryption] = useState<WizardDecryption>({ keyMaterial: {}, decryptOutput: false });
  const categories = useRegionSelectionStore((s) => s.wizardCategories);
  const regionCount = categories.length;
  const mode = useAppStore((s) => s.mode);
  const algorithmCount = useAppStore((s) => s.selectedAlgorithms.length);

  // Dynamic step list based on path detection. "Regions" needs a validated
  // path to preview, so it only appears once the path is known to exist.
  const inspected = inspection?.path === inputPath.trim() ? inspection?.info : undefined;
  const isDirectory = (wizardStep === 0 ? inspected : pathInfo)?.is_directory ?? false;
  const hasRegions = pathInfo?.exists === true;
  const showingImage = wizardStep === 0 ? override === "image" || (override === "auto" && inspected?.memory_kind === "image") : imageMode;
  const steps = showingImage
    ? ["Select Data", "Kernel profile", "View"]
    : [
        "Select Data",
        ...(hasRegions || (wizardStep === 0 && !!inputPath.trim()) ? ["Regions"] : []),
        ...(isDirectory ? ["Directory Type"] : []),
        "Analysis",
      ];

  // Map wizard step index to component
  const currentStepName = steps[wizardStep] ?? steps[0];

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
      if (path !== store.inputPath.trim() || store.appView !== "wizard") return;
      store.setPathInfo(info);
      if (!info.exists) {
        setPathError(t("validation.pathNotExist", { path }));
        return;
      }
      if (override === "image" && !info.is_file) {
        setPathError(t("image:wizard.pathNotFile"));
        return;
      }
      if (info.is_file) store.setInputMode("file");
      setImageMode(info.is_file && (override === "image" || (override === "auto" && info.memory_kind === "image")));
      if (info.is_directory && info.dump_count === 0 && info.detected_mode === "unknown") {
        setPathError(t("validation.noDumps"));
        return;
      }
      setWizardStep(1);
    } catch {
      setPathError(t("validation.validateFailed"));
    } finally {
      setValidating(false);
    }
  }, [setWizardStep, t, override]);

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

  const goForward = useCallback(async () => {
    if (currentStepName === "Select Data") {
      await validateAndAdvance();
    } else if (wizardStep < steps.length - 1) {
      setWizardStep(wizardStep + 1);
    } else {
      await finishWizard();
    }
  }, [wizardStep, steps.length, setWizardStep, finishWizard, currentStepName, validateAndAdvance]);

  const isLast = wizardStep === steps.length - 1;
  /**
   * What the final button promises.
   *
   * Both modes land on the workspace; only "auto" goes on to run the
   * algorithms (see the effect in `AnalysisPanel`). Calling it "Start Analysis"
   * after the user has explicitly chosen "Inspect Only" promised the one thing
   * that step exists to decline.
   */
  const finalActionKey =
    analysisApproach === "inspect" ? "nav.openWorkspace" : "nav.startAnalysis";
  const nextDisabled =
    currentStepName === "Select Data"
      ? !inputPath.trim() || validating
      : currentStepName === "Regions"
        ? regionCount === 0
        : finishing;

  const kind = showingImage ? "memory-image" : isDirectory ? "directory" : "process-dump";
  const pathSummary = pathInfo?.is_file ? `${inputPath.split(/[\\/]/).at(-1)} · ${formatBytes(pathInfo.file_size)}` : "";
  const kept = regionPreview?.regions.filter((region) => categories.includes(region.category)) ?? [];
  const keptBytes = kept.reduce((size, region) => size + region.captured_bytes, 0);
  const summaries = {
    "Select Data": pathSummary,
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
        description={t(`step.intro.${kind}`)} wide onClose={() => setAppView("landing")}
        testId="new-session-wizard" closeOnBackdrop={false}
        footer={<div className="flex w-full flex-wrap items-center gap-2">
          <span className="mr-auto text-xs md-text-muted">{regionPreview && t("summary", {
            count: kept.length,
            bytes: formatBytes(keptBytes),
          })}</span>
          {wizardStep > 0 && <button onClick={goBack} className="rounded border border-[var(--md-border)] px-3 py-2">{t("common:back")}</button>}
          <button onClick={() => setAppView("landing")} className="rounded px-3 py-2">{wizardStep === 0 ? t("nav.backToSessions") : t("common:cancel")}</button>
          {!(imageMode && currentStepName === "View") && <button onClick={goForward} disabled={nextDisabled}
            className="rounded bg-[var(--md-accent-blue)] px-4 py-2 font-semibold md-text-on-accent disabled:opacity-50">
            {validating || finishing ? t("working")
              : isLast ? t(finalActionKey) : t("common:next")}
          </button>}
        </div>}>
        <StepIndicator steps={steps} current={wizardStep} summaries={summaries} />
        {currentStepName === "Select Data" && <StepSelectData error={pathError} override={override} setOverride={setOverride} onInspect={setInspection} />}
        {currentStepName === "Regions" && <StepRegions onPreviewChange={setRegionPreview}
          decryption={decryption} onDecryptionChange={setDecryption} />}
        {currentStepName === "Directory Type" && <StepDirectoryType />}
        {currentStepName === "Analysis" && <StepAnalysis />}
        {imageMode && wizardStep > 0 && <WizardImageSetup key={inputPath} path={inputPath.trim()} step={currentStepName} />}
        {finishing && <p role="status" className="mt-3 text-sm md-text-muted">{t("import:step.finishing")}</p>}
        {finishError && <p role="alert" className="mt-3 text-sm text-[var(--md-accent-red)]">{finishError}</p>}
      </Modal>
    </>
  );
}

import { useAppStore } from "@/stores/app-store";
/**
 * Stage 3 — threshold form + Run button.
 *
 * Exposes the `ReduceParams` numeric knobs and brute-force options
 * the user can tune before committing to a run. Sensible defaults
 * live in the store from {@link pipeline-store.ts}; the gocryptfs
 * recipe pre-populates these to the IMF paper values.
 *
 * The two optional tail stages are opted into from here as well:
 * ``emit`` (write a Volatility 3 plugin from the best hit, which is
 * what fills the results screen's Plugin tab) and ``nsweep`` (re-fold
 * a fresh consensus at every N and build the interactive report that
 * fills the Report tab). Both keys are omitted from the request body
 * entirely while their checkbox is off, so a run configured the way
 * runs were configured before they existed sends a byte-identical body.
 *
 * Hitting "Run pipeline" POSTs `/api/pipeline/run` with the current
 * form + oracle id, persists the returned ``task_id`` to the store
 * (which flips ``status`` to ``"pending"``), and advances the
 * wizard to the ``running`` stage. The run dashboard then takes
 * over via the WebSocket subscription in PipelinePanel.
 */

import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";

import type {
  CandidateOrderName,
  EmitParams,
  EmitTemplate,
  NSweepParams,
} from "@/api/pipeline";
import { readableFailure } from "@/api/client";
import type { WizardStage } from "@/stores/pipeline-store";
import {
  heapMethodEmitsPlugin,
  heapMethodOf,
  pipelineMethodOf,
  usePipelineStore,
} from "@/stores/pipeline-store";
import { imageExtractionEvidence, runRequestFromForm } from "@/stores/pipeline-run-request";
import { useOracleStore } from "@/stores/oracle-store";
import type { HeapPolicy } from "@/api/types";
import { HeapPolicySelect } from "@/components/charts/HeapPolicySelect";
import { defaultNValues, parseNValues } from "@/utils/n-values";
import { defaultFloorForN } from "@/utils/variance-floor";

import { EXPECTED_KEYS_BY_RECIPE, recipeForOracle, type ExpectedKeysRecipe } from "./recipes";
import { ScudoMethodPanel } from "./ScudoMethodPanel";
import { TestPcapPicker } from "./TestPcapPicker";

/** Caption + hover-help bubble shared by every field control below. */
function FieldLabel({ label, help }: { label: string; help: string }) {
  return (
    <div className="flex items-center gap-1.5 text-xs">
      <span className="md-text-secondary">{label}</span>
      <span
        className="inline-block w-3.5 h-3.5 text-[9px] text-center leading-[14px] rounded-full bg-[var(--md-bg-hover)] md-text-muted cursor-help"
        title={help}
      >
        ?
      </span>
    </div>
  );
}

const FIELD_INPUT_CLASS =
  "mt-0.5 w-full px-2 py-1 text-xs bg-[var(--md-bg-primary)] border border-[var(--md-border)] rounded font-mono";

interface NumericFieldProps {
  label: string;
  help: string;
  value: number;
  step?: number;
  min?: number;
  testId?: string;
  onChange: (value: number) => void;
}

function NumericField({
  label,
  help,
  value,
  step = 1,
  min,
  testId,
  onChange,
}: NumericFieldProps) {
  return (
    <label className="block">
      <FieldLabel label={label} help={help} />
      <input
        type="number"
        value={value}
        step={step}
        min={min}
        data-testid={testId}
        onChange={(e) => {
          if (e.target.value === "") return;
          const v = Number(e.target.value);
          if (!Number.isNaN(v)) onChange(v);
        }}
        className={FIELD_INPUT_CLASS}
      />
    </label>
  );
}

interface OptionalNumberFieldProps {
  label: string;
  help: string;
  /** ``null`` renders an empty input, which means "unset" to the caller. */
  value: number | null;
  placeholder: string;
  step?: number;
  min?: number;
  testId?: string;
  hint?: string;
  hintTestId?: string;
  onChange: (value: number | null) => void;
}

/** A number input whose empty state is a meaningful "unset" (auto / no minimum). */
function OptionalNumberField({
  label, help, value, placeholder, step = 1, min, testId, hint, hintTestId, onChange,
}: OptionalNumberFieldProps) {
  return (
    <label className="block">
      <FieldLabel label={label} help={help} />
      <input
        type="number"
        value={value ?? ""}
        placeholder={placeholder}
        step={step}
        min={min}
        data-testid={testId}
        onChange={(e) => {
          if (e.target.value === "") { onChange(null); return; }
          const v = Number(e.target.value);
          if (!Number.isNaN(v)) onChange(v);
        }}
        className={FIELD_INPUT_CLASS}
      />
      {hint && <p className="mt-0.5 text-[10px] md-text-muted" data-testid={hintTestId}>{hint}</p>}
    </label>
  );
}

const ORDER_OPTIONS: ReadonlyArray<{ value: CandidateOrderName; labelKey: string }> = [
  { value: "rank", labelKey: "stages.thresholds.orderRank" },
  { value: "offset", labelKey: "stages.thresholds.fixedFloor" },
  { value: "variance", labelKey: "setup.varianceRanked" },
];

function isCandidateOrder(value: string): value is CandidateOrderName {
  return ORDER_OPTIONS.some((option) => option.value === value);
}

/**
 * Pre-fill "Expected keys (at least)" from the target the armed oracle
 * implies (TLS 1.3 / SSH / gocryptfs), once per target and only while the
 * field is unset, so a value the analyst typed (or cleared) is never undone.
 */
function useExpectedKeysPrefill(): ExpectedKeysRecipe | null {
  const form = usePipelineStore((s) => s.form);
  const updateForm = usePipelineStore((s) => s.updateForm);
  const oracle = useOracleStore((s) => s.uploaded.find((entry) => entry.id === form.oracleId));
  const recipe = recipeForOracle({
    pcapPath: form.pcapPath, filename: oracle?.filename, formatKind: oracle?.format_kind,
  });
  const applied = useRef<ExpectedKeysRecipe | null>(null);
  const unset = form.expectedKeys == null;
  useEffect(() => {
    if (!recipe || applied.current === recipe) return;
    applied.current = recipe;
    if (unset) updateForm({ expectedKeys: EXPECTED_KEYS_BY_RECIPE[recipe] });
  }, [recipe, unset, updateForm]);
  return recipe;
}

interface TextFieldProps {
  label: string;
  help: string;
  value: string;
  testId?: string;
  onChange: (value: string) => void;
}

function TextField({ label, help, value, testId, onChange }: TextFieldProps) {
  return (
    <label className="block">
      <FieldLabel label={label} help={help} />
      <input
        type="text"
        value={value}
        data-testid={testId}
        onChange={(e) => onChange(e.target.value)}
        className={FIELD_INPUT_CLASS}
      />
    </label>
  );
}

/**
 * Opt-in defaults for the emit stage, mirroring ``EmitParams`` in
 * api/routers/pipeline.py. Every backend field is already defaulted there,
 * so the checkbox alone is enough to enable the stage; these values only
 * pre-populate the controls with what the backend would have chosen.
 */
const DEFAULT_EMIT: EmitParams = {
  name: "memdiver_plugin",
  min_static_ratio: 0.3,
  template: "auto",
};

/**
 * A plugin name the backend takes as it stands (``EmitParams`` refuses anything
 * else with a 422): the plugin's module and class, so an ASCII Python identifier.
 */
const PLUGIN_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;
/** The fix offered for a bad name, as ``architect.vol3_recipe.recipe_name_for`` makes it. */
const pluginNameFix = (name: string): string => {
  const fixed = name.replace(/[^A-Za-z0-9_]/gu, "_");
  return /^[0-9]/.test(fixed) ? `p_${fixed}` : fixed;
};

/** The selector's order: the backend default first. */
const EMIT_TEMPLATES: readonly EmitTemplate[] = ["auto", "anchor", "proven"];
/** The i18n suffix of each template's option label and hint. */
const EMIT_TEMPLATE_KEY: Record<EmitTemplate, string> = { auto: "Auto", anchor: "Anchor", proven: "Proven" };


interface Props {
  onAdvance: (next: WizardStage) => void;
  runBlocked?: boolean;
}

export function StageThresholds({ onAdvance, runBlocked = false }: Props) {
  const { t } = useTranslation("pipeline");
  const form = usePipelineStore((s) => s.form);
  const updateForm = usePipelineStore((s) => s.updateForm);

  const [submitting, setSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState<string | null>(null);
  const keysRecipe = useExpectedKeysPrefill();

  const patchReduce = (patch: Partial<typeof form.reduce>): void => {
    updateForm({ reduce: { ...form.reduce, ...patch } });
  };
  /** `undefined` ("Automatic") drops the key so the request omits it entirely. */
  const setHeapPolicy = (heap_policy: HeapPolicy | undefined): void => {
    const reduce = { ...form.reduce, heap_policy };
    if (heap_policy === undefined) delete reduce.heap_policy;
    updateForm({ reduce });
  };
  const patchBrute = (patch: Partial<typeof form.bruteForce>): void => {
    updateForm({ bruteForce: { ...form.bruteForce, ...patch } });
  };

  // Both optional stages are represented by `null` when off, which is exactly
  // what the backend's `Optional[...] = None` gating reads (api/routers/
  // pipeline.py `optional_stage_present`).
  const emitOn = form.emit !== null;
  // The N-sweep harness re-runs the oracle at every N, and since P2.2 that
  // oracle can be either source: `_run_nsweep` forwards `pcap_path` /
  // `tls_client_random` the same way `_run_brute_force` does, so a pcap run
  // sweeps against the capture with no BYO oracle file involved. `pcapOracle`
  // survives only to word the hint, not to gate the stage.
  const pcapOracle = Boolean(form.pcapPath?.trim());
  const nsweepOn = form.nsweep !== null;
  // A heap method (Scudo, Windows heap, Go heap) compares chunks/blocks/slots,
  // not byte positions, so the positional-only stages are off and say why.
  const heapMethod = heapMethodOf(form);
  const heapMethodOn = heapMethod !== null;
  // Scudo writes its own plugin (one template, no variance knobs); the other
  // heap methods refuse the stage.
  const heapPlugin = heapMethodEmitsPlugin(form);
  const emitLocked = heapMethodOn && !heapPlugin;
  // On ``auto`` the positional-only options stay usable, but setting one makes
  // the server pick the positional method; each says so.
  const autoMethod = pipelineMethodOf(form) === "auto";
  const autoPositionalNote = autoMethod && (
    <p className="text-[10px] md-text-muted" data-testid="auto-positional-note">
      {t("stages.thresholds.method.autoPositionalNote")}
    </p>
  );

  // The N list is edited as free text so intermediate states ("2," while
  // typing) do not have to round-trip through the store as numbers.
  const [nValuesText, setNValuesText] = useState<string>(() =>
    (form.nsweep?.n_values ?? defaultNValues(form.sourcePaths.length)).join(","),
  );

  const patchEmit = (patch: Partial<EmitParams>): void => {
    updateForm({ emit: { ...DEFAULT_EMIT, ...form.emit, ...patch } });
  };
  // Every template is kept (and sent) explicitly: an omitted one means "auto"
  // server-side, so dropping "anchor" would silently turn it into "auto".
  const setEmitTemplate = (template: EmitTemplate): void => {
    updateForm({ emit: { ...DEFAULT_EMIT, ...form.emit, template } });
  };
  const chosenTemplate = form.emit?.template;
  const emitTemplate: EmitTemplate = chosenTemplate && EMIT_TEMPLATES.includes(chosenTemplate) ? chosenTemplate : "auto";
  const toggleEmit = (on: boolean): void => {
    updateForm({ emit: on ? { ...DEFAULT_EMIT, ...form.emit } : null });
  };
  /** One test capture per dump; all empty drops the list (each dump then pairs by name). */
  const setTestPcap = (index: number, value: string): void => {
    const captures = form.sourcePaths.map((_path, i) => (i === index ? value : form.emit?.test_pcaps?.[i] ?? ""));
    patchEmit({ test_pcaps: captures.some((path) => path?.trim()) ? captures : null });
  };

  /** The grid the sweep last carried, kept across an off/on flick of the box. */
  const lastNSweep = useRef<NSweepParams | null>(form.nsweep);

  const resolvedNValues = (): number[] => {
    const parsed = parseNValues(nValuesText);
    return parsed.length > 0 ? parsed : defaultNValues(form.sourcePaths.length);
  };
  const patchNSweep = (patch: Partial<NSweepParams>): void => {
    updateForm({ nsweep: { n_values: resolvedNValues(), ...form.nsweep, ...patch } });
  };
  const toggleNSweep = (on: boolean): void => {
    // Re-checking the box must restore whatever the recipe (or the user) last
    // put in stride / exhaustive / key_sizes: rebuilding a bare `{ n_values }`
    // here silently dropped them, so an off/on flick quietly re-configured the
    // sweep's candidate grid. Same spread shape as `toggleEmit` above, over the
    // remembered grid instead of a constant -- the sweep has no equivalent of
    // DEFAULT_EMIT because `null` (not an empty object) is what "off" means on
    // the wire, so the previous values have to be held here.
    if (!on) lastNSweep.current = form.nsweep;
    updateForm({
      nsweep: on ? { n_values: resolvedNValues(), ...lastNSweep.current } : null,
    });
  };
  /**
   * `--first-hit` in CLI terms, and the inverse of the wire field: the user
   * asks to STOP at the first verified key, which is `exhaustive: false`.
   */
  const setStopAtFirstHit = (stopAtFirstHit: boolean): void => {
    patchNSweep({ exhaustive: !stopAtFirstHit });
  };

  async function submit(): Promise<void> {
    const pcapPath = form.pcapPath?.trim() ?? "";
    // Exactly one oracle source: an armed BYO oracle OR a pcap of the session.
    if (!form.oracleId && !pcapPath) {
      setSubmitError(t("stages.thresholds.noOracleError"));
      return;
    }
    if (form.sourcePaths.length === 0) {
      setSubmitError(t("stages.thresholds.noDumpsError"));
      return;
    }
    if (heapMethod && form.sourcePaths.length < 2) {
      setSubmitError(t(`stages.thresholds.${heapMethod}NeedsTwoDumps`));
      return;
    }
    // Blank is the backend default; anything else must already be an identifier.
    const pluginName = form.emit?.name?.trim() ?? "";
    if (form.emit && pluginName && !PLUGIN_NAME.test(pluginName)) {
      setSubmitError(t("stages.thresholds.pluginNameError", {
        name: pluginName, fix: pluginNameFix(pluginName),
      }));
      return;
    }
    setSubmitError(null);
    setSubmitting(true);
    try {
      const imageExtraction = imageExtractionEvidence(form.sourcePaths, useAppStore.getState().captureFolder);
      const { keyInputs, startRun } = usePipelineStore.getState();
      await startRun(runRequestFromForm(form, { imageExtraction, keyInputs }));
      onAdvance("running");
    } catch (err) {
      setSubmitError(readableFailure(err));
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="p-4 space-y-3">
      <div>
        <h3 className="text-sm font-semibold md-text-accent">
          {t("stages.thresholds.title")}
        </h3>
        {!heapMethodOn && (
          <p className="text-xs md-text-muted">
            {t("stages.thresholds.subtitlePrefix")}{" "}
            <span className="md-text-accent">?</span>{" "}
            {t("stages.thresholds.subtitleTail")}
          </p>
        )}
      </div>

      <ScudoMethodPanel />

      {!heapMethodOn && (
        <div className="md-panel p-3 space-y-3">
          <div className="md-text-accent font-semibold text-xs uppercase tracking-wide">
            {t("stages.thresholds.searchReduce")}
          </div>
          {autoPositionalNote}
          <label className="block space-y-1 text-xs">
            <span>{t("stages.thresholds.varianceMode")}</span>
            <select className="ml-2 rounded border border-[var(--md-border)] bg-[var(--md-bg-primary)] p-1"
              data-testid="reduce-order"
              value={form.reduce.order ?? "rank"}
              onChange={(event) => {
                if (isCandidateOrder(event.target.value)) patchReduce({ order: event.target.value });
              }}>
              {ORDER_OPTIONS.map((option) => (
                <option key={option.value} value={option.value}>{t(option.labelKey)}</option>
              ))}
            </select>
          </label>
          <div className="grid grid-cols-2 md:grid-cols-3 gap-3">
            {form.reduce.order !== "variance" && <OptionalNumberField
              label={t("stages.thresholds.fields.minVariance")}
              help={t("stages.thresholds.fields.minVarianceHelp")}
              value={form.reduce.min_variance ?? null}
              placeholder={t("stages.thresholds.fields.minVarianceAuto")}
              step={100}
              min={0}
              testId="reduce-min-variance"
              hint={form.reduce.min_variance == null
                ? t("stages.thresholds.fields.minVarianceAutoHint", {
                    floor: defaultFloorForN(form.sourcePaths.length), count: form.sourcePaths.length,
                  })
                : t("stages.thresholds.fields.minVarianceExplicitHint")}
              hintTestId="reduce-min-variance-hint"
              onChange={(v) => patchReduce({ min_variance: v })}
            />}
            <NumericField
              label={t("stages.thresholds.fields.alignment")}
              help={t("stages.thresholds.fields.alignmentHelp")}
              value={form.reduce.alignment ?? 8}
              step={1}
              min={1}
              onChange={(v) => patchReduce({ alignment: v })}
            />
            <NumericField
              label={t("stages.thresholds.fields.blockSize")}
              help={t("stages.thresholds.fields.blockSizeHelp")}
              value={form.reduce.block_size ?? 32}
              step={8}
              min={8}
              onChange={(v) => patchReduce({ block_size: v })}
            />
            <NumericField
              label={t("stages.thresholds.fields.density")}
              help={t("stages.thresholds.fields.densityHelp")}
              value={form.reduce.density_threshold ?? 0.5}
              step={0.05}
              min={0}
              onChange={(v) => patchReduce({ density_threshold: v })}
            />
            <NumericField
              label={t("stages.thresholds.fields.entropyWin")}
              help={t("stages.thresholds.fields.entropyWinHelp")}
              value={form.reduce.entropy_window ?? 32}
              step={8}
              min={8}
              onChange={(v) => patchReduce({ entropy_window: v })}
            />
            <NumericField
              label={t("stages.thresholds.fields.entropyMin")}
              help={t("stages.thresholds.fields.entropyMinHelp")}
              value={form.reduce.entropy_threshold ?? 4.5}
              step={0.1}
              min={0}
              onChange={(v) => patchReduce({ entropy_threshold: v })}
            />
            <NumericField
              label={t("stages.thresholds.fields.minRegion")}
              help={t("stages.thresholds.fields.minRegionHelp")}
              value={form.reduce.min_region ?? 16}
              step={1}
              min={1}
              onChange={(v) => patchReduce({ min_region: v })}
            />
            {/*
              Only written into `reduce` once chosen, so an untouched form posts
              no `heap_policy` and the server picks it automatically; choosing
              "Automatic" again removes the key rather than sending null.
            */}
            <div className="text-xs">
              <HeapPolicySelect
                allowAutomatic
                testId="pipeline-heap-policy-select"
                value={form.reduce.heap_policy}
                onChange={setHeapPolicy}
                selectClassName={FIELD_INPUT_CLASS}
              />
            </div>
          </div>
        </div>
      )}

      <div className="md-panel p-3 space-y-3">
        <div className="md-text-accent font-semibold text-xs uppercase tracking-wide">
          {t("stages.thresholds.bruteForce")}
        </div>
        <div className="grid grid-cols-2 md:grid-cols-3 gap-3">
          <NumericField
            label={t("stages.thresholds.fields.stride")}
            help={t("stages.thresholds.fields.strideHelp")}
            value={form.bruteForce.stride ?? 1}
            step={1}
            min={1}
            onChange={(v) => patchBrute({ stride: v })}
          />
          {/* min={0} so the "auto" sentinel is reachable from the spinner. */}
          <NumericField
            label={t("stages.thresholds.fields.jobs")}
            help={t("stages.thresholds.fields.jobsHelp")}
            value={form.bruteForce.jobs ?? 0}
            step={1}
            min={0}
            onChange={(v) => patchBrute({ jobs: v })}
          />
          <NumericField
            label={t("stages.thresholds.fields.topK")}
            help={t("stages.thresholds.fields.topKHelp")}
            value={form.bruteForce.top_k ?? 10}
            step={1}
            min={0}
            onChange={(v) => patchBrute({ top_k: v })}
          />
        </div>
        <label className="flex items-center gap-2 text-xs">
          <input
            type="checkbox"
            checked={form.bruteForce.exhaustive ?? true}
            onChange={(e) => patchBrute({ exhaustive: e.target.checked })}
          />
          <span className="md-text-secondary">
            {t("stages.thresholds.exhaustiveLabel")}
          </span>
        </label>
      </div>

      <div className="md-panel p-3 space-y-3">
        <div className="md-text-accent font-semibold text-xs uppercase tracking-wide">
          {t("stages.thresholds.emitPlugin")}
        </div>
        <label className="flex items-center gap-2 text-xs">
          <input
            type="checkbox"
            data-testid="emit-enable"
            checked={emitOn}
            disabled={emitLocked}
            onChange={(e) => toggleEmit(e.target.checked)}
          />
          <span className="md-text-secondary">
            {t("stages.thresholds.emitEnableLabel")}
          </span>
        </label>
        <p
          className={emitLocked ? "text-xs md-text-warning" : "text-[10px] md-text-muted"}
          data-testid="emit-hint"
        >
          {heapMethod
            ? t(heapPlugin ? `${heapMethod}.pluginHint` : `${heapMethod}.pluginUnsupported`)
            : t("stages.thresholds.emitHint")}
        </p>
        {autoPositionalNote}
        {emitOn && heapPlugin && (
          <div className="space-y-3" data-testid="emit-heap-plugin">
            <div className="grid grid-cols-2 md:grid-cols-3 gap-3">
              <TextField
                label={t("stages.thresholds.fields.pluginName")}
                help={t("stages.thresholds.fields.pluginNameHelp")}
                value={form.emit?.name ?? ""}
                testId="emit-name"
                onChange={(v) => patchEmit({ name: v })}
              />
            </div>
            {pcapOracle && (
              <fieldset className="space-y-1" data-testid="emit-test-pcaps">
                <FieldLabel
                  label={t("stages.thresholds.fields.testPcaps")}
                  help={t("stages.thresholds.fields.testPcapsHelp")}
                />
                <TestPcapPicker
                  sourcePaths={form.sourcePaths}
                  captures={form.emit?.test_pcaps ?? []}
                  runCapture={form.pcapPath?.trim() ?? ""}
                  onChange={(index, path) => setTestPcap(index, path ?? "")}
                />
              </fieldset>
            )}
          </div>
        )}
        {emitOn && !heapPlugin && (
          <div className="grid grid-cols-2 md:grid-cols-3 gap-3">
            <TextField
              label={t("stages.thresholds.fields.pluginName")}
              help={t("stages.thresholds.fields.pluginNameHelp")}
              value={form.emit?.name ?? ""}
              testId="emit-name"
              onChange={(v) => patchEmit({ name: v })}
            />
            <NumericField
              label={t("stages.thresholds.fields.minStaticRatio")}
              help={t("stages.thresholds.fields.minStaticRatioHelp")}
              value={form.emit?.min_static_ratio ?? 0.3}
              step={0.05}
              min={0}
              testId="emit-min-static-ratio"
              onChange={(v) => patchEmit({ min_static_ratio: v })}
            />
            <label className="block col-span-2 md:col-span-3">
              <FieldLabel
                label={t("stages.thresholds.fields.emitTemplate")}
                help={t("stages.thresholds.fields.emitTemplateHelp")}
              />
              <select
                data-testid="emit-template"
                value={emitTemplate}
                onChange={(e) => setEmitTemplate(e.target.value as EmitTemplate)}
                className={FIELD_INPUT_CLASS}
              >
                {EMIT_TEMPLATES.map((template) => (
                  <option key={template} value={template}>
                    {t(`stages.thresholds.emitTemplate${EMIT_TEMPLATE_KEY[template]}`)}
                  </option>
                ))}
              </select>
              <p className="text-[10px] md-text-muted mt-1" data-testid="emit-template-hint">
                {t(`stages.thresholds.emitTemplate${EMIT_TEMPLATE_KEY[emitTemplate]}Hint`)}
              </p>
            </label>
          </div>
        )}
      </div>

      <div className="md-panel p-3 space-y-3">
        <div className="md-text-accent font-semibold text-xs uppercase tracking-wide">
          {t("stages.thresholds.escalate")}
        </div>
        <label className="flex items-center gap-2 text-xs">
          <input
            type="checkbox"
            data-testid="escalate-enable"
            checked={form.escalate !== false}
            disabled={heapMethodOn}
            onChange={(e) => updateForm({ escalate: e.target.checked })}
          />
          <span className="md-text-secondary">
            {t("stages.thresholds.escalateEnableLabel")}
          </span>
        </label>
        <p className="text-[10px] md-text-muted">{t("stages.thresholds.escalateHint")}</p>
        {!heapMethodOn && (
          <div className="grid grid-cols-2 md:grid-cols-3 gap-3">
            <OptionalNumberField
              label={t("stages.thresholds.fields.expectedKeys")}
              help={t("stages.thresholds.fields.expectedKeysHelp")}
              value={form.expectedKeys ?? null}
              placeholder={t("stages.thresholds.fields.expectedKeysUnset")}
              step={1}
              min={1}
              testId="expected-keys"
              hint={keysRecipe ? t(`stages.thresholds.fields.expectedKeysHint.${keysRecipe}`) : undefined}
              hintTestId="expected-keys-hint"
              onChange={(v) => updateForm({ expectedKeys: v == null || v < 1 ? null : Math.floor(v) })}
            />
          </div>
        )}
      </div>

      <div className="md-panel p-3 space-y-3">
        <div className="md-text-accent font-semibold text-xs uppercase tracking-wide">
          {t("stages.thresholds.nsweep")}
        </div>
        <label className="flex items-center gap-2 text-xs">
          <input
            type="checkbox"
            data-testid="nsweep-enable"
            checked={nsweepOn}
            disabled={heapMethodOn}
            onChange={(e) => toggleNSweep(e.target.checked)}
          />
          <span className="md-text-secondary">
            {t("stages.thresholds.nsweepEnableLabel")}
          </span>
        </label>
        <p className="text-[10px] md-text-muted">
          {heapMethod
            ? t(`stages.thresholds.${heapMethod}NsweepUnsupported`)
            : pcapOracle
              ? t("stages.thresholds.nsweepPcapHint")
              : t("stages.thresholds.nsweepHint")}
        </p>
        {autoPositionalNote}
        {nsweepOn && (
          <>
            <div className="grid grid-cols-2 md:grid-cols-3 gap-3">
              <TextField
                label={t("stages.thresholds.fields.nValues")}
                help={t("stages.thresholds.fields.nValuesHelp")}
                value={nValuesText}
                testId="nsweep-n-values"
                onChange={(raw) => {
                  setNValuesText(raw);
                  const parsed = parseNValues(raw);
                  if (parsed.length > 0) patchNSweep({ n_values: parsed });
                }}
              />
              {/* The sweep's own stride: `NSweepParams` carries it separately and
                  inherits nothing from the brute-force panel above, so leaving it
                  uncontrolled let the sweep run a different grid than the form
                  displayed. `key_sizes` stays deliberately uncontrolled — it is
                  [32] on both the recipe and the backend default, so a third
                  field would be noise. */}
              <NumericField
                label={t("stages.thresholds.fields.nsweepStride")}
                help={t("stages.thresholds.fields.nsweepStrideHelp")}
                value={form.nsweep?.stride ?? 1}
                step={1}
                min={1}
                testId="nsweep-stride"
                onChange={(v) => patchNSweep({ stride: v })}
              />
            </div>
            <label className="flex items-center gap-2 text-xs">
              <input
                type="checkbox"
                data-testid="nsweep-first-hit"
                checked={!(form.nsweep?.exhaustive ?? true)}
                onChange={(e) => setStopAtFirstHit(e.target.checked)}
              />
              <span className="md-text-secondary">
                {t("stages.thresholds.nsweepFirstHitLabel")}
              </span>
            </label>
            <p className="text-[10px] md-text-muted">
              {t("stages.thresholds.nsweepGridHint")}
            </p>
          </>
        )}
      </div>

      {submitError && (
        <div className="md-panel p-2 text-xs border md-border-error md-text-error">
          {submitError}
        </div>
      )}

      <div className="flex justify-between items-center pt-2">
        <button
          type="button"
          onClick={() => onAdvance("oracle")}
          className="text-xs px-3 py-1.5 rounded bg-[var(--md-bg-hover)] md-text-secondary hover:bg-[var(--md-border)]"
        >
          {t("stages.thresholds.back")}
        </button>
        <button
          type="button"
          disabled={submitting || runBlocked}
          onClick={() => void submit()}
          className="text-xs px-4 py-1.5 rounded bg-[var(--md-accent-blue)] md-text-on-accent disabled:opacity-50"
          title={
            heapMethod
              ? t(`stages.thresholds.${heapMethod}RunTitle`)
              : t("stages.thresholds.runTitle", {
                  optional:
                    (nsweepOn ? t("stages.thresholds.chainSweep") : "") +
                    (emitOn ? t("stages.thresholds.chainEmit") : ""),
                })
          }
        >
          {submitting ? t("stages.thresholds.submitting") : t("stages.thresholds.run")}
        </button>
      </div>
    </div>
  );
}

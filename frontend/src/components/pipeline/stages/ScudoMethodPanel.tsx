/**
 * Select the reduction method: automatic (the server picks from the dumps),
 * positional, Android Scudo chunk, Windows heap block or Go heap slot
 * reduction.
 *
 * The heap methods use chunk/block/slot correspondence across dumps. Selecting
 * one clears plugin export and N-sweep, which they do not support. The
 * server's probe of the dumps is shown as information only: which method
 * ``auto`` will use, or would have used next to an explicit choice.
 */

import { useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";

import type { GoHeapParams, PipelineMethod, ScudoParams, WindowsHeapParams } from "@/api/pipeline";
import {
  autoPositionalOptions,
  DEFAULT_KEY_SIZES,
  methodSelectionPatch,
  pipelineMethodOf,
  usePipelineStore,
} from "@/stores/pipeline-store";
import { useRegionSelectionStore } from "@/stores/region-selection-store";
import { parseNValues } from "@/utils/n-values";

import { MethodSuggestionNotice } from "./MethodSuggestionNotice";
import { useMethodSuggestion } from "./useMethodSuggestion";

const HEADING_CLASS = "md-text-accent font-semibold text-xs uppercase tracking-wide";

const WINDOWS_HEAP_ALLOCATORS: WindowsHeapParams["allocator"][] = ["auto", "segment_heap", "nt_heap"];

function isWindowsHeapAllocator(value: string): value is WindowsHeapParams["allocator"] {
  return (WINDOWS_HEAP_ALLOCATORS as string[]).includes(value);
}

const GO_HEAP_ALLOCATORS: GoHeapParams["allocator"][] = ["auto", "golang"];

function isGoHeapAllocator(value: string): value is GoHeapParams["allocator"] {
  return (GO_HEAP_ALLOCATORS as string[]).includes(value);
}

/** Radio order; each value's copy is ``stages.thresholds.method.<key>`` / ``<key>Hint``. */
const METHOD_OPTIONS: { method: PipelineMethod; copy: string; testId: string }[] = [
  { method: "auto", copy: "auto", testId: "pipeline-method-auto" },
  { method: "positional", copy: "positional", testId: "pipeline-method-positional" },
  { method: "scudo", copy: "scudo", testId: "pipeline-method-scudo" },
  { method: "windows_heap", copy: "windowsHeap", testId: "pipeline-method-windows-heap" },
  { method: "go_heap", copy: "goHeap", testId: "pipeline-method-go-heap" },
];

const SELECT_CLASS =
  "mt-0.5 w-full px-2 py-1 text-xs bg-[var(--md-bg-primary)] border border-[var(--md-border)] rounded";

function MethodRadio({ checked, onSelect, testId, label, hint }: {
  checked: boolean; onSelect: () => void; testId: string; label: string; hint: ReactNode;
}) {
  return (
    <label className="flex items-start gap-2 text-xs">
      <input type="radio" name="pipeline-method" data-testid={testId} checked={checked} onChange={onSelect} />
      <span>
        <span className="md-text-secondary">{label}</span>
        <span className="block text-[10px] md-text-muted">{hint}</span>
      </span>
    </label>
  );
}

export function ScudoMethodPanel() {
  const { t } = useTranslation("pipeline");
  const form = usePipelineStore((s) => s.form);
  const { scudo, bruteForce, sourcePaths } = form;
  const windowsHeap = form.windowsHeap ?? null;
  const goHeap = form.goHeap ?? null;
  const method = pipelineMethodOf(form);
  const heapMethodOn = scudo !== null || windowsHeap !== null || goHeap !== null;
  const suggestion = useMethodSuggestion(sourcePaths);
  const regionFilter = useRegionSelectionStore((s) => s.regionFilter);
  const positionalOptions = [
    ...autoPositionalOptions(form),
    ...(regionFilter ? ["region_filter" as const] : []),
  ];
  const updateForm = usePipelineStore((s) => s.updateForm);
  // Free text so a half-typed list ("32,") need not round-trip through numbers.
  const [keySizesText, setKeySizesText] = useState(() => (bruteForce.key_sizes ?? [32]).join(","));

  const selectMethod = (next: PipelineMethod): void => {
    updateForm(methodSelectionPatch(next, form));
    if (next === "auto" || next === "positional") setKeySizesText(DEFAULT_KEY_SIZES.join(","));
  };
  const selectAllocator = (allocator: ScudoParams["allocator"]): void => {
    updateForm({ scudo: { allocator } });
  };

  return (
    <fieldset className="md-panel p-3 space-y-2" data-testid="pipeline-method">
      <legend className={`${HEADING_CLASS} px-1`}>{t("stages.thresholds.method.title")}</legend>
      {METHOD_OPTIONS.map((option) => (
        <MethodRadio
          key={option.method}
          checked={method === option.method}
          onSelect={() => selectMethod(option.method)}
          testId={option.testId}
          label={t(`stages.thresholds.method.${option.copy}`)}
          hint={t(`stages.thresholds.method.${option.copy}Hint`)}
        />
      ))}

      <MethodSuggestionNotice suggestion={suggestion} method={method} positionalOptions={positionalOptions} />

      {heapMethodOn && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 pt-1">
          {scudo !== null && <fieldset className="space-y-1">
            <legend className="text-xs md-text-secondary">
              {t("stages.thresholds.method.allocatorTitle")}
            </legend>
            <label className="flex items-center gap-2 text-xs">
              <input
                type="radio"
                name="pipeline-scudo-allocator"
                checked={scudo.allocator === "auto"}
                onChange={() => selectAllocator("auto")}
              />
              <span className="md-text-secondary">{t("stages.thresholds.method.allocatorAuto")}</span>
            </label>
            <label className="flex items-center gap-2 text-xs">
              <input
                type="radio"
                name="pipeline-scudo-allocator"
                data-testid="pipeline-scudo-force"
                checked={scudo.allocator === "scudo"}
                onChange={() => selectAllocator("scudo")}
              />
              <span className="md-text-secondary">{t("stages.thresholds.method.allocatorForce")}</span>
            </label>
          </fieldset>}
          {windowsHeap !== null && <label className="block text-xs">
            <span className="md-text-secondary">{t("stages.thresholds.method.allocatorTitle")}</span>
            <select
              data-testid="pipeline-windows-heap-allocator"
              value={windowsHeap.allocator}
              onChange={(e) => {
                if (isWindowsHeapAllocator(e.target.value)) updateForm({ windowsHeap: { allocator: e.target.value } });
              }}
              className={SELECT_CLASS}
            >
              {WINDOWS_HEAP_ALLOCATORS.map((allocator) => (
                <option key={allocator} value={allocator}>
                  {t(`stages.thresholds.method.windowsHeapAllocator.${allocator}`)}
                </option>
              ))}
            </select>
          </label>}
          {goHeap !== null && <label className="block text-xs">
            <span className="md-text-secondary">{t("stages.thresholds.method.allocatorTitle")}</span>
            <select
              data-testid="pipeline-go-heap-allocator"
              value={goHeap.allocator}
              onChange={(e) => {
                if (isGoHeapAllocator(e.target.value)) updateForm({ goHeap: { allocator: e.target.value } });
              }}
              className={SELECT_CLASS}
            >
              {GO_HEAP_ALLOCATORS.map((allocator) => (
                <option key={allocator} value={allocator}>
                  {t(`stages.thresholds.method.goHeapAllocator.${allocator}`)}
                </option>
              ))}
            </select>
          </label>}
          <label className="block text-xs">
            <span className="md-text-secondary">{t("stages.thresholds.method.keySizes")}</span>
            <input
              type="text"
              value={keySizesText}
              data-testid="pipeline-scudo-key-sizes"
              onChange={(e) => {
                setKeySizesText(e.target.value);
                const parsed = parseNValues(e.target.value);
                if (parsed.length > 0) updateForm({ bruteForce: { ...bruteForce, key_sizes: parsed } });
              }}
              className="mt-0.5 w-full px-2 py-1 text-xs bg-[var(--md-bg-primary)] border border-[var(--md-border)] rounded font-mono"
            />
            <span className="block mt-0.5 text-[10px] md-text-muted">
              {t("stages.thresholds.method.keySizesHelp")}
            </span>
          </label>
        </div>
      )}
    </fieldset>
  );
}

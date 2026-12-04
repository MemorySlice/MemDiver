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

import { HEAP_METHOD_LIST } from "@/api/heap-methods";
import type { PipelineMethod } from "@/api/pipeline";
import {
  autoPositionalOptions,
  DEFAULT_KEY_SIZES,
  methodSelectionPatch,
  pipelineMethodOf,
  usePipelineStore,
} from "@/stores/pipeline-store";
import { useRegionSelectionStore } from "@/stores/region-selection-store";
import { parseNValues } from "@/utils/n-values";

import { HeapAllocatorPicker } from "./HeapAllocatorPicker";
import { MethodSuggestionNotice } from "./MethodSuggestionNotice";
import { useMethodSuggestion } from "./useMethodSuggestion";

const HEADING_CLASS = "md-text-accent font-semibold text-xs uppercase tracking-wide";

/** Radio order: auto, positional, then the heap methods in table order. */
const METHOD_OPTIONS: { method: PipelineMethod; labelKey: string; hintKey: string; testId: string }[] = [
  { method: "auto", labelKey: "stages.thresholds.method.auto",
    hintKey: "stages.thresholds.method.autoHint", testId: "pipeline-method-auto" },
  { method: "positional", labelKey: "stages.thresholds.method.positional",
    hintKey: "stages.thresholds.method.positionalHint", testId: "pipeline-method-positional" },
  ...HEAP_METHOD_LIST.map((spec) => (
    { method: spec.wire, labelKey: spec.labelKey, hintKey: spec.hintKey, testId: spec.radioTestId })),
];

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
  const { bruteForce, sourcePaths } = form;
  const method = pipelineMethodOf(form);
  const heapMethodsOn = HEAP_METHOD_LIST.filter((spec) => form[spec.formKey] != null);
  const suggestion = useMethodSuggestion(sourcePaths);
  const regionFilter = useRegionSelectionStore((s) => s.regionFilter);
  const positionalOptions = autoPositionalOptions(form, {
    regionFilter: Boolean(regionFilter), detected: suggestion?.method ?? null,
  });
  const updateForm = usePipelineStore((s) => s.updateForm);
  // Free text so a half-typed list ("32,") need not round-trip through numbers.
  const [keySizesText, setKeySizesText] = useState(() => (bruteForce.key_sizes ?? [32]).join(","));

  const selectMethod = (next: PipelineMethod): void => {
    updateForm(methodSelectionPatch(next, form));
    if (next === "auto" || next === "positional") setKeySizesText(DEFAULT_KEY_SIZES.join(","));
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
          label={t(option.labelKey)}
          hint={t(option.hintKey)}
        />
      ))}

      <MethodSuggestionNotice suggestion={suggestion} method={method} positionalOptions={positionalOptions} />

      {heapMethodsOn.length > 0 && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 pt-1">
          {heapMethodsOn.map((spec) => (
            <HeapAllocatorPicker
              key={spec.wire}
              spec={spec}
              value={form[spec.formKey]?.allocator ?? ""}
              onChange={(allocator) => updateForm({ [spec.formKey]: { allocator } })}
            />
          ))}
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

/**
 * The allocator control of one heap method, driven by its ``HEAP_METHODS``
 * entry: a radio per choice (Scudo: detect vs force) or a dropdown (Windows
 * and Go heap).
 */

import { useTranslation } from "react-i18next";

import type { HeapMethodSpec } from "@/api/heap-methods";

const SELECT_CLASS =
  "mt-0.5 w-full px-2 py-1 text-xs bg-[var(--md-bg-primary)] border border-[var(--md-border)] rounded";

interface Props {
  spec: HeapMethodSpec;
  value: string;
  onChange: (allocator: string) => void;
}

export function HeapAllocatorPicker({ spec, value, onChange }: Props) {
  const { t } = useTranslation("pipeline");
  const title = t("stages.thresholds.method.allocatorTitle");
  if (spec.allocatorControl === "radio") {
    return (
      <fieldset className="space-y-1">
        <legend className="text-xs md-text-secondary">{title}</legend>
        {spec.allocators.map((choice) => (
          <label key={choice.value} className="flex items-center gap-2 text-xs">
            <input
              type="radio"
              name={spec.allocatorControlId}
              data-testid={choice.testId}
              checked={value === choice.value}
              onChange={() => onChange(choice.value)}
            />
            <span className="md-text-secondary">{t(choice.labelKey)}</span>
          </label>
        ))}
      </fieldset>
    );
  }
  return (
    <label className="block text-xs">
      <span className="md-text-secondary">{title}</span>
      <select
        data-testid={spec.allocatorControlId}
        value={value}
        onChange={(e) => {
          // Only a listed choice reaches the form, whatever the DOM reports.
          const choice = spec.allocators.find((c) => c.value === e.target.value);
          if (choice) onChange(choice.value);
        }}
        className={SELECT_CLASS}
      >
        {spec.allocators.map((choice) => (
          <option key={choice.value} value={choice.value}>{t(choice.labelKey)}</option>
        ))}
      </select>
    </label>
  );
}

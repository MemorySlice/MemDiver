/**
 * Say which reduction method ``auto`` picks for the selected dumps, and why.
 *
 * Informational only: it never changes the method. With the selector on
 * ``auto`` it names the method the server will use (positional whenever a
 * positional-only option is set, else the probe's answer). With an explicit
 * method that differs from the probe's answer, it notes what ``auto`` would
 * have picked. An explicit method that matches the probe shows nothing.
 */

import { useTranslation } from "react-i18next";

import type { MethodSuggestion, PipelineMethod } from "@/api/pipeline";
import { methodReasonText } from "@/components/pipeline/run/method-reason-text";
import type { PositionalOnlyOption } from "@/stores/pipeline-store";

interface Props {
  suggestion: MethodSuggestion | null;
  /** The method the selector is on. */
  method: PipelineMethod;
  /** Options set on the form that make ``auto`` resolve to ``positional``. */
  positionalOptions: PositionalOnlyOption[];
}

const NOTICE_CLASS = "rounded border border-[var(--md-border)] bg-[var(--md-bg-secondary)] p-2 space-y-1 text-xs";

export function MethodSuggestionNotice({ suggestion, method, positionalOptions }: Props) {
  const { t } = useTranslation("pipeline");
  const methodName = (name: string): string =>
    t(`stages.thresholds.method.names.${name}`, { defaultValue: name });

  if (method === "auto" && positionalOptions.length > 0) {
    const options = positionalOptions
      .map((option) => t(`stages.thresholds.method.positionalOptions.${option}`))
      .join(", ");
    return (
      <div role="status" className={NOTICE_CLASS} data-testid="pipeline-method-suggestion"
        data-mode="auto" data-method="positional">
        <div className="font-semibold md-text-secondary">
          {t("stages.thresholds.method.suggestion.autoUses", { method: methodName("positional") })}
        </div>
        <p className="md-text-muted">{t("stages.thresholds.method.suggestion.autoForcedPositional", { options })}</p>
      </div>
    );
  }
  if (!suggestion) return null;
  const reason = methodReasonText(
    { code: suggestion.reason_code, params: suggestion.reason_params, fallback: suggestion.reason }, t);
  if (method === "auto") {
    return (
      <div role="status" className={NOTICE_CLASS} data-testid="pipeline-method-suggestion"
        data-mode="auto" data-method={suggestion.method}>
        <div className="font-semibold md-text-secondary">
          {t("stages.thresholds.method.suggestion.autoUses", { method: methodName(suggestion.method) })}
        </div>
        <p className="md-text-muted">{reason}</p>
      </div>
    );
  }
  if (suggestion.method === method) return null;
  return (
    <div role="status" className={NOTICE_CLASS} data-testid="pipeline-method-suggestion"
      data-mode="explicit" data-method={suggestion.method}>
      <div className="md-text-secondary">
        {t("stages.thresholds.method.suggestion.autoWouldUse", { method: methodName(suggestion.method) })}
      </div>
      <p className="md-text-muted">{reason}</p>
    </div>
  );
}

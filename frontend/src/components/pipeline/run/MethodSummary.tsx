/**
 * The reduction method a run actually used and where the choice came from
 * (`summary["method_effective"]` / `["method_source"]` / `["method_reason"]`,
 * app/pipeline_method.py).
 *
 * Reads the store, which fills from the live `done` event and from a reloaded
 * task's `run_summary` alike. Self-hides when the summary carried no method
 * (older servers). The reason, shown only for an automatic choice (an
 * explicit one has nothing to explain), is worded from `method_reason_code` +
 * `method_reason_params`, falling back to the backend's English sentence.
 */

import type { JSX } from "react";
import { useTranslation } from "react-i18next";

import { usePipelineStore } from "@/stores/pipeline-store";

import { methodReasonText } from "./method-reason-text";

const KNOWN_SOURCES = ["explicit", "auto"];

export function MethodSummary(): JSX.Element | null {
  const { t } = useTranslation("pipeline");
  const outcome = usePipelineStore((s) => s.methodOutcome);
  const method = outcome?.method_effective;
  if (!outcome || !method) return null;

  const source = outcome.method_source ?? null;
  const label = t(`stages.thresholds.method.names.${method}`, { defaultValue: method });
  const line = source
    ? t("run.method.lineWithSource", {
        method: label,
        source: KNOWN_SOURCES.includes(source) ? t(`run.method.sources.${source}`) : source,
      })
    : t("run.method.line", { method: label });
  const reason = source === "auto"
    ? methodReasonText({
        code: outcome.method_reason_code,
        params: outcome.method_reason_params,
        fallback: outcome.method_reason,
      }, t)
    : null;

  return (
    <div className="md-panel rounded-lg p-3 space-y-1 text-xs" data-testid="pipeline-method-summary"
      data-method={method} data-method-source={source ?? ""}>
      <p className="md-text-secondary" data-testid="pipeline-method-line">{line}</p>
      {reason && (
        <p className="md-text-muted" data-testid="pipeline-method-reason"
          data-reason-code={outcome.method_reason_code ?? ""}>{reason}</p>
      )}
    </div>
  );
}

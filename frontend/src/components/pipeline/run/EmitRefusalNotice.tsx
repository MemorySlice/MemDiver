/**
 * The named refusal a `template="proven"` emit reports in `summary["emit"]`
 * (codes in app/pipeline/emit_proven.py). Self-hides when nothing was refused.
 */

import type { JSX } from "react";
import { useTranslation } from "react-i18next";

import { usePipelineStore } from "@/stores/pipeline-store";

export function EmitRefusalNotice(): JSX.Element | null {
  const { t } = useTranslation("pipeline");
  const refusal = usePipelineStore((s) => s.emitRefusal);
  if (!refusal) return null;

  const message = t(`run.emitRefusal.codes.${refusal.code}`, {
    defaultValue: t("run.emitRefusal.unknown", {
      code: refusal.code,
      message: refusal.message ?? "",
    }),
  });

  return (
    <div
      className="md-panel p-3 space-y-1"
      role="alert"
      data-testid="pipeline-emit-refusal"
      data-code={refusal.code}
    >
      <div className="text-xs md-text-warning font-semibold">{t("run.emitRefusal.title")}</div>
      <p className="text-xs">{message}</p>
    </div>
  );
}

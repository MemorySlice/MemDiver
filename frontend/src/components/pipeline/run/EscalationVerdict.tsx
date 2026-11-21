/**
 * The escalation verdict a run reports when it was started with `escalate`
 * (`summary["escalation"]` on the `done` event, shape `escalation_verdict` in
 * engine/auto_floor.py). Self-hides when the run did not escalate.
 */

import type { JSX } from "react";
import { useTranslation } from "react-i18next";

import { usePipelineStore } from "@/stores/pipeline-store";

const KNOWN_VERDICTS = ["RECOVERED", "FLOOR_WAS_TOO_HIGH", "ABSENT", "INCONCLUSIVE"];

const TONE: Record<string, string> = {
  RECOVERED: "md-text-success",
  FLOOR_WAS_TOO_HIGH: "md-text-success",
  ABSENT: "md-text-warning",
  INCONCLUSIVE: "md-text-warning",
};

const REASON_KEY: Record<string, string> = {
  oracle: "run.escalation.reasonOracle",
  coverage: "run.escalation.reasonCoverage",
};

export function EscalationVerdict(): JSX.Element | null {
  const { t } = useTranslation("pipeline");
  const escalation = usePipelineStore((s) => s.escalation);
  if (!escalation) return null;

  const name = escalation.verdict;
  const known = KNOWN_VERDICTS.includes(name);
  const hint = known ? t(`run.escalation.verdictHint.${name}`) : t("run.escalation.unknownHint");
  const reason = escalation.inconclusive_reason;
  const assumptions = escalation.assumptions ?? [];

  return (
    <div className="md-panel p-3 space-y-1" data-testid="pipeline-escalation" data-verdict={name}>
      <div className="text-xs md-text-accent font-semibold">{t("run.escalation.title")}</div>
      <div
        className={`text-sm font-semibold ${TONE[name] ?? "md-text-secondary"}`}
        data-testid="pipeline-escalation-label"
        title={hint}
      >
        {known ? t(`run.escalation.verdictLabel.${name}`) : name}
      </div>
      <p className="text-xs md-text-secondary" data-testid="pipeline-escalation-hint">
        {hint}
      </p>
      {reason && (
        <p className="text-xs md-text-muted">
          {t("run.escalation.reason", {
            reason: REASON_KEY[reason] ? t(REASON_KEY[reason]) : reason,
          })}
        </p>
      )}
      {escalation.hit_tier && (
        <p className="text-xs md-text-muted">
          {t("run.escalation.tier", { tier: escalation.hit_tier })}
        </p>
      )}
      {assumptions.length > 0 && (
        <details className="text-xs md-text-muted">
          <summary className="cursor-pointer">{t("run.escalation.assumptionsTitle")}</summary>
          <ul className="list-disc pl-5">
            {assumptions.map((a) => (
              <li key={a}>{a}</li>
            ))}
          </ul>
        </details>
      )}
    </div>
  );
}

/**
 * The oracle failed its pre-sweep self-test, so brute force tested nothing.
 *
 * Three signals carry the same fact: `summary["oracle_self_test"]` (live and
 * persisted), the brute-force `stage_end` warning `brute_force.oracle_unhealthy`
 * (live only), and the emit refusal `pipeline.emit.oracle_unhealthy`. Any one
 * of them shows the notice; the health checks come from whichever carries them.
 */

import type { JSX } from "react";
import { useTranslation } from "react-i18next";

import type { OracleHealth } from "@/api/pipeline";
import { usePipelineStore } from "@/stores/pipeline-store";

export const ORACLE_UNHEALTHY_WARNING = "brute_force.oracle_unhealthy";
export const ORACLE_UNHEALTHY_REFUSAL = "pipeline.emit.oracle_unhealthy";

/** The localized check lines for each failed self-test. */
function failedChecks(health: OracleHealth | undefined): string[] {
  if (!health) return [];
  const keys: string[] = [];
  if (health.negatives_ok === false) keys.push("run.oracleRefusal.checks.negatives");
  if (health.deterministic === false) keys.push("run.oracleRefusal.checks.deterministic");
  if (health.positive_ok === false) keys.push("run.oracleRefusal.checks.positive");
  return keys;
}

function useOracleRefusal(): { refused: boolean; health?: OracleHealth } {
  const gate = usePipelineStore((s) => s.oracleSelfTest);
  const warning = usePipelineStore((s) => s.warnings.find((w) => w.code === ORACLE_UNHEALTHY_WARNING));
  const emitRefused = usePipelineStore((s) => s.emitRefusal?.code === ORACLE_UNHEALTHY_REFUSAL);
  const warningHealth = (warning?.details as { oracle_health?: OracleHealth } | undefined)?.oracle_health;
  return {
    refused: Boolean(gate || warning || emitRefused),
    health: gate?.oracle_health ?? warningHealth,
  };
}

export function OracleRefusalNotice(): JSX.Element | null {
  const { t } = useTranslation("pipeline");
  const { refused, health } = useOracleRefusal();
  if (!refused) return null;
  const checks = failedChecks(health);

  return (
    <div className="md-panel rounded-lg p-3 space-y-1 border md-border-error text-xs" role="alert"
      data-testid="pipeline-oracle-refusal">
      <div className="font-semibold md-text-error">{t("run.oracleRefusal.title")}</div>
      <p>{t("run.oracleRefusal.body")}</p>
      {checks.length > 0 && (
        <ul className="list-disc pl-5" data-testid="pipeline-oracle-refusal-checks">
          {checks.map((key) => <li key={key}>{t(key)}</li>)}
        </ul>
      )}
      {health?.detail && <p className="md-text-muted">{t("run.oracleRefusal.detail", { detail: health.detail })}</p>}
      <p className="md-text-secondary">{t("run.oracleRefusal.fix")}</p>
    </div>
  );
}

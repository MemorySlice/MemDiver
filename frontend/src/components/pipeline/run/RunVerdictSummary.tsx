/**
 * The run's single verdict (`summary["run_verdict"]`, app/pipeline/run_verdict.py),
 * how many distinct keys it found against the "at least N" expectation, and
 * the variance floor brute force actually used.
 *
 * `run_verdict` rides only on the live `done` event (the task record does not
 * persist it), so after a reload only the floor line can come back. The floor
 * is read from the escalation summary when escalation ran, else from the
 * run's `candidates` artifact (`thresholds.min_variance` + `min_variance_source`).
 */

import { useEffect, useState, type JSX } from "react";
import { useTranslation } from "react-i18next";

import { PRIVATE_MEMORY_NOT_COMPARABLE } from "@/api/diagnostics";
import { getRunFloor, type RunFloor, type RunVerdictWarning } from "@/api/pipeline";
import { privateMemoryWarningText } from "@/components/analysis/private-memory-text";
import { codedWarningText } from "@/components/common/coded-warning-text";
import { usePipelineStore } from "@/stores/pipeline-store";

import { floorText } from "./floor-label";

const KNOWN_VERDICTS = ["RECOVERED", "FLOOR_WAS_TOO_HIGH", "ABSENT", "INCONCLUSIVE"];

const TONE: Record<string, string> = {
  RECOVERED: "md-text-success",
  FLOOR_WAS_TOO_HIGH: "md-text-success",
  ABSENT: "md-text-warning",
  INCONCLUSIVE: "md-text-warning",
};

/** The applied floor: the escalation's echo when present, else the candidates artifact. */
function useRunFloor(): RunFloor | null {
  const taskId = usePipelineStore((s) => s.taskId);
  const status = usePipelineStore((s) => s.status);
  const hasCandidates = usePipelineStore((s) => s.artifacts.some((a) => a.name === "candidates"));
  const escalationFloor = usePipelineStore((s) => s.escalation?.brute_force_floor);
  const escalationSource = usePipelineStore((s) => s.escalation?.brute_force_floor_source);
  // The search-reduce stage_end carries the applied floor; the artifact is the fallback.
  const reduceFloor = usePipelineStore((s) => s.reduceFloor);
  const [fetched, setFetched] = useState<{ taskId: string; floor: RunFloor | null } | null>(null);
  const needFetch = escalationFloor == null && reduceFloor == null && status === "succeeded"
    && hasCandidates && Boolean(taskId);

  useEffect(() => {
    if (!needFetch || !taskId) return;
    let current = true;
    getRunFloor(taskId)
      .then((floor) => { if (current) setFetched({ taskId, floor }); })
      .catch(() => { if (current) setFetched({ taskId, floor: null }); });
    return () => { current = false; };
  }, [needFetch, taskId]);

  if (escalationFloor != null) {
    return { min_variance: escalationFloor, min_variance_source: escalationSource ?? null };
  }
  if (reduceFloor) return reduceFloor;
  return fetched?.taskId === taskId ? fetched.floor : null;
}

/** "3 of at least 2 keys found" / "1 key found". */
function keysLine(t: ReturnType<typeof useTranslation>["t"], found: number, expected?: number | null): string {
  return expected != null
    ? t("run.verdict.keysOfExpected", { found, expected })
    : t("run.verdict.keysFound", { count: found });
}

/** A run warning in the UI language; an unknown code falls back to the server message. */
function warningText(t: ReturnType<typeof useTranslation>["t"], warning: RunVerdictWarning): string {
  if (warning.code === "pipeline.keys_short") {
    return t("run.verdict.warnings.keysShort", { found: warning.keys_found, expected: warning.expected_keys });
  }
  if (warning.code === "pipeline.escalation_many_keys") {
    return t("run.verdict.warnings.manyKeys", { count: warning.escalated_keys });
  }
  if (warning.code === PRIVATE_MEMORY_NOT_COMPARABLE) {
    // The dropped share and the remedy for how this run chose its method.
    return privateMemoryWarningText(warning, t) ?? warning.message;
  }
  // The emit stage's warnings (fallback, refusal, unproven plugin) are shown only here.
  return codedWarningText(t, "run.emitOutcome.warnings.codes.", warning);
}

export function RunVerdictSummary(): JSX.Element | null {
  const { t } = useTranslation(["pipeline", "diagnostics"]);
  const runVerdict = usePipelineStore((s) => s.runVerdict);
  const floor = useRunFloor();
  if (!runVerdict && !floor) return null;

  const name = runVerdict?.verdict ?? null;
  const label = name == null ? t("run.verdict.none")
    : KNOWN_VERDICTS.includes(name) ? t(`run.escalation.verdictLabel.${name}`)
      : runVerdict?.verdict_label ?? name;
  const tone = name ? TONE[name] : undefined;

  return (
    <div className="md-panel rounded-lg p-3 space-y-1 text-xs" data-testid="pipeline-run-verdict"
      data-verdict={name ?? ""}>
      {runVerdict && <>
        <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
          <span className="font-semibold uppercase tracking-wide md-text-secondary">{t("run.verdict.title")}</span>
          <span className={`text-base font-semibold ${tone ?? "md-text-secondary"}`} data-testid="pipeline-run-verdict-label">
            {label}
          </span>
          {runVerdict.verdict_source && (
            <span className="md-text-muted">
              {t("run.verdict.source", {
                source: t(`run.verdict.sources.${runVerdict.verdict_source}`, { defaultValue: runVerdict.verdict_source }),
              })}
            </span>
          )}
        </div>
        {typeof runVerdict.keys_found === "number" && (
          <p className="md-text-secondary" data-testid="pipeline-run-verdict-keys">
            {keysLine(t, runVerdict.keys_found, runVerdict.expected_keys)}
          </p>
        )}
        {(runVerdict.warnings ?? []).map((warning) => (
          <p key={warning.code} role="status" className="md-text-warning font-medium"
            data-testid="pipeline-run-verdict-warning" data-code={warning.code}>
            {warningText(t, warning)}
          </p>
        ))}
        {runVerdict.verdict_reason && (
          <p className="md-text-muted">{t("run.verdict.reason", { reason: runVerdict.verdict_reason })}</p>
        )}
      </>}
      {floor && (
        <p className="md-text-muted" data-testid="pipeline-run-floor"
          data-floor={floor.min_variance} data-floor-source={floor.min_variance_source ?? ""}>
          {t("run.floor.used", { floor: floorText(t, floor.min_variance, floor.min_variance_source) })}
        </p>
      )}
    </div>
  );
}

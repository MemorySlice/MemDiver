import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";

import type { DiscoverResult } from "@/api/vol3-discover";
import { CodedWarningList } from "@/components/common/CodedWarningList";
import { propagationOf } from "./discover-slots";
import { JobStatus } from "./JobStatus";
import type { ImageJobState } from "./useImageJob";

/** "Pointer propagation: on / off (requested, not possible for these dumps)", or nothing when unreported. */
function PropagationLine({ result, testId }: { result: DiscoverResult; testId: string }) {
  const { t } = useTranslation("image");
  const propagation = propagationOf(result);
  if (!propagation) return null;
  const state = propagation.effective ? "on" : propagation.requested ? "skipped" : "off";
  return (
    <p className="md-text-secondary" data-testid={testId} data-effective={String(propagation.effective)}>
      {t(`siblings.discover.propagation.${state}`)}
    </p>
  );
}

/**
 * Progress, cancelled notice and verdict line of a blind key discovery (the sibling card's
 * "Find and prove keys" and the candidate panel's "Verify with oracle"): one rendering, one
 * set of texts. `testIdPrefix` names `-progress`, `-cancelled`, `-verdict`, `-proven-by`,
 * `-propagation` and `-warnings`.
 */
export function DiscoverJobResult({ state, result, onCancel, testIdPrefix, summary = false }: {
  state: ImageJobState<DiscoverResult>;
  result: DiscoverResult | null;
  onCancel: () => void;
  testIdPrefix: string;
  /** Append "n proven key(s) across m member(s), s s". */
  summary?: boolean;
}) {
  const { t } = useTranslation("image");
  const [elapsed, setElapsed] = useState(0);
  useEffect(() => {
    if (state.status !== "running") return;
    const start = Date.now();
    const timer = window.setInterval(() => setElapsed(Math.floor((Date.now() - start) / 1000)), 1000);
    return () => {
      window.clearInterval(timer);
      setElapsed(0);
    };
  }, [state.status]);
  const keys = result?.members.reduce((n, m) => n + m.keys, 0) ?? 0;
  const provenBy = result?.proven_by ?? [];
  const warnings = result?.warnings ?? [];
  return (
    <>
      <JobStatus state={state} label={t("siblings.discover.running")} testId={`${testIdPrefix}-progress`}
        onCancel={onCancel} />
      {state.status === "running" && elapsed > 0 &&
        <p className="text-xs md-text-secondary">
          {t("siblings.discover.elapsed", { seconds: elapsed, defaultValue: "{{seconds}}s elapsed" })}
        </p>}
      {state.status === "cancelled" &&
        <p className="md-text-muted" data-testid={`${testIdPrefix}-cancelled`}>{t("siblings.discover.cancelled")}</p>}
      {result && (
        <p data-testid={`${testIdPrefix}-verdict`} data-verdict={result.verdict} title={result.verdict_reason}
          className={result.verdict === "recovered" ? "md-text-accent" : "md-text-secondary"}>
          {t(`siblings.discover.verdict.${result.verdict}`, { defaultValue: result.verdict })}
          {provenBy.length > 0 && (
            <span data-testid={`${testIdPrefix}-proven-by`}>
              {` ${t("siblings.discover.provenBy", { chains: provenBy.join(", ") })}`}
            </span>
          )}
          {summary && ` ${t("siblings.discover.summary", {
            keys, members: result.members.length, seconds: result.seconds.toFixed(1) })}`}
        </p>
      )}
      {result && <PropagationLine result={result} testId={`${testIdPrefix}-propagation`} />}
      {warnings.length > 0 && (
        <CodedWarningList warnings={warnings} namespace="image" keyPrefix="siblings.discover.warnings."
          testId={`${testIdPrefix}-warnings`} />
      )}
    </>
  );
}

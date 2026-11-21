import { useTranslation } from "react-i18next";

import type { DiscoverResult } from "@/api/vol3-discover";
import { JobStatus } from "./JobStatus";
import type { ImageJobState } from "./useImageJob";

/**
 * Progress, cancelled notice and verdict line of a blind key discovery (the sibling card's
 * "Find and prove keys" and the candidate panel's "Verify with oracle"): one rendering, one
 * set of texts. `testIdPrefix` names `-progress`, `-cancelled` and `-verdict`.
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
  const keys = result?.members.reduce((n, m) => n + m.keys, 0) ?? 0;
  return (
    <>
      <JobStatus state={state} label={t("siblings.discover.running")} testId={`${testIdPrefix}-progress`}
        onCancel={onCancel} />
      {state.status === "cancelled" &&
        <p className="md-text-muted" data-testid={`${testIdPrefix}-cancelled`}>{t("siblings.discover.cancelled")}</p>}
      {result && (
        <p data-testid={`${testIdPrefix}-verdict`} data-verdict={result.verdict} title={result.verdict_reason}
          className={result.verdict === "recovered" ? "md-text-accent" : "md-text-secondary"}>
          {t(`siblings.discover.verdict.${result.verdict}`, { defaultValue: result.verdict })}
          {summary && ` ${t("siblings.discover.summary", {
            keys, members: result.members.length, seconds: result.seconds.toFixed(1) })}`}
        </p>
      )}
    </>
  );
}

/**
 * Verdict table for a heap-method run (Android Scudo, Windows heap, Go heap),
 * shown in place of the funnel bars.
 *
 * The positional funnel narrows bytes step by step. A heap reduction instead
 * gives every chunk/block of the reference exactly one verdict, so its numbers
 * are a partition, and "not judged" must stay distinct from "ruled out": a chunk
 * whose signature is absent from another run was never compared. A Windows heap
 * run adds the heap areas the scan could not decode at all, which were never
 * judged either and are listed as such rather than folded into a verdict. A
 * Go heap run adds how its slots were paired across processes.
 */

import type { JSX } from "react";
import { useTranslation } from "react-i18next";

import type { GoHeapPairingReport, HeapReduceSummary, OpaqueHeapAreas } from "@/api/progress-events";
import { isGoHeapSummary, isWindowsHeapSummary } from "@/api/progress-events";
import { SCUDO_KEPT_VERDICTS, SCUDO_NOT_JUDGED_VERDICTS } from "@/components/pipeline/constants";
import { formatBytes } from "@/utils/format-bytes";

type Outcome = "kept" | "dropped" | "notJudged";

const OUTCOME_CLASS: Record<Outcome, string> = {
  kept: "md-text-success",
  dropped: "md-text-muted",
  notJudged: "md-text-warning",
};

function outcomeOf(verdict: string): Outcome {
  if (SCUDO_KEPT_VERDICTS.has(verdict)) return "kept";
  return SCUDO_NOT_JUDGED_VERDICTS.has(verdict) ? "notJudged" : "dropped";
}

/** Fallback label for a reason with no locale entry: `foo_bar` -> `Foo bar`. */
function humaniseReason(reason: string): string {
  const spaced = reason.replace(/_+/g, " ").trim();
  return spaced.charAt(0).toUpperCase() + spaced.slice(1);
}

/** The undecoded heap areas of a Windows heap run: never judged, not ruled out. */
function OpaqueAreas({ opaque }: { opaque: OpaqueHeapAreas }): JSX.Element {
  const { t } = useTranslation("pipeline");
  const reasons = Object.entries(opaque.by_reason ?? {});
  return (
    <div className="space-y-1" data-testid="pipeline-heap-opaque" data-bytes={opaque.bytes}>
      <div className={`font-semibold ${OUTCOME_CLASS.notJudged}`}>{t("run.windowsHeapFunnel.opaqueTitle")}</div>
      <div>
        {t("run.windowsHeapFunnel.opaqueSummary", {
          count: opaque.areas,
          areas: opaque.areas.toLocaleString("en-US"),
          bytes: formatBytes(opaque.bytes),
        })}
      </div>
      {reasons.length > 0 && (
        <ul className="pl-3 list-disc">
          {reasons.map(([reason, bucket]) => (
            <li key={reason} data-testid="pipeline-heap-opaque-reason" data-reason={reason}>
              {t("run.windowsHeapFunnel.opaqueReason", {
                reason: t(`run.windowsHeapFunnel.opaqueReasons.${reason}`, { defaultValue: humaniseReason(reason) }),
                count: bucket.areas,
                areas: bucket.areas.toLocaleString("en-US"),
                bytes: formatBytes(bucket.bytes),
              })}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

/** A count the server may omit; ``null`` when it did. */
function count(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

/** How the Go heap slots were paired across processes, when the server said. */
function GoHeapPairing({ report }: { report: GoHeapPairingReport }) {
  const { t } = useTranslation("pipeline");
  const spans = report.span_pairing ?? {};
  const anchors = report.anchor_pairing ?? {};
  const paired = count(spans.paired_spans);
  if (paired === null) return null;
  return (
    <div className="md-text-muted" data-testid="pipeline-go-heap-pairing" data-paired-spans={paired}>
      {t("run.goHeapFunnel.pairing", {
        paired: paired.toLocaleString("en-US"),
        signature: (count(spans.signature_pairs) ?? 0).toLocaleString("en-US"),
        content: (count(spans.content_pairs) ?? 0).toLocaleString("en-US"),
        shift: (count(spans.shift_pairs) ?? 0).toLocaleString("en-US"),
        labels: (count(anchors.label_pairs) ?? 0).toLocaleString("en-US"),
      })}
    </div>
  );
}

interface Props {
  summary: HeapReduceSummary;
  verified: number;
}

/** Method-specific wording (title, scope, unit) and test id; verdict names are shared. */
function funnelCopy(summary: HeapReduceSummary): { copy: string; testId: string } {
  if (isWindowsHeapSummary(summary)) return { copy: "run.windowsHeapFunnel", testId: "pipeline-windows-heap-funnel" };
  if (isGoHeapSummary(summary)) return { copy: "run.goHeapFunnel", testId: "pipeline-go-heap-funnel" };
  return { copy: "run.scudoFunnel", testId: "pipeline-scudo-funnel" };
}

export function ScudoFunnel({ summary, verified }: Props): JSX.Element {
  const { t } = useTranslation("pipeline");
  const { funnel, totals, num_dumps: numDumps } = summary;
  const windowsHeap = isWindowsHeapSummary(summary);
  const { copy, testId } = funnelCopy(summary);

  return (
    <div
      className="md-panel p-3 space-y-2 text-xs md-text-secondary"
      data-tour-id="pipeline-funnel"
      data-testid={testId}
    >
      <div className="md-text-accent font-semibold">{t(`${copy}.title`)}</div>
      <div className="md-text-muted">{t(`${copy}.scope`, { count: numDumps })}</div>
      <table className="w-full border-collapse">
        <thead>
          <tr className="md-text-muted border-b border-[var(--md-border)]">
            <th className="text-left py-1 font-normal">{t("run.scudoFunnel.colVerdict")}</th>
            <th className="text-left py-1 font-normal">{t("run.scudoFunnel.colOutcome")}</th>
            <th className="text-right py-1 font-normal">{t(`${copy}.colChunks`)}</th>
            <th className="text-right py-1 font-normal">{t("run.scudoFunnel.colBytes")}</th>
          </tr>
        </thead>
        <tbody>
          {Object.entries(funnel).map(([verdict, bucket]) => {
            const outcome = outcomeOf(verdict);
            return (
              <tr
                key={verdict}
                className="border-b border-[var(--md-border)]"
                data-testid="pipeline-scudo-verdict"
                data-verdict={verdict}
                data-outcome={outcome}
              >
                <td className="py-1">
                  {t(`run.scudoFunnel.verdicts.${verdict}`, { defaultValue: verdict })}
                </td>
                <td className={`py-1 ${OUTCOME_CLASS[outcome]}`}>
                  {t(`run.scudoFunnel.outcomes.${outcome}`)}
                </td>
                <td className="py-1 text-right font-mono">{bucket.chunks.toLocaleString("en-US")}</td>
                <td className="py-1 text-right font-mono">{formatBytes(bucket.bytes)}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
      {windowsHeap && summary.opaque && <OpaqueAreas opaque={summary.opaque} />}
      {isGoHeapSummary(summary) && summary.go_heap && <GoHeapPairing report={summary.go_heap} />}
      <div className="md-text-accent" data-testid="pipeline-scudo-totals">
        {t("run.scudoFunnel.totals", {
          regions: totals.regions.toLocaleString("en-US"),
          bytes: formatBytes(totals.bytes),
          windows: totals.windows.toLocaleString("en-US"),
          verified: verified.toLocaleString("en-US"),
        })}
      </div>
    </div>
  );
}

import { memo } from "react";
import { useTranslation } from "react-i18next";
import type { AlignmentReport } from "@/api/candidates";
import { warningsNotCoveredBy } from "@/api/diagnostics";

/**
 * Show how the server aligned the dumps and how much data it compared.
 *
 * Display the selected alignment method on every report. Display any
 * warnings returned by the server.
 */
export const CandidateAlignmentBanner = memo(function CandidateAlignmentBanner({
  report,
}: {
  report: AlignmentReport;
}) {
  const { t } = useTranslation("candidates");
  // A warning a diagnostic already says (localized, ClassificationBasisBanner)
  // is not repeated as the backend's raw English sentence.
  const warnings = warningsNotCoveredBy(report.warnings, report.diagnostics);
  const hasWarnings = warnings.length > 0;

  return (
    <div
      data-testid="candidate-alignment-banner"
      role={hasWarnings ? "alert" : undefined}
      className={`px-2 py-1.5 rounded border text-[11px] ${
        hasWarnings
          ? "md-bg-warning-subtle md-border-warning"
          : "border-[var(--md-border)]"
      }`}
    >
      <div className="flex flex-wrap items-center gap-x-3 gap-y-0.5 md-text-muted">
        <span>
          <span className="font-medium">{t("alignmentBanner.label")}:</span>{" "}
          <span data-testid="candidate-alignment-method" className="font-mono">
            {t(`alignmentBanner.method.${report.method}`, {
              defaultValue: report.method,
            })}
          </span>
        </span>
        <span>
          {t("alignmentBanner.compared", {
            bytes: report.bytes_compared.toLocaleString(),
          })}
        </span>
        {report.bytes_discarded > 0 && (
          <span>
            {t("alignmentBanner.discarded", {
              bytes: report.bytes_discarded.toLocaleString(),
            })}
          </span>
        )}
        {report.sizes_differed && (
          <span>{t("alignmentBanner.sizesDiffered")}</span>
        )}
      </div>

      {hasWarnings && (
        <div data-testid="candidate-alignment-warnings" className="mt-1">
          <p className="font-medium md-text-warning">
            {t("alignmentBanner.warningsTitle")}
          </p>
          <ul className="mt-0.5 pl-4 list-disc space-y-0.5 md-text-warning">
            {warnings.map((warning) => (
              <li key={warning}>{warning}</li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
});

import { useTranslation } from "react-i18next";
import type { VerificationCoverage } from "@/api/types";
import type { VerificationContext } from "@/stores/verification-store";
import { VIEW_LABEL_KEYS } from "./request-view";

export function VerificationContextSummary({ context, coverage, checking = false }: {
  context: VerificationContext;
  coverage?: VerificationCoverage | null;
  checking?: boolean;
}) {
  const { t } = useTranslation("misc");
  const { path, view, offset, length } = context;
  const valid = Number.isSafeInteger(offset) && offset >= 0 && Number.isSafeInteger(length) &&
    length > 0 && Number.isSafeInteger(offset + length);
  const range = valid ? `0x${offset.toString(16)}–0x${(offset + length - 1).toString(16)}` : "—";

  return <dl className="grid grid-cols-[max-content_minmax(0,1fr)] gap-x-3 gap-y-1 rounded border border-[var(--md-border)] p-2 text-xs">
    <dt>{t("verification.source")}</dt><dd className="break-all font-mono">{path}</dd>
    <dt>{t("verification.addressSpace")}</dt><dd>{t(view ? VIEW_LABEL_KEYS[view] : "verification.defaultView")}</dd>
    <dt>{t("verification.byteRange")}</dt><dd className="font-mono">{range}{valid && ` · ${length} B`}</dd>
    <dt>{t("verification.coverage")}</dt><dd aria-live="polite">
      {coverage
        ? t("verification.coverageCount", { ...coverage })
        : t(checking ? "verification.coverageChecking" : "verification.coverageUnavailable")}
    </dd>
  </dl>;
}

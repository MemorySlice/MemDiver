import { memo } from "react";
import { useTranslation } from "react-i18next";
import type { TFunction, i18n as I18n } from "i18next";
import {
  PRIVATE_MEMORY_NOT_COMPARABLE,
  diagnosticTextKey,
  genericWarningDiagnostics,
  privateMemoryDroppedPercent,
  type Diagnostic,
} from "@/api/diagnostics";
import { privateMemoryRemedyText } from "./private-memory-text";

const NAMESPACE = "diagnostics";

type Params = Record<string, unknown>;

/**
 * Interpolation values for codes whose sentence needs more than raw `details`.
 * Returning `undefined` means the details are unusable, so the backend
 * `message` is shown rather than a sentence with a hole in it.
 */
const PARAMS_BY_CODE: Record<string, (d: Diagnostic) => Params | undefined> = {
  [PRIVATE_MEMORY_NOT_COMPARABLE]: (d) => {
    const pct = privateMemoryDroppedPercent(d);
    return pct === undefined ? undefined : { pct };
  },
};

/** Codes whose localized sentence is followed by a remedy chosen from `details`. */
const REMEDY_BY_CODE: Record<string, (d: Diagnostic, t: TFunction) => string> = {
  [PRIVATE_MEMORY_NOT_COMPARABLE]: privateMemoryRemedyText,
};

function hasLocalizedText(i18n: I18n, key: string): boolean {
  return typeof i18n.getResource(i18n.language, NAMESPACE, key) === "string";
}

/** The localized sentence for `d`, or the backend `message` when there is none. */
function warningText(d: Diagnostic, t: TFunction, i18n: I18n): string {
  const key = diagnosticTextKey(d.code);
  if (!hasLocalizedText(i18n, key)) return d.message;
  const params = (PARAMS_BY_CODE[d.code] ?? ((x: Diagnostic) => x.details ?? {}))(d);
  if (params === undefined) return d.message;
  const remedy = REMEDY_BY_CODE[d.code];
  return remedy ? `${t(key, params)} ${remedy(d, t)}` : t(key, params);
}

export interface DiagnosticWarningsProps {
  /** Any diagnostics list; only warning-severity entries are rendered. */
  diagnostics: readonly Diagnostic[] | null | undefined;
  /** Which view mounted it (`consensus`, `aligned-window`, `candidates`). */
  scope: string;
}

/**
 * Every warning-severity diagnostic, one sentence each.
 *
 * Codes with a dedicated banner (`classification_basis_mixed` ->
 * `ClassificationBasisBanner`) are skipped. A code with an entry under
 * `diagnostics:codes.<code>` renders that localized sentence; an unknown
 * code falls back to the backend's `message` so a new server-side warning is
 * never silently swallowed.
 */
export const DiagnosticWarnings = memo(function DiagnosticWarnings({
  diagnostics,
  scope,
}: DiagnosticWarningsProps) {
  const { t, i18n } = useTranslation(NAMESPACE);
  const warnings = genericWarningDiagnostics(diagnostics);
  if (warnings.length === 0) return null;

  return (
    <div
      data-testid="diagnostic-warnings"
      data-scope={scope}
      role="alert"
      className="px-2 py-1.5 rounded border text-[11px] md-bg-warning-subtle md-border-warning space-y-1"
    >
      <p className="font-medium md-text-warning">{t("warnings.title")}</p>
      {warnings.map((d) => (
        <p key={d.code} data-testid="diagnostic-warning" data-code={d.code}>
          {warningText(d, t, i18n)}
        </p>
      ))}
    </div>
  );
});

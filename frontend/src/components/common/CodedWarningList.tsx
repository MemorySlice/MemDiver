/**
 * Coded backend warnings (`{code, message}`), one list item each, worded by
 * `<keyPrefix><code>` in the given i18n namespace. An unknown code shows the
 * backend's own `message` (or the bare code), so a warning a newer server adds
 * is never swallowed. `components/analysis/DiagnosticWarnings` is the richer
 * variant for `Diagnostic` records (interpolated details, remedies, a banner).
 */

import type { JSX } from "react";
import { useTranslation } from "react-i18next";

import { codedWarningText, type CodedWarning } from "./coded-warning-text";

export interface CodedWarningListProps {
  warnings: readonly CodedWarning[];
  /** i18n namespace holding the code sentences. */
  namespace: string;
  /** Key prefix the code is appended to, e.g. `siblings.discover.warnings.`. */
  keyPrefix: string;
  testId: string;
  className?: string;
}

export function CodedWarningList({
  warnings, namespace, keyPrefix, testId, className = "md-text-warning list-disc pl-4",
}: CodedWarningListProps): JSX.Element {
  const { t } = useTranslation(namespace);
  return (
    <ul className={className} data-testid={testId}>
      {warnings.map((warning, i) => (
        <li key={`${warning.code}:${i}`} data-code={warning.code} title={warning.message}>
          {codedWarningText(t, keyPrefix, warning)}
        </li>
      ))}
    </ul>
  );
}

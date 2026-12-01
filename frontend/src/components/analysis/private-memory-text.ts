import type { TFunction } from "i18next";

import {
  PRIVATE_MEMORY_NOT_COMPARABLE,
  diagnosticTextKey,
  privateMemoryDroppedPercent,
  privateMemoryRemedy,
  type Diagnostic,
} from "@/api/diagnostics";

/**
 * The localized `PRIVATE_MEMORY_NOT_COMPARABLE` sentence followed by its
 * remedy (`details.remedy_code`), or `undefined` when the dropped share is
 * unusable and the caller should show the backend `message` instead.
 *
 * Shared by the consensus-view warnings and the pipeline run verdict.
 */
export function privateMemoryWarningText(
  diagnostic: Pick<Diagnostic, "details">,
  t: TFunction,
): string | undefined {
  const pct = privateMemoryDroppedPercent(diagnostic);
  if (pct === undefined) return undefined;
  const sentence = t(diagnosticTextKey(PRIVATE_MEMORY_NOT_COMPARABLE), { ns: "diagnostics", pct });
  return `${sentence} ${privateMemoryRemedyText(diagnostic, t)}`;
}

/** The localized remedy of a `PRIVATE_MEMORY_NOT_COMPARABLE` warning (`details.remedy_code`). */
export function privateMemoryRemedyText(diagnostic: Pick<Diagnostic, "details">, t: TFunction): string {
  const remedy = privateMemoryRemedy(diagnostic);
  return "text" in remedy ? remedy.text : t(remedy.key, { ns: "diagnostics", ...remedy.params });
}

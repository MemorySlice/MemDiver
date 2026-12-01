/** The text rule of a coded backend warning, shared by `CodedWarningList` and single coded notices. */

import type { TFunction } from "i18next";

export interface CodedWarning {
  code: string;
  message?: string;
}

/** The localized sentence for `warning` under `keyPrefix`, else its backend message, else its code. */
export function codedWarningText(t: TFunction, keyPrefix: string, warning: CodedWarning): string {
  return t(`${keyPrefix}${warning.code}`, { defaultValue: warning.message ?? warning.code });
}

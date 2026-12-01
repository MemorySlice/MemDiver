import type { TFunction } from "i18next";

import {
  VARIANCE_CATEGORIES,
  VARIANCE_META,
  varianceCategoryForCode,
  type VarianceCategory,
} from "@/utils/variance-classes";
import { BYTES_PER_ROW } from "./window-utils";

export type VarianceCategoryLabels = Readonly<Record<VarianceCategory, string>>;

/** Every category's translated label, resolved once per language. */
export function varianceCategoryLabels(t: TFunction<"hex">): VarianceCategoryLabels {
  const labels = {} as Record<VarianceCategory, string>;
  for (const category of VARIANCE_CATEGORIES) labels[category] = t(VARIANCE_META[category].labelKey);
  return labels;
}

/**
 * The "what differs in this row" caption: the distinct labels of the differing
 * bytes' classes, in first-seen order, joined with " · ". An invariant or
 * unclassified differing byte reads as "differs". `undefined` when nothing in
 * the row differs, so `HexRow` prints no caption.
 */
export function rowDifferenceLabel(
  rowStart: number,
  getDiffersAt: (offset: number) => boolean,
  getClassificationAt: (offset: number) => number | undefined,
  labels: VarianceCategoryLabels,
): string | undefined {
  const seen = new Set<string>();
  for (let offset = rowStart; offset < rowStart + BYTES_PER_ROW; offset++) {
    if (!getDiffersAt(offset)) continue;
    const category = varianceCategoryForCode(getClassificationAt(offset) ?? -1);
    seen.add(labels[category && category !== "invariant" ? category : "differs"]);
  }
  return seen.size > 0 ? [...seen].join(" · ") : undefined;
}

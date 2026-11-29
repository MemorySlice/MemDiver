/**
 * Localized "where the variance floor came from" label, shared by the run
 * verdict and the escalation verdict so both name the floor the same way.
 */

import type { TFunction } from "i18next";

import type { FloorSource } from "@/api/pipeline";

const KNOWN_SOURCES = ["auto_n", "explicit", "classes", "order"];

/** ``"1500 (auto, from the dump count)"``, or the unknown-floor text. */
export function floorText(
  t: TFunction,
  floor: number | null | undefined,
  source: FloorSource | null | undefined,
): string {
  if (floor == null) return t("run.floor.unknown");
  const value = Number.isInteger(floor) ? String(floor) : floor.toFixed(1);
  if (!source) return value;
  const label = KNOWN_SOURCES.includes(source) ? t(`run.floor.source.${source}`) : source;
  return t("run.floor.valueWithSource", { floor: value, source: label });
}

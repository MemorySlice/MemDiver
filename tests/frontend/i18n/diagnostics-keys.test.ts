/**
 * Drift guard: diagnostic codes with a localized sentence.
 *
 * `DiagnosticWarnings` looks a code up at `diagnostics:codes.<code>` and falls
 * back to the backend's English `message` when the key is missing -- so a
 * dropped or misspelled key never fails, it silently reverts to English. This
 * pins the codes that MUST be localized, their interpolation slots, and that
 * no `codes.*` entry is dead (names a code the client does not know).
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import i18n from "@/i18n";

import { PRIVATE_MEMORY_NOT_COMPARABLE, diagnosticTextKey } from "@/api/diagnostics";

const EN_DIAGNOSTICS = resolve(__dirname, "../../../frontend/src/i18n/locales/en/diagnostics.json");

type Json = { [key: string]: Json | string };

/** Code -> the interpolation slots its sentence must carry. */
const LOCALIZED_CODES: Record<string, string[]> = {
  [PRIVATE_MEMORY_NOT_COMPARABLE]: ["pct"],
};

function leafKeys(node: Json, prefix: string): string[] {
  return Object.entries(node).flatMap(([key, value]) =>
    typeof value === "string" ? [`${prefix}${key}`] : leafKeys(value, `${prefix}${key}.`));
}

const en = JSON.parse(readFileSync(EN_DIAGNOSTICS, "utf8")) as Json;

describe("diagnostics i18n", () => {
  it.each(Object.entries(LOCALIZED_CODES))("%s has an en sentence with its slots", (code, slots) => {
    const text = i18n.getResource("en", "diagnostics", diagnosticTextKey(code));
    expect(typeof text, `missing en key ${diagnosticTextKey(code)}`).toBe("string");
    for (const slot of slots) expect(text).toContain(`{{${slot}}}`);
  });

  it("every codes.* entry names a known code", () => {
    const defined = leafKeys(en.codes as Json, "codes.");
    const known = Object.keys(LOCALIZED_CODES).map(diagnosticTextKey);
    expect(defined.filter((key) => !known.includes(key)), "unused en key").toEqual([]);
  });

  it("the banner title exists", () => {
    expect(typeof i18n.getResource("en", "diagnostics", "warnings.title")).toBe("string");
  });
});

/**
 * Drift guard: every pipeline key the run-verdict / floor / expected-keys /
 * oracle-refusal UI names exists in en/pipeline.json.
 *
 * A missing key never throws (i18next renders the raw key), so the literal
 * t("...") keys of the new components are scanned from source, and the keys
 * built at runtime (verdict sources, floor sources, hints, plurals) are listed.
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";

import i18n from "@/i18n";

const FRONTEND = resolve(__dirname, "../../../frontend/src");
const SCANNED = [
  "components/pipeline/run/RunVerdictSummary.tsx",
  "components/pipeline/run/OracleRefusalNotice.tsx",
  "components/pipeline/run/EscalationVerdict.tsx",
  "components/pipeline/run/floor-label.ts",
];

const DYNAMIC_KEYS = [
  "run.verdict.sources.brute_force", "run.verdict.sources.escalate",
  "run.verdict.keysFound_one", "run.verdict.keysFound_other",
  "run.floor.source.auto_n", "run.floor.source.explicit",
  "run.floor.source.classes", "run.floor.source.order",
  "run.oracleRefusal.checks.negatives", "run.oracleRefusal.checks.deterministic",
  "run.oracleRefusal.checks.positive",
  "run.escalation.noAdditionalHint_one", "run.escalation.noAdditionalHint_other",
  "stages.thresholds.orderRank", "stages.thresholds.fixedFloor", "setup.varianceRanked",
  "stages.thresholds.fields.minVarianceAuto", "stages.thresholds.fields.minVarianceExplicitHint",
  "stages.thresholds.fields.minVarianceAutoHint_one", "stages.thresholds.fields.minVarianceAutoHint_other",
  "stages.thresholds.fields.expectedKeys", "stages.thresholds.fields.expectedKeysHelp",
  "stages.thresholds.fields.expectedKeysUnset",
  "stages.thresholds.fields.expectedKeysHint.gocryptfs",
  "stages.thresholds.fields.expectedKeysHint.tls13",
  "stages.thresholds.fields.expectedKeysHint.ssh",
  "setup.varianceFloorAuto_one", "setup.varianceFloorAuto_other",
  "setup.expectedKeys_one", "setup.expectedKeys_other",
  "run.dashboard.foundByEscalation", "run.dashboard.foundByEscalationTitle",
  "run.emitRefusal.codes.pipeline.emit.oracle_unhealthy",
];

function literalKeys(file: string): string[] {
  const text = readFileSync(resolve(FRONTEND, file), "utf8");
  return [...text.matchAll(/\bt\(\s*"([A-Za-z0-9_.]+)"/g)].map((m) => m[1]);
}

describe("pipeline verdict i18n keys", () => {
  const keys = [...new Set([...SCANNED.flatMap(literalKeys), ...DYNAMIC_KEYS])];

  it("scans a non-trivial set of keys", () => {
    expect(keys.length).toBeGreaterThan(30);
  });

  it.each(keys)("en/pipeline has %s", (key) => {
    // ``count`` lets a plural base key (``keysFound``) resolve to its _one form.
    expect(i18n.exists(key, { ns: "pipeline", lng: "en", count: 1 })).toBe(true);
  });

  it("no longer claims the verdict compares against a 'default' floor", () => {
    const hint = i18n.t("run.escalation.verdictHint.FLOOR_WAS_TOO_HIGH", { ns: "pipeline", floor: "1500" });
    expect(hint).toContain("the floor used (1500)");
    expect(hint).not.toMatch(/default/);
  });
});

/**
 * Drift guard: every key the emit-outcome view, the emit-template selector and
 * the discover result name exists in en/*.json. A missing key never throws
 * (i18next renders the raw key), so literal keys are scanned from source and
 * the runtime-built ones (codes, causes, proofs, templates) are listed.
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";

import i18n from "@/i18n";

const FRONTEND = resolve(__dirname, "../../../frontend/src");

function literalKeys(file: string): string[] {
  const text = readFileSync(resolve(FRONTEND, file), "utf8");
  return [...text.matchAll(/\bt\(\s*"([A-Za-z0-9_.]+)"/g)].map((m) => m[1]);
}

const EMIT_CODES = [
  "pipeline.emit.proven_needs_format_oracle", "pipeline.emit.proven_single_capture",
  "pipeline.emit.proven_synthesis_refused",
];

const PIPELINE_KEYS = [
  ...literalKeys("components/pipeline/run/EmitOutcomeSummary.tsx"),
  ...["Auto", "Anchor", "Proven"].flatMap((name) => [
    `stages.thresholds.emitTemplate${name}`, `stages.thresholds.emitTemplate${name}Hint`]),
  ...["auto", "anchor", "proven"].map((name) => `run.emitOutcome.templates.${name}`),
  ...["brute_force", "format_oracle", "derived_state", "none"].map((p) => `run.emitOutcome.keys.proofs.${p}`),
  "run.emitOutcome.fallback.codes.pipeline.emit.anchor_fallback",
  ...[...EMIT_CODES, "pipeline.emit.self_test_unproven", "pipeline.emit.proven_failed"]
    .map((c) => `run.emitOutcome.fallback.causes.${c}`),
  ...[...EMIT_CODES, "pipeline.emit.self_test_unproven", "pipeline.emit.anchor_fallback"]
    .map((c) => `run.emitOutcome.warnings.codes.${c}`),
  ...EMIT_CODES.map((c) => `run.emitRefusal.codes.${c}`),
];

const IMAGE_KEYS = [
  ...literalKeys("components/image/DiscoverJobResult.tsx"),
  ...["on", "off", "skipped"].map((s) => `siblings.discover.propagation.${s}`),
  "siblings.discover.warnings.discover.propagation_skipped",
  "siblings.discover.copies", "siblings.discover.copiesTitle",
];

describe("emit / discover i18n keys", () => {
  it.each([...new Set(PIPELINE_KEYS)])("en/pipeline has %s", (key) => {
    expect(i18n.exists(key, { ns: "pipeline", lng: "en" })).toBe(true);
  });

  it.each([...new Set(IMAGE_KEYS)])("en/image has %s", (key) => {
    expect(i18n.exists(key, { ns: "image", lng: "en", count: 1 })).toBe(true);
  });
});

import { describe, expect, it } from "vitest";

import { buildHighlightLegend } from "@/components/hex/highlight-legend";
import { kindSlot } from "@/components/hex/highlight-utils";
import type { HighlightRegion } from "@/stores/hex-store";
import {
  HIGHLIGHT_KIND_META, HIGHLIGHT_KINDS, HIGHLIGHT_META, HIGHLIGHT_TYPES,
} from "@/utils/highlight-types";

const r = (type: HighlightRegion["type"], kind?: string): HighlightRegion => ({
  offset: 0, length: 1, type, label: "x", ...(kind ? { kind } : {}),
});

describe("highlight registry", () => {
  it("has a meta entry (and i18n labelKey) for every closed type, including neighborhood", () => {
    expect(HIGHLIGHT_TYPES).toContain("neighborhood");
    for (const type of HIGHLIGHT_TYPES) expect(HIGHLIGHT_META[type].labelKey).toBe(`legend.highlight.${type}`);
  });

  it("keeps the fixed palette slots the workbench kinds always had", () => {
    expect(Object.fromEntries(HIGHLIGHT_KINDS.map((k) => [k, kindSlot(k)]))).toEqual({
      annotation: 0, key_hit: 1, plugin_row: 2, structure_proposal: 3,
      heap_chunk: 4, yara_hit: 5, isf_draft: 6, table_rule: 7,
    });
    expect(kindSlot("vol3:linux.pslist.PsList")).toBe(HIGHLIGHT_KIND_META.plugin_row.slot);
  });

  it("gives every known kind a distinct slot", () => {
    const slots = HIGHLIGHT_KINDS.map((k) => HIGHLIGHT_KIND_META[k].slot);
    expect(new Set(slots).size).toBe(slots.length);
  });
});

describe("buildHighlightLegend", () => {
  it("counts one entry per type / kind, in registry order", () => {
    const legend = buildHighlightLegend([
      r("pattern", "yara_hit"), r("strings"), r("pattern", "key_hit"), r("exact-match"),
      r("pattern", "key_hit"), r("pattern", "vol3:query"), r("neighborhood"),
    ]);
    expect(legend.map((e) => [e.id, e.count])).toEqual([
      ["exact-match", 1], ["neighborhood", 1], ["strings", 1],
      ["key_hit", 2], ["yara_hit", 1], ["vol3:query", 1],
    ]);
  });

  it("labels a neighborhood region instead of dropping it", () => {
    const [entry] = buildHighlightLegend([r("neighborhood")]);
    expect(entry.labelKey).toBe("legend.highlight.neighborhood");
  });

  it("shows an unregistered kind as its own entry, never as its fallback type", () => {
    const legend = buildHighlightLegend([r("pattern", "brand_new_kind"), r("pattern")]);
    expect(legend.map((e) => e.id)).toEqual(["pattern", "brand_new_kind"]);
    const novel = legend[1];
    expect(novel.labelKey).toBe("legend.kind.other");
    expect(novel.labelParams).toEqual({ kind: "brand_new_kind" });
    expect(novel.swatchClass).toBe(`highlight-kind-${kindSlot("brand_new_kind")}`);
    expect(legend[0].count).toBe(1);
  });

  it("gives vol3 family members their plugin as the label parameter", () => {
    const [entry] = buildHighlightLegend([r("pattern", "vol3:windows.pslist")]);
    expect(entry).toMatchObject({ labelKey: "legend.vol3Rows", labelParams: { member: "windows.pslist" },
      testId: "hex-legend-vol3" });
  });

  it("keeps the stable test ids specs select on", () => {
    const ids = buildHighlightLegend([r("pattern", "key_hit"), r("pattern", "yara_hit")]).map((e) => e.testId);
    expect(ids).toEqual(["hex-legend-key-hit", "hex-legend-yara-hit"]);
  });
});

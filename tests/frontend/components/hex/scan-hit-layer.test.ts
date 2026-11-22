import { beforeEach, describe, expect, it, vi } from "vitest";

import {
  goToHitRow, paintHitLayer, planHitHighlights, scanAddressOf, type HitLayerSpec, type ScanHitRow,
} from "@/components/hex/scan-hit-layer";
import { useHexStore } from "@/stores/hex-store";

vi.mock("@/api/client", () => ({
  getPageStates: vi.fn(() => new Promise(() => {})),
}));

interface Row extends ScanHitRow { name: string }
const SPEC: HitLayerSpec<Row> = { kind: "key_hit", idPrefix: "t", label: (row) => `hit ${row.name}` };
const row = (addr: number, name = "a"): Row => ({ addr, space: "raw", length: 4, name });

beforeEach(() => {
  localStorage.clear();
  useHexStore.getState().reset();
  useHexStore.getState().setDumpPath("/d.bin", 4096, "raw");
});

describe("scan-hit-layer", () => {
  it("plans one region per placeable hit with the spec's kind and label", () => {
    const { regions, skipped } = planHitHighlights([row(16, "x"), row(-1)], "raw", 0, "/d.bin", SPEC);
    expect(skipped).toBe(1);
    expect(regions).toEqual([expect.objectContaining({
      offset: 16, length: 4, kind: "key_hit", label: "hit x", dumpPath: "/d.bin", view: "raw",
    })]);
  });

  it("rebases va addresses by the span start", () => {
    const { regions } = planHitHighlights([row(0x1010)], "va", 0x1000, "/d.bin", SPEC);
    expect(regions[0].offset).toBe(0x10);
  });

  it("paints its own layer and keeps another scanner's", () => {
    useHexStore.getState().replaceHighlightsOfKind("yara_hit", [{ offset: 1, length: 1, type: "pattern", label: "y" }]);
    paintHitLayer("key_hit", planHitHighlights([row(8)], "raw", 0, "/d.bin", SPEC).regions);
    paintHitLayer("key_hit", planHitHighlights([row(32)], "raw", 0, "/d.bin", SPEC).regions);
    expect(useHexStore.getState().highlightedRegions.map((r) => [r.layer, r.offset]))
      .toEqual([["yara_hit", 1], ["key_hit", 32]]);
  });

  it("goes to a hit: cursor and the hit bytes selected", () => {
    expect(goToHitRow(row(64), "raw")).toBe(true);
    expect(useHexStore.getState().selection).toEqual({ anchor: 64, active: 67 });
  });

  it("scanAddressOf inverts the va rebase and refuses negative addresses", () => {
    expect(scanAddressOf(0x10, "va", 0x1000)).toBe(0x1010);
    expect(scanAddressOf(0x10, "raw", 0x1000)).toBe(0x10);
    expect(scanAddressOf(-5, "raw", 0)).toBeNull();
  });
});

import { beforeEach, describe, expect, it, vi } from "vitest";

import { useHexStore, type HighlightRegion } from "@/stores/hex-store";

vi.mock("@/api/client", () => ({
  getPageStates: vi.fn(() => new Promise(() => {})),
}));

const region = (offset: number, extra: Partial<HighlightRegion> = {}): HighlightRegion => ({
  offset, length: 1, type: "pattern", label: `r${offset}`, ...extra,
});

beforeEach(() => {
  localStorage.clear();
  useHexStore.getState().reset();
});

describe("hex-store highlight layers", () => {
  it("replaceHighlightsOfKind stamps the layer and keeps every other layer", () => {
    const hex = useHexStore.getState();
    hex.replaceHighlightsOfKind("key_hit", [region(1, { kind: "key_hit" })]);
    hex.replaceHighlightsOfKind("search", [region(2, { type: "search" })]);
    useHexStore.getState().replaceHighlightsOfKind("key_hit", [region(3, { kind: "key_hit" })]);
    const regions = useHexStore.getState().highlightedRegions;
    expect(regions.map((r) => [r.offset, r.layer])).toEqual([[2, "search"], [3, "key_hit"]]);
  });

  it("replaceHighlightsOfKind never touches regions without a layer", () => {
    useHexStore.setState({ highlightedRegions: [region(9)] });
    useHexStore.getState().replaceHighlightsOfKind("analysis", []);
    expect(useHexStore.getState().highlightedRegions.map((r) => r.offset)).toEqual([9]);
  });

  it("does not mutate the caller's regions", () => {
    const mine = [region(4)];
    useHexStore.getState().replaceHighlightsOfKind("strings", mine);
    expect(mine[0].layer).toBeUndefined();
  });

  it("clearHighlightsOfKind drops only that layer", () => {
    const hex = useHexStore.getState();
    hex.replaceHighlightsOfKind("strings", [region(1, { type: "strings" })]);
    hex.replaceHighlightsOfKind("yara_hit", [region(2, { kind: "yara_hit" })]);
    useHexStore.getState().clearHighlightsOfKind("strings");
    expect(useHexStore.getState().highlightedRegions.map((r) => r.layer)).toEqual(["yara_hit"]);
  });

  it("clearHighlightsOfKind is a no-op (same array) when the layer is absent", () => {
    useHexStore.getState().replaceHighlightsOfKind("yara_hit", [region(2)]);
    const before = useHexStore.getState().highlightedRegions;
    useHexStore.getState().clearHighlightsOfKind("search");
    expect(useHexStore.getState().highlightedRegions).toBe(before);
  });

  it("the structure overlay replaces only the structure layer", () => {
    const hex = useHexStore.getState();
    hex.replaceHighlightsOfKind("analysis", [region(1, { type: "structure" })]);
    hex.setActiveStructureOverlay({
      structName: "s", baseOffset: 0, totalSize: 4,
      fields: [{ name: "f", offset: 8, length: 4, display: "f" }],
    } as never);
    useHexStore.getState().setActiveStructureOverlay(null);
    // The analysis layer's structure-scan hit survives the overlay closing.
    expect(useHexStore.getState().highlightedRegions.map((r) => [r.offset, r.layer])).toEqual([[1, "analysis"]]);
  });

  it("the neighborhood overlay replaces only the neighborhood layer", () => {
    useHexStore.getState().replaceHighlightsOfKind("key_hit", [region(1, { kind: "key_hit" })]);
    useHexStore.getState().setActiveNeighborhoodOverlay({
      hitOffset: 0, hitSize: 1, neighborhoodStart: 0, variance: [0],
      fields: [{ offset: 0, length: 1, label: "static", type: "u8" }],
    } as never);
    expect(useHexStore.getState().highlightedRegions.map((r) => r.layer)).toEqual(["key_hit", "neighborhood"]);
    useHexStore.getState().setActiveNeighborhoodOverlay(null);
    expect(useHexStore.getState().highlightedRegions.map((r) => r.layer)).toEqual(["key_hit"]);
  });
});

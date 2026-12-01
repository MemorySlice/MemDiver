import { describe, expect, it } from "vitest";

import { initialDumpDrafts, oracleSamplesFor } from "@/components/vol3/synth-utils";

describe("oracle samples carried into the export form", () => {
  it("gives dump 1 the format oracle's sample and the others their own", () => {
    expect(oracleSamplesFor(["/a.msl", "/x.msl"], "/a.oracle", [null, "/x.oracle"]))
      .toEqual(["/a.oracle", "/x.oracle"]);
  });

  it("ignores the per-dump slot of dump 1 and blank entries", () => {
    expect(oracleSamplesFor(["/a", "/x", "/y"], null, ["/stale", " ", "/y.oracle"]))
      .toEqual([null, null, "/y.oracle"]);
  });

  it("is undefined when no dump has a sample", () => {
    expect(oracleSamplesFor(["/a", "/x"], "", null)).toBeUndefined();
  });

  it("prefills each dump row's sample path", () => {
    const rows = initialDumpDrafts(["/a", "/x"], ["k1", "k2"], "", ["/a.oracle", null]);
    expect(rows.map((r) => r.samplePath)).toEqual(["/a.oracle", ""]);
    expect(initialDumpDrafts(["/a"]).map((r) => r.samplePath)).toEqual([""]);
  });
});

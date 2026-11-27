import { describe, expect, it } from "vitest";

import type { KeyFindersResult, KeyHitRow } from "@/api/keyfinders";
import { keyMapVerification, toKeyMapScan } from "@/components/keyfinders/key-map-scan";

const row: KeyHitRow = {
  finder: "synthetic", label: "fixture label", addr: 4096, length: 128,
  space: "process_va", va: "9007199254740993", vas_offset: 4096, confidence: 1,
  metadata: { key_offset: 4112, key_bits: 128, extra_field: "omitted fixture metadata" },
  heap: null, region: null,
};

const result: KeyFindersResult = {
  dump_path: "/fixture.mdview", view: "vas", space: "process_va",
  finders: ["synthetic"], heap_policy: "off", heap: { policy: "off", status: "off", masked_out: 0 },
  rows: [row], row_count: 1, limit: 10, truncated: false, complete: true, coverage: {}, candidates: [],
};

describe("RAM Map Key Hunt findings", () => {
  it("keeps exact image coordinates and copies only mapping metadata", () => {
    const scan = toKeyMapScan(result);
    expect(scan?.hits).toEqual([{
      finder: "synthetic", address: "20000000000001", length: 128, keyOffset: 4112, keyLength: 16,
    }]);
    expect(toKeyMapScan({ ...result, dump_path: "/fixture.msl" })).toBeNull();
  });

  it("associates an oracle result only with an identical tested key span", () => {
    const scan = toKeyMapScan(result)!;
    const hit = scan.hits[0];
    const context = { path: scan.path, view: "vas" as const, offset: 4112, length: 16 };
    expect(keyMapVerification(scan, hit, context, true)).toBe(true);
    expect(keyMapVerification(scan, hit, context, null)).toBeNull();
    expect(keyMapVerification(scan, hit, { ...context, length: 32 }, true)).toBeUndefined();
    expect(keyMapVerification(scan, hit, { ...context, view: "raw" }, true)).toBeUndefined();
    expect(keyMapVerification(scan, hit, { ...context, path: "/another.mdview" }, true)).toBeUndefined();
    expect(keyMapVerification(scan, hit, { ...context, offset: 4113 }, true)).toBeUndefined();
  });
});

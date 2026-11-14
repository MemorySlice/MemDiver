import { describe, expect, it } from "vitest";
import { orderedExtraFields } from "@/components/heap/chunk-fields";
import { HEAP_ALLOCATORS } from "@/api/heap";
import type { HeapChunk } from "@/api/types";

const goChunk = {
  extra: {
    zeta: 1, index: 3, span_source: "table", span_kind: "small", alloc_state: "free",
    noscan: true, spanclass: 21, span_start: 0xc000000000, mspan_va: 0x7f0000,
  },
} as unknown as HeapChunk;

describe("golang allocator kind", () => {
  it("is part of the allocator vocabulary", () => {
    expect(HEAP_ALLOCATORS).toContain("golang");
  });

  it("lists the Go span fields first, in header order, then the rest", () => {
    const keys = orderedExtraFields("golang", goChunk).map(([k]) => k);
    expect(keys).toEqual([
      "span_start", "spanclass", "noscan", "index", "alloc_state", "span_kind", "span_source",
      "mspan_va", "zeta",
    ]);
  });
});

import { describe, expect, it, vi } from "vitest";

import {
  rowDifferenceLabel,
  varianceCategoryLabels,
  type VarianceCategoryLabels,
} from "@/components/hex/row-difference-label";
import { VARIANCE_CATEGORIES, VARIANCE_META } from "@/utils/variance-classes";

const LABELS: VarianceCategoryLabels = {
  invariant: "Inv",
  structural: "Str",
  pointer: "Ptr",
  key_candidate: "Key",
  differs: "Diff",
};

describe("varianceCategoryLabels", () => {
  it("translates each category's label key exactly once", () => {
    const t = vi.fn((key: string) => `t:${key}`);
    const labels = varianceCategoryLabels(t as never);
    expect(t).toHaveBeenCalledTimes(VARIANCE_CATEGORIES.length);
    for (const category of VARIANCE_CATEGORIES) {
      expect(labels[category]).toBe(`t:${VARIANCE_META[category].labelKey}`);
    }
  });
});

describe("rowDifferenceLabel", () => {
  it("is undefined when nothing in the row differs", () => {
    expect(rowDifferenceLabel(0, () => false, () => 2, LABELS)).toBeUndefined();
  });

  it("joins distinct labels in first-seen order", () => {
    const classes: Record<number, number> = { 17: 2, 18: 3, 20: 2 };
    const label = rowDifferenceLabel(16, (o) => o in classes, (o) => classes[o], LABELS);
    expect(label).toBe("Ptr · Key");
  });

  it("reads invariant or unclassified differing bytes as differs", () => {
    expect(rowDifferenceLabel(0, (o) => o === 1, () => 0, LABELS)).toBe("Diff");
    expect(rowDifferenceLabel(0, (o) => o === 1 || o === 2, () => undefined, LABELS)).toBe("Diff");
  });

  it("only looks inside the row", () => {
    expect(rowDifferenceLabel(16, (o) => o === 15 || o === 32, () => 2, LABELS)).toBeUndefined();
  });
});

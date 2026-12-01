import { describe, expect, it } from "vitest";

import { copiesOf, propagationOf, provenSlots } from "@/components/image/discover-slots";
import { DISCOVERY, provenRow } from "./discover-fixtures";

describe("copiesOf", () => {
  it("reads a low-entropy row's copies per member and defaults to 1", () => {
    const result = {
      ...DISCOVERY,
      members: [
        { ...DISCOVERY.members[0], proven: [provenRow({ key_id: "z", low_entropy: true, copies: 7 })] },
        { ...DISCOVERY.members[1], proven: [provenRow({ va: 0x9001, key_id: "z" })] },
      ],
    };
    const [slot] = provenSlots(result);
    expect(copiesOf(slot, 20)).toBe(7);
    expect(copiesOf(slot, 21)).toBe(1);
    expect(copiesOf(slot, 99)).toBe(7);
  });
});

describe("propagationOf", () => {
  it("reads the flat pair of every mode, and nothing", () => {
    expect(propagationOf({ differential: { mode: "dumps", propagate: true, propagate_effective: false } }))
      .toEqual({ requested: true, effective: false });
    expect(propagationOf({ differential: { mode: "image", propagate: false, propagate_effective: false } }))
      .toEqual({ requested: false, effective: false });
    expect(propagationOf({ differential: { mode: "image", propagate_effective: true } }))
      .toEqual({ requested: null, effective: true });
    expect(propagationOf({ differential: { mode: "image", propagate: true } })).toBeNull();
    expect(propagationOf({ differential: { mode: "image" } })).toBeNull();
  });
});

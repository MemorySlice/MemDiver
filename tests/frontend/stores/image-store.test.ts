import { beforeEach, describe, expect, it } from "vitest";

import { useImageStore } from "@/stores/image-store";

describe("image store ISF scoping", () => {
  beforeEach(() => useImageStore.getState().reset());

  it("clears the ISF when the image path changes, keeps it when it is set again unchanged", () => {
    const store = useImageStore.getState();
    store.setImagePath("/a.lime");
    store.setIsfPath("/a.isf.json");
    store.setImagePath("/a.lime");
    expect(useImageStore.getState().isfPath).toBe("/a.isf.json");
    store.setImagePath("/b.lime");
    expect(useImageStore.getState().isfPath).toBe("");
  });
});

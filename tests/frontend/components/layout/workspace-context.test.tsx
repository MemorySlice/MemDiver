import { act, renderHook } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";

import { useWorkspaceMemoryContext } from "@/components/layout/workspace-context";
import { useImageStore } from "@/stores/image-store";

const active = vi.hoisted(() => ({ path: "/case/views/ordinary.mdview" }));
vi.mock("@/hooks/useActiveDump", () => ({
  useActiveDump: () => ({ path: active.path, format: "raw", fileSize: 0 }),
}));
vi.mock("@/hooks/useImageViewFacts", () => ({
  useImageViewFacts: () => ({}),
  viewFactsOf: () => ({ kind: "process", image_path: "/evidence/capture.lime", has_profile: true }),
}));

afterEach(() => useImageStore.getState().reset());

it("keeps image layout only for the process view opened by RAM Map", () => {
  const mapTarget = "/case/ram-map/views/pid-42.mdview";
  const { result, rerender } = renderHook(useWorkspaceMemoryContext);
  expect(result.current.fullImage).toBe(false);

  act(() => useImageStore.getState().setRamMapProcessViewPath(mapTarget));
  expect(result.current.fullImage).toBe(false);

  active.path = mapTarget;
  rerender();
  expect(result.current.kind).toBe("process");
  expect(result.current.fullImage).toBe(true);

  act(() => useImageStore.getState().setRamMapProcessViewPath(""));
  expect(result.current.fullImage).toBe(false);
});

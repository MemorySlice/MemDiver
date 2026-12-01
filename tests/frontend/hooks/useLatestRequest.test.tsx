import { describe, expect, it } from "vitest";
import { renderHook } from "@testing-library/react";

import { isAbortError, useLatestRequest } from "@/hooks/useLatestRequest";

describe("useLatestRequest", () => {
  it("hands out a live request", () => {
    const { result } = renderHook(() => useLatestRequest());
    const first = result.current.begin();
    expect(first.signal.aborted).toBe(false);
    expect(first.isCurrent()).toBe(true);
  });

  it("aborts the previous request when a new one begins", () => {
    const { result } = renderHook(() => useLatestRequest());
    const first = result.current.begin();
    const second = result.current.begin();
    expect(first.signal.aborted).toBe(true);
    expect(second.signal.aborted).toBe(false);
  });

  it("marks a superseded request stale even when its fetch ignored the signal", async () => {
    const { result } = renderHook(() => useLatestRequest());
    const applied: string[] = [];
    const settle = async (label: string, delayMs: number) => {
      const { isCurrent } = result.current.begin();
      await new Promise((r) => setTimeout(r, delayMs));
      if (isCurrent()) applied.push(label);
    };
    // The older request settles LAST; only the newest may apply.
    await Promise.all([settle("old", 20), settle("new", 0)]);
    expect(applied).toEqual(["new"]);
  });

  it("abort() retires the current request without starting another", () => {
    const { result } = renderHook(() => useLatestRequest());
    const req = result.current.begin();
    result.current.abort();
    expect(req.signal.aborted).toBe(true);
    expect(req.isCurrent()).toBe(false);
  });

  it("aborts the in-flight request on unmount", () => {
    const { result, unmount } = renderHook(() => useLatestRequest());
    const req = result.current.begin();
    unmount();
    expect(req.signal.aborted).toBe(true);
    expect(req.isCurrent()).toBe(false);
  });

  it("keeps a stable identity across renders", () => {
    const { result, rerender } = renderHook(() => useLatestRequest());
    const before = result.current;
    rerender();
    expect(result.current).toBe(before);
  });
});

describe("isAbortError", () => {
  it("recognises an abort rejection and nothing else", () => {
    expect(isAbortError(new DOMException("aborted", "AbortError"))).toBe(true);
    expect(isAbortError(new Error("network down"))).toBe(false);
    expect(isAbortError("AbortError")).toBe(false);
  });
});

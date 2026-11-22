import { beforeEach, describe, expect, it, vi } from "vitest";
import { act, renderHook } from "@testing-library/react";

import { useRepaintOnVaSpan, useScanRegion } from "@/hooks/useScanRegion";
import { useHexStore } from "@/stores/hex-store";

vi.mock("@/api/client", () => ({
  getPageStates: vi.fn(() => new Promise(() => {})),
}));

beforeEach(() => {
  localStorage.clear();
  useHexStore.getState().reset();
  useHexStore.setState({ viewMode: "raw" });
  useHexStore.getState().setDumpPath("/d.bin", 4096, "raw");
});

describe("useScanRegion", () => {
  it("scans the whole view of a single-view dump with no request fields", () => {
    const { result } = renderHook(() => useScanRegion());
    expect(result.current.region).toBe("view");
    expect(result.current.scanTarget()).toEqual({});
  });

  it("falls back to the view while there is no selection", () => {
    const { result } = renderHook(() => useScanRegion());
    act(() => result.current.setRegion("selection"));
    expect(result.current.hasSelection).toBe(false);
    expect(result.current.region).toBe("view");
  });

  it("scans the selection as offset + length", () => {
    const { result } = renderHook(() => useScanRegion());
    act(() => { useHexStore.getState().selectRange(32, 47); result.current.setRegion("selection"); });
    expect(result.current.scanTarget()).toEqual({ offset: 32, length: 16 });
  });

  it("sends the view (and va-rebased offset) on a multi-view dump", () => {
    useHexStore.getState().setAvailableViews(["raw", "vas", "va"], "msl");
    useHexStore.setState({ viewMode: "va", vaSpanStart: 0x1000 });
    const { result } = renderHook(() => useScanRegion());
    act(() => { useHexStore.getState().selectRange(0x10, 0x1f); result.current.setRegion("selection"); });
    expect(result.current.scanTarget()).toEqual({ view: "va", offset: 0x1010, length: 16 });
  });

  it("omits the view and refuses a selection in a packed dump's raw file view", () => {
    useHexStore.getState().setAvailableViews(["raw", "vas"], "msl");
    useHexStore.setState({ viewMode: "raw" });
    const { result } = renderHook(() => useScanRegion());
    expect(result.current.scanTarget()).toEqual({});
    act(() => { useHexStore.getState().selectRange(0, 3); result.current.setRegion("selection"); });
    expect(result.current.scanTarget()).toBeNull();
  });

  it("a va result is not ready until page states load", () => {
    const { result } = renderHook(() => useScanRegion());
    expect(result.current.notReadyFor("va")).toBe(true);
    expect(result.current.notReadyFor("raw")).toBe(false);
  });
});

describe("useRepaintOnVaSpan", () => {
  it("repaints a va result when the span start arrives, not a raw one", () => {
    const paint = vi.fn();
    const { rerender } = renderHook(({ span, view }) => useRepaintOnVaSpan({ view }, span, paint),
      { initialProps: { span: 0, view: "va" } });
    expect(paint).not.toHaveBeenCalled();
    rerender({ span: 0x1000, view: "va" });
    expect(paint).toHaveBeenCalledTimes(1);
    rerender({ span: 0x2000, view: "raw" });
    expect(paint).toHaveBeenCalledTimes(1);
  });
});

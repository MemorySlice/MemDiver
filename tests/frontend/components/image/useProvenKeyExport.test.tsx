import { beforeEach, describe, expect, it, vi } from "vitest";
import { act, renderHook } from "@testing-library/react";

import { provenSlots } from "@/components/image/discover-slots";
import { DISCOVERY } from "./discover-fixtures";

const api = vi.hoisted(() => ({ readKeyBytesAtVa: vi.fn(), vaSpanStartOf: vi.fn() }));
vi.mock("@/api/vol3-discover", () => api);

const { useProvenKeyExport } = await import("@/components/image/useProvenKeyExport");
const [aesSlot, macSlot] = provenSlots(DISCOVERY);

beforeEach(() => {
  Object.values(api).forEach((m) => m.mockReset());
  api.vaSpanStartOf.mockResolvedValue(0x1000);
});

describe("useProvenKeyExport", () => {
  it("looks a dump's span start up once across exports, through the injected resolver", async () => {
    api.readKeyBytesAtVa.mockImplementation(async (path: string, _row: unknown, spanStartOf: (p: string) => Promise<number>) => {
      await spanStartOf(path);
      return "00";
    });
    const { result } = renderHook(() => useProvenKeyExport());
    await act(async () => { await result.current.start(aesSlot); });
    await act(async () => { await result.current.start(aesSlot); });
    expect(api.vaSpanStartOf).toHaveBeenCalledTimes(2);  // p20 and p21, once each
    expect(result.current.prepared?.oracle).toEqual({ kind: "derived-state", chain: "aes" });
  });

  it("ignores a second export while one runs", async () => {
    let release: (v: string) => void = () => {};
    api.readKeyBytesAtVa.mockReturnValue(new Promise<string>((r) => { release = r; }));
    const { result } = renderHook(() => useProvenKeyExport());
    act(() => { void result.current.start(aesSlot); });
    expect(result.current.busy).toBe(true);
    await act(async () => { await result.current.start(macSlot); });
    expect(api.readKeyBytesAtVa).toHaveBeenCalledTimes(aesSlot.members.length);
    await act(async () => { release("00"); });
    expect(result.current.busy).toBe(false);
  });
});

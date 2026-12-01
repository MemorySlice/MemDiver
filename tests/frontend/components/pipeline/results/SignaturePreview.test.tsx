import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, fireEvent, render, screen } from "@testing-library/react";
// See ErrorBoundary.test.tsx: needed so `tsc -b` sees jest-dom's augmentation.
import "@testing-library/jest-dom/vitest";
import "@/i18n";

import type { HuntSignaturePreview } from "@/api/pipeline";
import { usePipelineStore, type HitRecord } from "@/stores/pipeline-store";

import { SignaturePreview } from "@/components/pipeline/results/SignaturePreview";

/**
 * The threshold slider moves on local state: a drag must neither fire one
 * /signature-preview request per tick nor write the persisted store per tick.
 */
const { previewMock } = vi.hoisted(() => ({ previewMock: vi.fn() }));
vi.mock("@/api/pipeline", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/api/pipeline")>()),
  getHuntSignaturePreview: previewMock,
}));

const HIT: HitRecord = {
  offset: 64, size: 2, region_index: 0, key_hex: "abcd",
  neighborhood_start: 0, neighborhood_variance: [], verified: true,
};
const PREVIEW: HuntSignaturePreview = {
  start: 62, cells: [], blocked: [], anchors: 0, threshold: 2000, num_dumps: 2,
};

function slider(): HTMLInputElement {
  return screen.getByRole("slider") as HTMLInputElement;
}

async function settle(ms: number): Promise<void> {
  await act(async () => { await vi.advanceTimersByTimeAsync(ms); });
}

describe("SignaturePreview threshold slider", () => {
  const PRISTINE = usePipelineStore.getState();
  let writes: number[];
  let unsubscribe: () => void;

  beforeEach(() => {
    vi.useFakeTimers();
    previewMock.mockReset();
    previewMock.mockResolvedValue(PREVIEW);
    usePipelineStore.setState({ ...PRISTINE, taskId: "task-1", hits: [HIT], selectedHit: 0, signatureThreshold: 2000 });
    writes = [];
    unsubscribe = usePipelineStore.subscribe((state, previous) => {
      if (state.signatureThreshold !== previous.signatureThreshold) writes.push(state.signatureThreshold);
    });
  });

  afterEach(() => {
    unsubscribe();
    vi.useRealTimers();
    usePipelineStore.setState(PRISTINE, true);
  });

  it("fetches one preview for several quick ticks", async () => {
    render(<SignaturePreview enabled />);
    await settle(0);
    expect(previewMock).toHaveBeenCalledTimes(1);

    for (const value of [2100, 2200, 2300, 2400]) fireEvent.change(slider(), { target: { value: String(value) } });
    expect(slider().value).toBe("2400");
    expect(screen.getByText("2400")).toBeInTheDocument();
    await settle(200);

    expect(previewMock).toHaveBeenCalledTimes(2);
    expect(previewMock.mock.calls[1][3]).toBe(2400);
  });

  it("commits to the store once, on pointerup, not per tick", async () => {
    render(<SignaturePreview enabled />);
    for (const value of [2100, 2200, 2300]) fireEvent.change(slider(), { target: { value: String(value) } });
    expect(writes).toEqual([]);

    fireEvent.pointerUp(slider());
    expect(writes).toEqual([2300]);
    await settle(200);
    expect(writes).toEqual([2300]);
    expect(slider().value).toBe("2300");
  });

  it("commits a keyboard change on keyup", () => {
    render(<SignaturePreview enabled />);
    fireEvent.change(slider(), { target: { value: "2001" } });
    expect(writes).toEqual([]);
    fireEvent.keyUp(slider(), { key: "ArrowRight" });
    expect(usePipelineStore.getState().signatureThreshold).toBe(2001);
  });

  it("commits a change made without pointer or key events once it rests", async () => {
    render(<SignaturePreview enabled />);
    fireEvent.change(slider(), { target: { value: "1500" } });
    await settle(200);
    expect(writes).toEqual([1500]);
  });

  it("commits a pending change when it unmounts", () => {
    const { unmount } = render(<SignaturePreview enabled />);
    fireEvent.change(slider(), { target: { value: "1700" } });
    unmount();
    expect(writes).toEqual([1700]);
  });

  it("follows a threshold changed elsewhere", () => {
    render(<SignaturePreview enabled />);
    act(() => { usePipelineStore.setState({ signatureThreshold: 900 }); });
    expect(slider().value).toBe("900");
  });
});

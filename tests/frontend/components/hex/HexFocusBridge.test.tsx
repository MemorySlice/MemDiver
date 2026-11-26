import { act, render } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { HexFocusBridge } from "@/components/hex/HexFocusBridge";
import { useAppStore } from "@/stores/app-store";
import { useKeyFinderStore } from "@/stores/keyfinder-store";
import { useHexStore, type HexViewMode } from "@/stores/hex-store";

/**
 * U5: a pending `hexFocus` that names a dump must not outlive the jump that
 * issued it. Before the fix, a focus whose dump never became the hex store's
 * dump waited forever and scrolled that dump the next time it was opened for
 * an unrelated reason.
 *
 * The stores are driven with the same calls the real viewer makes:
 * `setDumpPath` is HexViewer's mount effect, `setAvailableViews` is its view
 * probe landing, and `ensureChunksLoaded` is its first byte fetch.
 */

const PREVIOUS = "/captures/previous.msl";
const TARGET = "/captures/target.msl";
const OTHER = "/captures/other.msl";
const SIZE = 8192;
const OFFSET = 0x2009;
const ALL_VIEWS: HexViewMode[] = ["raw", "vas", "va"];

function load(path: string, size = SIZE): void {
  act(() => useHexStore.getState().setDumpPath(path, size, "msl"));
}

function probeLands(): void {
  act(() => useHexStore.getState().setAvailableViews([...ALL_VIEWS], "msl"));
}

/** What the consensus reference check's jump queues: dump, view and offset. */
function jumpTo(dumpPath: string): void {
  act(() => useAppStore.getState().setHexFocus({ dumpPath, view: "va", offset: OFFSET, length: 1 }));
}

/** Starts a byte fetch for the shown dump that settles however `fetch` is stubbed. */
async function fetchFirstChunk(): Promise<void> {
  await act(async () => {
    useHexStore.getState().ensureChunksLoaded(0, 10);
    await new Promise((resolve) => setTimeout(resolve, 0));
  });
}

function pendingFocus() {
  return useAppStore.getState().hexFocus;
}

function expectApplied(): void {
  const hex = useHexStore.getState();
  expect(pendingFocus()).toBeNull();
  expect(hex.viewMode).toBe("va");
  expect(hex.cursorOffset).toBe(OFFSET);
}

function expectNotApplied(): void {
  expect(useHexStore.getState().cursorOffset).toBeNull();
  expect(useHexStore.getState().scrollTarget).toBeNull();
}

beforeEach(() => {
  useHexStore.getState().reset();
  // reset() keeps the persisted view mode; pin it so "va" proves a switch.
  useHexStore.setState({ viewMode: "raw" });
  useAppStore.getState().setHexFocus(null);
});

afterEach(() => {
  vi.unstubAllGlobals();
  useHexStore.getState().reset();
  useAppStore.getState().setHexFocus(null);
});

describe("HexFocusBridge — a focus that names its dump", () => {
  it("restores the referenced span in its original view before requesting Verify Key", () => {
    render(<HexFocusBridge />);
    const before = useKeyFinderStore.getState().verifyRequestSeq;
    act(() => useAppStore.getState().setHexFocus({
      dumpPath: TARGET, view: "vas", offset: 256, length: 32,
      restoreSelection: true, openVerification: true,
    }));
    load(TARGET);
    probeLands();
    expect(useHexStore.getState().viewMode).toBe("vas");
    expect(useHexStore.getState().selection).toEqual({ anchor: 256, active: 287 });
    expect(useKeyFinderStore.getState().verifyRequestSeq).toBe(before + 1);
  });

  it("refuses to restore a reference beyond the address-space bounds", () => {
    render(<HexFocusBridge />);
    act(() => useAppStore.getState().setHexFocus({
      dumpPath: TARGET, view: "vas", offset: SIZE - 2, length: 32, restoreSelection: true,
    }));
    load(TARGET);
    probeLands();
    expect(pendingFocus()).toBeNull();
    expect(useHexStore.getState().selection).toBeNull();
  });

  it("applies the focus when its dump loads", () => {
    render(<HexFocusBridge />);
    jumpTo(TARGET);
    load(TARGET);
    expect(pendingFocus()).not.toBeNull(); // still waiting for the view probe
    probeLands();
    expectApplied();
  });

  it("applies the focus when the dump is spelled differently", () => {
    render(<HexFocusBridge />);
    jumpTo("/captures//./target.msl/");
    load(TARGET);
    probeLands();
    expectApplied();
  });

  it("keeps waiting while the previous dump is still shown right after the jump", () => {
    load(PREVIOUS);
    probeLands();
    // A failure that belongs to the previous dump is not the target's failure.
    act(() => useHexStore.setState({ chunkError: "previous dump failed" }));
    render(<HexFocusBridge />);

    jumpTo(TARGET);
    expect(pendingFocus()).toMatchObject({ dumpPath: TARGET });
    // The previous dump settling its size is not a new dump loading.
    load(PREVIOUS, SIZE * 2);
    expect(pendingFocus()).toMatchObject({ dumpPath: TARGET });
    expectNotApplied();

    load(TARGET);
    probeLands();
    expectApplied();
  });

  it("drops the focus when a different dump loads before the target", () => {
    load(PREVIOUS);
    render(<HexFocusBridge />);
    jumpTo(TARGET);

    load(OTHER);
    expect(pendingFocus()).toBeNull();

    // Much later the target is opened for another reason: nothing scrolls it.
    load(TARGET);
    probeLands();
    expectNotApplied();
  });

  it("drops the focus when the target's load fails", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new Error("hex fetch failed")));
    load(PREVIOUS);
    render(<HexFocusBridge />);
    jumpTo(TARGET);
    load(TARGET);
    expect(pendingFocus()).not.toBeNull();

    await fetchFirstChunk();
    expect(useHexStore.getState().chunkError).toBe("hex fetch failed");
    expect(pendingFocus()).toBeNull();

    probeLands();
    expectNotApplied();
  });

  it("is not dropped by the previous dump's fetch failing after the target loaded", async () => {
    let failPreviousFetch!: (error: Error) => void;
    vi.stubGlobal("fetch", vi.fn(() => new Promise((_, reject) => { failPreviousFetch = reject; })));
    load(PREVIOUS);
    await fetchFirstChunk(); // in flight for the previous dump
    render(<HexFocusBridge />);
    jumpTo(TARGET);
    load(TARGET);

    await act(async () => {
      failPreviousFetch(new Error("previous dump failed"));
      await new Promise((resolve) => setTimeout(resolve, 0));
    });
    expect(useHexStore.getState().chunkError).toBeNull();
    expect(pendingFocus()).not.toBeNull();

    probeLands();
    expectApplied();
  });
});

describe("HexFocusBridge — a focus without a dump", () => {
  it("scrolls whatever dump is shown, as before", () => {
    load(PREVIOUS);
    render(<HexFocusBridge />);
    act(() => useAppStore.getState().setHexFocus({ offset: 0x40, length: 4 }));
    expect(pendingFocus()).toBeNull();
    expect(useHexStore.getState().cursorOffset).toBe(0x40);
  });

  it("is neither dropped by a dump loading nor by a failed load", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new Error("hex fetch failed")));
    load(PREVIOUS);
    render(<HexFocusBridge />);
    act(() => useAppStore.getState().setHexFocus({ view: "va", offset: OFFSET, length: 1 }));

    load(OTHER);
    await fetchFirstChunk();
    expect(useHexStore.getState().chunkError).toBe("hex fetch failed");
    expect(pendingFocus()).not.toBeNull();

    probeLands();
    expectApplied();
  });
});

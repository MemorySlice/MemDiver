/**
 * `HexRow` is memoised; the overlay pane must hand it props whose identity
 * holds across a pane re-render with unchanged row data. A fresh element per
 * row (the old `trailing` prop) re-rendered every row with a difference
 * caption on every pane render.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, fireEvent, render, screen } from "@testing-library/react";
import { memo, Profiler, type ComponentProps } from "react";
import "@testing-library/jest-dom/vitest";
import "@/i18n";

import { useConsensusStore } from "@/stores/consensus-store";
import { useDumpStore, type DumpEntry } from "@/stores/dump-store";
import { useHexStore } from "@/stores/hex-store";
import { useMultiHexStore } from "@/stores/multi-hex-store";
import { useDumpRailStore } from "@/stores/dump-rail-store";
import { useOverlayRenderStore } from "@/stores/overlay-render-store";
import { stubVirtualizerLayout } from "@tests/helpers/virtualizer";

vi.mock("@/api/client", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/api/client")>()),
  getPathInfo: vi.fn(() => new Promise(() => {})),
  getTagStatus: vi.fn(() => new Promise(() => {})),
  probeTagStatusWithKey: vi.fn(() => new Promise(() => {})),
  getPageStates: vi.fn(() => new Promise(() => {})),
}));

const renders = vi.hoisted(() => ({ hexRow: 0, lane: 0 }));

/**
 * Count the inner renders of the REAL rows. Each wrapper is memoised exactly
 * like the original (default shallow compare), so the tally moves only when
 * the original memo would have let the row render.
 */
vi.mock("@/components/hex/HexRow", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/components/hex/HexRow")>();
  const inner = (actual.HexRow as unknown as { type: (p: unknown) => React.ReactNode }).type;
  return {
    ...actual,
    HexRow: memo((props: ComponentProps<typeof actual.HexRow>) => {
      renders.hexRow += 1;
      return inner(props);
    }),
  };
});
vi.mock("@/components/hex/ConsensusLaneRow", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/components/hex/ConsensusLaneRow")>();
  const inner = (actual.ConsensusLaneRow as unknown as { type: (p: unknown) => React.ReactNode }).type;
  return {
    ...actual,
    ConsensusLaneRow: memo((props: ComponentProps<typeof actual.ConsensusLaneRow>) => {
      renders.lane += 1;
      return inner(props);
    }),
  };
});

const { HexOverlayPane } = await import("@/components/hex/HexOverlayPane");

function entry(i: number): DumpEntry {
  return { id: `d${i}`, path: `/dumps/d${i}.msl`, name: `d${i}.msl`, size: 64 * 1024, format: "msl", sameProcess: true };
}

function seed() {
  const dumps = [entry(0), entry(1), entry(2)];
  act(() => {
    useDumpStore.setState({
      dumps,
      selectedDumpIds: dumps.map((d) => d.id),
      activeDumpId: dumps[0].id,
      originDumpId: dumps[0].id,
      visibleDumps: new Set<string>(),
      mainView: "overlay",
    });
    useHexStore.getState().reset();
    useHexStore.setState({ dumpPath: dumps[0].path, fileSize: dumps[0].size, format: "msl", windowStartRow: 0 });
    useConsensusStore.setState({ consensusId: "c1", builtFrom: [] });
    useMultiHexStore.setState({
      alignment: {
        method: "virtual_address", bytes_compared: 8192, bytes_discarded: 0,
        sizes_differed: false, n_sources: 2, warnings: [],
      },
      truncated: false,
      ensureLoaded: () => {},
      isPresentAt: () => true,
      getByteAt: (_path: string, offset: number) => offset % 256,
      absenceAt: () => null,
      // Byte 5 of every row differs and is a pointer; byte 9 differs unclassified.
      getClassAt: (offset: number) => (offset % 16 === 5 ? 2 : undefined),
      differsAt: (offset: number) => offset % 16 === 5 || offset % 16 === 9,
      variantsAt: () => undefined,
    });
  });
}

beforeEach(() => {
  stubVirtualizerLayout();
  renders.hexRow = 0;
  renders.lane = 0;
});

afterEach(() => {
  act(() => {
    useDumpStore.getState().clearAll();
    useDumpRailStore.getState().reset();
    useMultiHexStore.getState().reset();
    useConsensusStore.getState().reset();
    useOverlayRenderStore.getState().reset();
  });
});

describe("HexOverlayPane row memoisation", () => {
  it("prints each row's difference caption with its accessible label", () => {
    seed();
    render(<HexOverlayPane />);
    const captions = screen.getAllByLabelText("What differs");
    expect(captions.length).toBeGreaterThan(0);
    expect(captions[0]).toHaveTextContent("Pointer · Differs");
    expect(captions[0]).toHaveAttribute("title", captions[0].textContent);
  });

  it("does not re-render HexRow or lane rows when the pane re-renders with unchanged row data", () => {
    seed();
    let paneCommits = 0;
    const tree = () => (
      <Profiler id="pane" onRender={() => { paneCommits += 1; }}>
        <HexOverlayPane />
      </Profiler>
    );
    const { rerender } = render(tree());
    fireEvent.click(screen.getByRole("button", { name: "Consensus only" }));
    expect(renders.hexRow).toBeGreaterThan(0);
    expect(renders.lane).toBeGreaterThan(0);

    const rowsBefore = renders.hexRow;
    const lanesBefore = renders.lane;
    const commitsBefore = paneCommits;
    rerender(tree());

    expect(paneCommits).toBeGreaterThan(commitsBefore);
    expect(renders.hexRow).toBe(rowsBefore);
    expect(renders.lane).toBe(lanesBefore);
  });
});

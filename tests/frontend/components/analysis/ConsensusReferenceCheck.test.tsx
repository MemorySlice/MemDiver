import { act, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import "@testing-library/jest-dom/vitest";
import "@/i18n";

import { ConsensusReferenceCheck } from "@/components/analysis/ConsensusReferenceCheck";
import { HexFocusBridge } from "@/components/hex/HexFocusBridge";
import { useHexStore } from "@/stores/hex-store";
import { useAppStore } from "@/stores/app-store";
import { useConsensusStore } from "@/stores/consensus-store";
import { useDumpStore } from "@/stores/dump-store";

const paths = ["/capture/first.msl", "/capture/second.msl"];
const source = { dump_path: paths[1], view: "va", va: "0x22009", offset: 0x2009 };
const target = { ...source, va: "0x23000", offset: 0x3000 };
const firstPage = {
  build_id: "listed-build",
  next_after: 0,
  total: 2,
  rows: [{ label: "Request", slab_offset: 0, length: 32, state: "in_use", members: [source] }],
};
const lastPage = {
  ...firstPage,
  next_after: null,
  rows: [{ label: "Order", slab_offset: 32, length: 64, state: "in_use", members: [target] }],
};
const selection = { build_id: "listed-build", source_row: 0, byte_offset: 9, target_row: 32 };
const checked = {
  ...selection,
  observed_members: 1,
  total_members: 2,
  members: [
    { dump_index: 0, status: "unobserved", target_offset: null,
      source: { ...source, dump_path: paths[0], offset: null }, expected_target: target },
    { dump_index: 1, status: "expected_target_offset_unavailable", target_offset: 5,
      source, expected_target: target },
  ],
};

beforeEach(() => {
  useDumpStore.setState({
    dumps: paths.map((path, i) => ({
      path, name: path, id: String(i), format: "msl", size: 16384, sameProcess: true,
    })),
    activeDumpId: "0",
    selectedDumpIds: ["0", "1"],
    mainView: "overlay",
  });
  useConsensusStore.setState({
    consensusId: "cached-id", propagationEnabled: true, builtFrom: paths,
  });
});

afterEach(() => {
  vi.unstubAllGlobals();
  useConsensusStore.getState().reset();
  useHexStore.getState().reset();
  useDumpStore.getState().clearAll();
  useAppStore.getState().setHexFocus(null);
});

it("pages row selectors, checks a field, queues a member jump and clears on a build switch", async () => {
  const fetchMock = vi.fn()
    .mockResolvedValueOnce(Response.json(firstPage))
    .mockResolvedValueOnce(Response.json(lastPage))
    .mockResolvedValueOnce(Response.json(checked));
  vi.stubGlobal("fetch", fetchMock);
  render(<><ConsensusReferenceCheck /><HexFocusBridge /></>);

  fireEvent.click(screen.getByRole("button", { name: "Check reference" }));
  fireEvent.click(await screen.findByRole("button", { name: "Load more rows" }));
  await screen.findAllByRole("option", { name: /Order/ });
  fireEvent.change(screen.getByLabelText("Source row"), { target: { value: "0" } });
  fireEvent.change(screen.getByLabelText("Field byte offset"), { target: { value: "9" } });
  fireEvent.change(screen.getByLabelText("Expected target row"), { target: { value: "32" } });
  fireEvent.click(screen.getByRole("button", { name: "Check reference" }));

  expect(await screen.findByText("1 of 2 fields observed")).toBeInTheDocument();
  expect(screen.getByText("Field unobserved")).toBeInTheDocument();
  expect(screen.getByText(/target offset unavailable/)).toBeInTheDocument();
  expect(fetchMock.mock.calls.map(([url, options]) => [url, JSON.parse(options.body)])).toEqual([
    ["/api/analysis/consensus/reference/rows", { consensus_id: "cached-id", keys: [], after: -1 }],
    ["/api/analysis/consensus/reference/rows", { consensus_id: "cached-id", keys: [], after: 0 }],
    ["/api/analysis/consensus/reference/check", { consensus_id: "cached-id", keys: [], ...selection }],
  ]);

  fireEvent.click(screen.getByRole("button", { name: "Jump to field" }));
  expect(useDumpStore.getState().activeDumpId).toBe("1");
  expect(useDumpStore.getState().mainView).toBe("single");
  expect(useAppStore.getState().hexFocus).toMatchObject({
    dumpPath: paths[1], view: "va", offset: source.offset,
  });

  act(() => {
    const hex = useHexStore.getState();
    hex.setDumpPath(paths[1], 16384, "msl");
    hex.setAvailableViews(["raw", "vas", "va"], "msl");
  });
  expect(useHexStore.getState().viewMode).toBe("va");
  expect(useHexStore.getState().cursorOffset).toBe(source.offset);
  expect(useAppStore.getState().hexFocus).toBeNull();

  act(() => useConsensusStore.setState({ consensusId: "next-consensus" }));
  expect(screen.queryByText("1 of 2 fields observed")).not.toBeInTheDocument();
  expect(screen.queryByLabelText("Source row")).not.toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Check reference" })).toBeInTheDocument();
  act(() => useConsensusStore.setState({ propagationEnabled: false }));
  expect(screen.queryByRole("button", { name: "Check reference" })).not.toBeInTheDocument();
});

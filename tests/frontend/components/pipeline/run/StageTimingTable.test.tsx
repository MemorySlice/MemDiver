import { afterEach, describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
// See ErrorBoundary.test.tsx: needed so `tsc -b` sees jest-dom's augmentation.
import "@testing-library/jest-dom/vitest";
import "@/i18n";

import { StageTimingTable } from "@/components/pipeline/run/StageTimingTable";
import { usePipelineStore } from "@/stores/pipeline-store";

describe("StageTimingTable", () => {
  const PRISTINE = usePipelineStore.getState();

  afterEach(() => {
    usePipelineStore.setState(PRISTINE, true);
  });

  it("has a consensus row on a positional run", () => {
    render(<StageTimingTable />);
    expect(screen.getByText("Consensus")).toBeInTheDocument();
  });

  it("drops the consensus row on a Scudo run, which has no such stage", () => {
    usePipelineStore.setState({
      form: { ...PRISTINE.form, scudo: { allocator: "auto" } },
    });
    render(<StageTimingTable />);
    expect(screen.queryByText("Consensus")).toBeNull();
    expect(screen.getByText("Search-reduce")).toBeInTheDocument();
    expect(screen.getByText("Brute-force")).toBeInTheDocument();
  });

  it("drops the consensus row of an auto run from submit on, once the server named a heap method", () => {
    usePipelineStore.setState({ form: { ...PRISTINE.form, autoMethod: true } });
    usePipelineStore.getState().setTaskId("t", {
      method_effective: "windows_heap", method_source: "auto", method_reason: "Windows.",
    });
    render(<StageTimingTable />);
    expect(screen.queryByText("Consensus")).toBeNull();
    expect(screen.getByText("Search-reduce")).toBeInTheDocument();
  });

  it("keeps the consensus row of an auto run the server resolved to positional", () => {
    usePipelineStore.getState().setTaskId("t", {
      method_effective: "positional", method_source: "auto", method_reason: "Not a heap.",
    });
    render(<StageTimingTable />);
    expect(screen.getByText("Consensus")).toBeInTheDocument();
  });

  it("shows a dash, not 0 ms, for stages that have not run", () => {
    render(<StageTimingTable />);
    expect(screen.getByTestId("timing-consensus_ms")).toHaveTextContent("—");
    expect(screen.getByTestId("timing-total")).toHaveTextContent("—");
  });

  it("shows the running stage's elapsed time, marked as running", () => {
    usePipelineStore.setState({
      status: "running",
      timings: { consensus_ms: 2500, reduce_ms: 0, brute_force_ms: 0 },
      timingElapsed: { consensus_ms: 2000, brute_force_ms: 75_000 },
    });
    render(<StageTimingTable />);
    expect(screen.getByTestId("timing-consensus_ms")).toHaveTextContent("2.50 s");
    expect(screen.getByTestId("timing-reduce_ms")).toHaveTextContent("—");
    expect(screen.getByTestId("timing-brute_force_ms")).toHaveTextContent("1 min 15 s (running)");
    expect(screen.getByTestId("timing-total")).toHaveTextContent("1 min 18 s (running)");
  });

  it("keeps the durations once the run is over", () => {
    usePipelineStore.setState({
      status: "succeeded",
      timings: { consensus_ms: 850, reduce_ms: 4200, brute_force_ms: 3_725_000 },
    });
    render(<StageTimingTable />);
    expect(screen.getByTestId("timing-consensus_ms")).toHaveTextContent("850 ms");
    expect(screen.getByTestId("timing-reduce_ms")).toHaveTextContent("4.20 s");
    expect(screen.getByTestId("timing-brute_force_ms")).toHaveTextContent("1 h 02 min 05 s");
    expect(screen.queryByText(/running/)).toBeNull();
  });

  it("shows a dash for a stage a finished run never closed", () => {
    usePipelineStore.setState({
      status: "failed",
      timings: { consensus_ms: 0, reduce_ms: 0, brute_force_ms: 0 },
      timingElapsed: { brute_force_ms: 45_000 },
    });
    render(<StageTimingTable />);
    expect(screen.getByTestId("timing-brute_force_ms")).toHaveTextContent("—");
  });
});

describe("StageTimingTable duration units", () => {
  const PRISTINE = usePipelineStore.getState();

  afterEach(() => {
    usePipelineStore.setState(PRISTINE, true);
  });

  it.each([
    [0.4, "0 ms"],
    [999.4, "999 ms"],
    [1000, "1.00 s"],
    [59_994, "59.99 s"],
    [60_000, "1 min 00 s"],
    [605_400, "10 min 05 s"],
    [3_600_000, "1 h 00 min 00 s"],
  ])("%d ms -> %s", (ms, text) => {
    usePipelineStore.setState({
      status: "succeeded",
      timings: { consensus_ms: 0, reduce_ms: 0, brute_force_ms: ms },
    });
    render(<StageTimingTable />);
    expect(screen.getByTestId("timing-brute_force_ms")).toHaveTextContent(text);
  });
});

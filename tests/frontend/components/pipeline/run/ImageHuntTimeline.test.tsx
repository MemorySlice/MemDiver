import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, render, screen } from "@testing-library/react";
// See ErrorBoundary.test.tsx: needed so `tsc -b` sees jest-dom's augmentation.
import "@testing-library/jest-dom/vitest";
import "@/i18n";

import type { HuntExtractionEvidence } from "@/api/pipeline";
import { usePipelineStore } from "@/stores/pipeline-store";

import { ImageHuntTimeline } from "@/components/pipeline/run/ImageHuntTimeline";
import { PipelineRunDashboard } from "@/components/pipeline/run/PipelineRunDashboard";

/**
 * The "N s verifying" clock ticks once a second during brute force. It used
 * to live in the dashboard, so every tick re-rendered the whole dashboard.
 * MethodSummary is a plain child of the dashboard: it re-renders exactly when
 * the dashboard does, so its render count is the dashboard's.
 */
const { methodSummaryRenders } = vi.hoisted(() => ({ methodSummaryRenders: vi.fn() }));
vi.mock("@/components/pipeline/run/MethodSummary", () => ({
  MethodSummary: () => {
    methodSummaryRenders();
    return null;
  },
}));

const NOW_S = 1_700_000_000;
const EXTRACTION = [{ image: "a.lime", pid: 7 }] as unknown as HuntExtractionEvidence[];

describe("ImageHuntTimeline clock", () => {
  const PRISTINE = usePipelineStore.getState();

  beforeEach(() => {
    vi.useFakeTimers({ now: NOW_S * 1000, toFake: ["setInterval", "clearInterval", "setTimeout", "clearTimeout", "Date"] });
    methodSummaryRenders.mockClear();
    usePipelineStore.setState({
      ...PRISTINE,
      status: "running",
      activeStage: "brute_force",
      imageExtraction: EXTRACTION,
      timingStarts: { brute_force_ms: NOW_S },
    });
  });

  afterEach(() => {
    vi.useRealTimers();
    usePipelineStore.setState(PRISTINE, true);
  });

  it("ticks the timeline without re-rendering the dashboard", () => {
    render(<PipelineRunDashboard />);
    expect(screen.getByText("0 s verifying")).toBeInTheDocument();
    const rendersBefore = methodSummaryRenders.mock.calls.length;

    act(() => { vi.advanceTimersByTime(3000); });

    expect(screen.getByText("3 s verifying")).toBeInTheDocument();
    expect(methodSummaryRenders.mock.calls.length).toBe(rendersBefore);
  });

  it("stops the clock once the run leaves brute force", () => {
    render(<ImageHuntTimeline />);
    act(() => { vi.advanceTimersByTime(2000); });
    expect(screen.getByText("2 s verifying")).toBeInTheDocument();

    act(() => { usePipelineStore.setState({ activeStage: "nsweep" }); });
    expect(screen.queryByText(/s verifying/)).not.toBeInTheDocument();
    expect(vi.getTimerCount()).toBe(0);
  });

  it("starts no timer when the verify stage has not started", () => {
    usePipelineStore.setState({ timingStarts: {} });
    render(<ImageHuntTimeline />);
    expect(vi.getTimerCount()).toBe(0);
    expect(screen.queryByText(/s verifying/)).not.toBeInTheDocument();
  });

  it("labels each stage step with its state", () => {
    usePipelineStore.setState({ activeStage: "search_reduce" });
    render(<ImageHuntTimeline />);
    expect(screen.getByRole("region", { name: "Image hunt timeline" })).toBeInTheDocument();
    expect(screen.getByText("Extract (Vol3) · Complete")).toBeInTheDocument();
    expect(screen.getByText("Consensus · Complete")).toBeInTheDocument();
    expect(screen.getByText("Reduce · Active")).toHaveAttribute("aria-current", "step");
    expect(screen.getByText("Verify · Queued")).toBeInTheDocument();
  });

  it("renders nothing without image extraction evidence", () => {
    usePipelineStore.setState({ imageExtraction: undefined });
    const { container } = render(<ImageHuntTimeline />);
    expect(container).toBeEmptyDOMElement();
  });
});

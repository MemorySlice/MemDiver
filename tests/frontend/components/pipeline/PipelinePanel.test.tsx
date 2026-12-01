import { afterEach, beforeEach, describe, it, expect, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
// See ErrorBoundary.test.tsx: needed so `tsc -b` sees jest-dom's augmentation.
import "@testing-library/jest-dom/vitest";
import "@/i18n";

import type { TaskRecord } from "@/api/pipeline";
import { usePipelineStore } from "@/stores/pipeline-store";

/**
 * Mid-run resume.
 *
 * A reload during a long brute-force stage used to leave the panel looking
 * dead: `status` is not persisted, and the only idle -> running transition is
 * a `stage_start` event that does not arrive for minutes. Both the Cancel
 * button and the "resuming" banner are gated on pending/running, so both
 * stayed hidden for the whole stage. The canonical TaskRecord now repaints
 * the run instead — the WS ring (512 events) cannot, since a stride-1 run
 * emits thousands.
 *
 * The store starts this test at "idle" on purpose: the only thing that can
 * flip it is `hydrateFromRecord`, so removing that call site fails here.
 */

const { getPipelineRunMock } = vi.hoisted(() => ({
  getPipelineRunMock: vi.fn(),
}));

vi.mock("@/api/pipeline", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/api/pipeline")>()),
  getPipelineRun: getPipelineRunMock,
}));

// The panel subscribes to the live WS stream; stub the hook so the test does
// not open a socket. The replay path is covered in pipeline-store.test.ts.
vi.mock("@/hooks/useTaskProgress", () => ({
  useTaskProgress: vi.fn(),
}));

const RUNNING_RECORD: TaskRecord = {
  task_id: "task-42",
  kind: "pipeline",
  status: "running",
  params: {},
  stages: [
    {
      name: "consensus",
      status: "succeeded",
      pct: 1,
      msg: "folded 4 dumps",
      started_at: 1000,
      ended_at: 1002.5,
    },
    {
      name: "brute_force",
      status: "running",
      pct: 0.12,
      msg: "tried=84000/701084 hits=0",
      started_at: 1004,
      ended_at: null,
    },
  ],
  artifacts: [],
  created_at: 999,
  started_at: 1000,
  ended_at: null,
  error: null,
  schema_version: 1,
};

// The first test pays for the cold dynamic import of the whole panel tree
// (3.5-7s locally), which straddles vitest's 5s default and made it flaky.
describe("PipelinePanel mid-run resume", { timeout: 20_000 }, () => {
  const PRISTINE = usePipelineStore.getState();

  beforeEach(() => {
    getPipelineRunMock.mockReset();
    getPipelineRunMock.mockResolvedValue(RUNNING_RECORD);
    usePipelineStore.setState({
      ...PRISTINE,
      stage: "running",
      taskId: "task-42",
      lastSeq: 12,
      status: "idle",
    });
  });

  afterEach(() => {
    usePipelineStore.setState(PRISTINE, true);
  });

  it("shows the cancel button and the resuming banner for a running record", async () => {
    const { default: PipelinePanel } = await import("@/components/pipeline/PipelinePanel");
    render(<PipelinePanel />);

    await waitFor(() => {
      expect(screen.getByTestId("pipeline-cancel-btn")).toBeInTheDocument();
    });
    expect(screen.getByTestId("pipeline-resuming-banner")).toHaveTextContent(
      "task-42",
    );
  });

  it("repaints the in-flight stage instead of a blank dashboard", async () => {
    const { default: PipelinePanel } = await import("@/components/pipeline/PipelinePanel");
    render(<PipelinePanel />);

    await waitFor(() => {
      expect(usePipelineStore.getState().activeStage).toBe("brute_force");
    });
    expect(usePipelineStore.getState().status).toBe("running");
    // Hydration must never advance the progress-bus cursor, or the reducer
    // would drop every real event that follows.
    expect(usePipelineStore.getState().lastSeq).toBe(12);
  });
});

describe("PipelinePanel results of an Android Scudo run", { timeout: 20_000 }, () => {
  const PRISTINE = usePipelineStore.getState();
  const FINISHED_RECORD: TaskRecord = {
    ...RUNNING_RECORD,
    status: "succeeded",
    stages: [],
    ended_at: 1001,
  };

  beforeEach(() => {
    getPipelineRunMock.mockReset();
    getPipelineRunMock.mockResolvedValue(FINISHED_RECORD);
  });

  afterEach(() => {
    usePipelineStore.setState(PRISTINE, true);
  });

  it("keeps the verdict table on screen once the run is over", async () => {
    usePipelineStore.setState({
      ...PRISTINE,
      stage: "results",
      taskId: "task-42",
      status: "succeeded",
      heapSummaryMethod: "scudo",
      heapSummary: {
        source: "search-reduce:scudo",
        num_regions: 0,
        num_dumps: 2,
        reference_dump: "/d/a.msl",
        funnel: { content_shared: { chunks: 9, bytes: 90 } },
        totals: { regions: 0, bytes: 0, key_sizes: [32], stride: 1, windows: 0 },
        not_judged: { chunks: 0, bytes: 0 },
        diagnostics: [],
      },
    });
    const { default: PipelinePanel } = await import("@/components/pipeline/PipelinePanel");
    render(<PipelinePanel />);
    expect(await screen.findByTestId("pipeline-scudo-funnel")).toBeInTheDocument();
  });

  it("adds no funnel to a positional run's results", async () => {
    usePipelineStore.setState({
      ...PRISTINE,
      stage: "results",
      taskId: "task-42",
      status: "succeeded",
    });
    const { default: PipelinePanel } = await import("@/components/pipeline/PipelinePanel");
    render(<PipelinePanel />);
    await waitFor(() => expect(getPipelineRunMock).toHaveBeenCalled());
    expect(screen.queryByText("Reduction funnel")).toBeNull();
    expect(screen.queryByTestId("pipeline-scudo-funnel")).toBeNull();
  });
});

/**
 * The escalation verdict and the emit refusal survive a reload: the live
 * ``done`` event that carried them is gone, so the persisted record's
 * ``run_summary`` repaints both. The store starts with neither, so only
 * ``hydrateFromRecord`` reading ``run_summary`` can make them appear.
 */
describe("PipelinePanel after a reload of a finished run", { timeout: 20_000 }, () => {
  const PRISTINE = usePipelineStore.getState();
  const RELOADED_RECORD: TaskRecord = {
    ...RUNNING_RECORD,
    status: "succeeded",
    ended_at: 1010,
    run_summary: {
      escalation: { verdict: "ABSENT", hit_tier: null, assumptions: ["key materialized"] },
      emit: {
        template: "proven",
        refusal: { code: "pipeline.emit.proven_needs_format_oracle", message: "needs a format oracle" },
      },
    },
  };

  beforeEach(() => {
    getPipelineRunMock.mockReset();
    getPipelineRunMock.mockResolvedValue(RELOADED_RECORD);
    usePipelineStore.setState({
      ...PRISTINE,
      stage: "results",
      taskId: "task-42",
      status: "pending",
      escalation: null,
      emitRefusal: null,
    });
  });

  afterEach(() => {
    usePipelineStore.setState(PRISTINE, true);
  });

  it("shows the verdict and the refusal from the record", async () => {
    const { default: PipelinePanel } = await import("@/components/pipeline/PipelinePanel");
    render(<PipelinePanel />);
    const verdict = await screen.findByTestId("pipeline-escalation");
    expect(verdict).toHaveAttribute("data-verdict", "ABSENT");
    expect(screen.getByTestId("pipeline-escalation-label")).toHaveTextContent("Absent");
    expect(screen.getByTestId("pipeline-emit-refusal")).toHaveAttribute(
      "data-code",
      "pipeline.emit.proven_needs_format_oracle",
    );
  });

  it("shows neither for a record without a run summary", async () => {
    getPipelineRunMock.mockResolvedValue({ ...RELOADED_RECORD, run_summary: undefined });
    const { default: PipelinePanel } = await import("@/components/pipeline/PipelinePanel");
    render(<PipelinePanel />);
    await waitFor(() => expect(usePipelineStore.getState().status).toBe("succeeded"));
    expect(screen.queryByTestId("pipeline-escalation")).toBeNull();
    expect(screen.queryByTestId("pipeline-emit-refusal")).toBeNull();
  });
});

/**
 * The results view used to drop the stage timings with the run dashboard, so
 * a finished run showed no durations at all. This goes through the reload
 * path: hydration plus the replay of the record's stages as synthetic events.
 */
describe("PipelinePanel stage timings after the run", { timeout: 20_000 }, () => {
  const PRISTINE = usePipelineStore.getState();
  const FINISHED_RECORD: TaskRecord = {
    ...RUNNING_RECORD,
    status: "succeeded",
    stages: [
      RUNNING_RECORD.stages[0],
      { ...RUNNING_RECORD.stages[1], status: "succeeded", pct: 1, ended_at: 1094.25 },
    ],
    ended_at: 1095,
  };

  beforeEach(() => {
    getPipelineRunMock.mockReset();
    getPipelineRunMock.mockResolvedValue(FINISHED_RECORD);
    usePipelineStore.setState({
      ...PRISTINE,
      stage: "results",
      taskId: "task-42",
      status: "pending",
    });
  });

  afterEach(() => {
    usePipelineStore.setState(PRISTINE, true);
  });

  it("shows each stage's duration on the results view", async () => {
    const { default: PipelinePanel } = await import("@/components/pipeline/PipelinePanel");
    render(<PipelinePanel />);
    await waitFor(() => expect(usePipelineStore.getState().status).toBe("succeeded"));
    expect(await screen.findByText("Stage timings")).toBeInTheDocument();
    expect(screen.getByTestId("timing-consensus_ms")).toHaveTextContent("2.50 s");
    expect(screen.getByTestId("timing-brute_force_ms")).toHaveTextContent("1 min 30 s");
    // This record has no search_reduce row.
    expect(screen.getByTestId("timing-reduce_ms")).toHaveTextContent("—");
  });
});

/**
 * StageOracle's Back/Next bar is `sticky bottom-0` inside this scroll
 * viewport. Since every setup stage stacks on one page, focus and
 * scroll-into-view stopped at the viewport edge and left their target under
 * that bar (keyboard focus hidden, Playwright clicks intercepted). The bottom
 * scroll padding reserves the bar's height; dropping it brings the bug back.
 */
describe("PipelinePanel setup scroll viewport", { timeout: 20_000 }, () => {
  const PRISTINE = usePipelineStore.getState();

  afterEach(() => {
    usePipelineStore.setState(PRISTINE, true);
  });

  it("revisits setup sections in both directions without changing the form", async () => {
    usePipelineStore.setState({ ...PRISTINE, stage: "recipe", taskId: null });
    const { default: PipelinePanel } = await import("@/components/pipeline/PipelinePanel");
    render(<PipelinePanel />);
    const recipe = screen.getByRole("button", { name: "Recipe" });
    const dumps = screen.getByRole("button", { name: "Dumps" });
    expect(dumps).toBeDisabled();

    fireEvent.click(screen.getByTestId("pipeline-scroll").querySelector('[data-tour-id="pipeline-recipe-gocryptfs"]')!);
    expect(dumps).toHaveAttribute("aria-current", "step");
    const configuredForm = usePipelineStore.getState().form;
    fireEvent.click(recipe);
    expect(recipe).toHaveAttribute("aria-current", "step");
    expect(dumps).toBeEnabled();
    fireEvent.click(dumps);
    expect(document.activeElement).toHaveAttribute("data-hunt-section", "dumps");
    expect(usePipelineStore.getState().form).toBe(configuredForm);
    expect(usePipelineStore.getState().taskId).toBeNull();
  });

  it("reserves bottom scroll padding for the Oracle step's sticky footer", async () => {
    usePipelineStore.setState({ ...PRISTINE, stage: "oracle", taskId: null });
    const { default: PipelinePanel } = await import("@/components/pipeline/PipelinePanel");
    render(<PipelinePanel />);
    const viewport = screen.getByTestId("pipeline-scroll");
    expect(viewport).toHaveClass("overflow-auto", "scroll-pb-20");
    expect(viewport.querySelector('[data-hunt-section="oracle"] .sticky.bottom-0')).not.toBeNull();
  });
});

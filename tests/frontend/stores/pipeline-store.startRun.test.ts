import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { PipelineRunRequest } from "@/api/pipeline";
import { usePipelineStore } from "@/stores/pipeline-store";

const { runPipelineMock } = vi.hoisted(() => ({ runPipelineMock: vi.fn() }));

vi.mock("@/api/pipeline", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/api/pipeline")>()),
  runPipeline: runPipelineMock,
}));

const BODY: PipelineRunRequest = { source_paths: ["/a", "/b"], oracle_id: "o1", nsweep: { n_values: [1, 2] } };
const PRISTINE = usePipelineStore.getState();

beforeEach(() => {
  runPipelineMock.mockReset();
  usePipelineStore.setState({ ...PRISTINE, stage: "thresholds" });
});
afterEach(() => usePipelineStore.setState(PRISTINE));

describe("pipeline-store startRun", () => {
  it("submits the body unchanged, tracks the task and switches to running", async () => {
    runPipelineMock.mockResolvedValue({ task_id: "t-1", status: "pending", method_effective: "positional" });
    await usePipelineStore.getState().startRun(BODY);

    expect(runPipelineMock).toHaveBeenCalledWith(BODY);
    const state = usePipelineStore.getState();
    expect(state).toMatchObject({ taskId: "t-1", status: "pending", stage: "running", lastRunRequest: BODY,
      sweepEnabled: true });
    expect(state.methodOutcome?.method_effective).toBe("positional");
  });

  it("rejects and leaves the store untouched when the submit fails", async () => {
    runPipelineMock.mockRejectedValue(new Error("boom"));
    await expect(usePipelineStore.getState().startRun(BODY)).rejects.toThrow("boom");

    expect(usePipelineStore.getState()).toMatchObject({ taskId: null, stage: "thresholds", lastRunRequest: null });
  });
});

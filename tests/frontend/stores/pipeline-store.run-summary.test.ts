import { afterEach, describe, it, expect } from "vitest";

import { runSummaryPatch, usePipelineStore } from "@/stores/pipeline-store";
import type { RunSummary, TaskRecord } from "@/api/pipeline";

/**
 * ``TaskRecord.run_summary`` -> store. The live ``done.extra`` and the
 * persisted run summary share one shape and one reader (``runSummaryPatch``),
 * so a reload repaints exactly what the live event showed.
 */

const SUMMARY: RunSummary = {
  escalation: {
    verdict: "INCONCLUSIVE",
    hit_tier: null,
    inconclusive_reason: "oracle",
    assumptions: [],
  },
  emit: {
    template: "proven",
    refusal: { code: "pipeline.emit.proven_needs_format_oracle", message: "m" },
  },
};

const RECORD: TaskRecord = {
  task_id: "t-1",
  kind: "pipeline",
  status: "succeeded",
  params: {},
  stages: [],
  artifacts: [],
  created_at: 1,
  started_at: 1,
  ended_at: 2,
  error: null,
  schema_version: 1,
};

describe("runSummaryPatch", () => {
  it("maps the escalation and the refusal", () => {
    expect(runSummaryPatch(SUMMARY)).toEqual({
      escalation: SUMMARY.escalation,
      emitRefusal: SUMMARY.emit?.refusal,
    });
  });

  it("contributes nothing for an absent or malformed summary", () => {
    expect(runSummaryPatch(undefined)).toEqual({});
    expect(runSummaryPatch(null)).toEqual({});
    expect(
      runSummaryPatch({
        escalation: { verdict: 3 as unknown as string },
        emit: { refusal: { code: null as unknown as string } },
      }),
    ).toEqual({});
  });
});

describe("hydrateFromRecord with a run summary", () => {
  const PRISTINE = usePipelineStore.getState();

  afterEach(() => {
    usePipelineStore.setState(PRISTINE, true);
    localStorage.clear();
  });

  it("restores the verdict and the refusal on reload", () => {
    usePipelineStore.getState().hydrateFromRecord({ ...RECORD, run_summary: SUMMARY });
    const s = usePipelineStore.getState();
    expect(s.escalation?.verdict).toBe("INCONCLUSIVE");
    expect(s.escalation?.inconclusive_reason).toBe("oracle");
    expect(s.emitRefusal?.code).toBe("pipeline.emit.proven_needs_format_oracle");
  });

  it("leaves a live value alone when the record has no run summary", () => {
    usePipelineStore.setState({
      escalation: { verdict: "RECOVERED" },
      emitRefusal: { code: "x" },
    });
    usePipelineStore.getState().hydrateFromRecord(RECORD);
    const s = usePipelineStore.getState();
    expect(s.escalation?.verdict).toBe("RECOVERED");
    expect(s.emitRefusal?.code).toBe("x");
  });

  it("is also read from a replayed terminal done frame", () => {
    usePipelineStore.setState({ lastSeq: 0 });
    usePipelineStore.getState().ingestEvent({
      task_id: "t-1",
      seq: 1,
      ts: 3,
      type: "done",
      msg: "task succeeded",
      extra: SUMMARY as Record<string, unknown>,
    } as Parameters<ReturnType<typeof usePipelineStore.getState>["ingestEvent"]>[0]);
    const s = usePipelineStore.getState();
    expect(s.escalation?.verdict).toBe("INCONCLUSIVE");
    expect(s.emitRefusal?.code).toBe("pipeline.emit.proven_needs_format_oracle");
  });
});

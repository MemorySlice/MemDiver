/**
 * Results-screen rendering of the heap policy a run's reduction ran under
 * (`heap_policy_effective` / `heap_policy_source`) and of the floor-0
 * `user_data` fallback re-test (`heap_fallback`), from the live `done` event
 * and from a reloaded task record's `run_summary`.
 */
import { afterEach, describe, expect, it } from "vitest";
import { act, render, screen } from "@testing-library/react";
// See ErrorBoundary.test.tsx: needed so `tsc -b` sees jest-dom's augmentation.
import "@testing-library/jest-dom/vitest";
// Real i18n bundle on purpose: these tests assert the rendered ENGLISH strings.
import "@/i18n";

import type { HeapFallback, RunSummary, TaskRecord } from "@/api/pipeline";
import { HeapPolicySummary } from "@/components/pipeline/run/HeapPolicySummary";
import { runSummaryPatch, usePipelineStore } from "@/stores/pipeline-store";

const PRISTINE = usePipelineStore.getState();

const FALLBACK_RAN: HeapFallback = {
  eligible: true, ran: true, reason: "no_key", regions: 3, bytes: 4096,
  candidates: 12, budget: null, truncated: false, hits: 2, keys_added: 1, seconds: 0.4,
};

function done(extra: RunSummary): void {
  act(() => {
    usePipelineStore.getState().ingestEvent({ task_id: "t1", seq: 1, ts: 0, type: "done", extra } as never);
  });
}

function hydrate(runSummary: RunSummary): void {
  const record: TaskRecord = {
    task_id: "t-1", kind: "pipeline", status: "succeeded", params: {}, stages: [], artifacts: [],
    created_at: 1, started_at: 1, ended_at: 2, error: null, schema_version: 1, run_summary: runSummary,
  };
  act(() => usePipelineStore.getState().hydrateFromRecord(record));
}

afterEach(() => {
  act(() => usePipelineStore.setState(PRISTINE, true));
});

describe("HeapPolicySummary", () => {
  it("renders nothing when the summary carries no heap-policy fields", () => {
    const { container } = render(<HeapPolicySummary />);
    done({ run_verdict: { verdict: "RECOVERED", keys_found: 1 } });
    expect(container).toBeEmptyDOMElement();
    expect(screen.queryByTestId("pipeline-heap-policy-summary")).toBeNull();
  });

  it("shows the automatic floor-0 policy and the fallback that ran (live done event)", () => {
    render(<HeapPolicySummary />);
    done({ heap_policy_effective: "user_data", heap_policy_source: "auto_floor0", heap_fallback: FALLBACK_RAN });
    const summary = screen.getByTestId("pipeline-heap-policy-summary");
    expect(summary).toHaveAttribute("data-policy", "user_data");
    expect(summary).toHaveAttribute("data-policy-source", "auto_floor0");
    expect(screen.getByTestId("pipeline-heap-policy-line"))
      .toHaveTextContent("Heap policy: User data only (automatic, variance floor 0)");
    const fallback = screen.getByTestId("pipeline-heap-fallback");
    expect(fallback).toHaveTextContent(
      "Fallback re-tested 12 candidates (4.0 KiB) the user-data filter removed and added 1 key.",
    );
    expect(fallback).toHaveAttribute("data-keys-added", "1");
    expect(screen.queryByTestId("pipeline-heap-fallback-truncated")).toBeNull();
  });

  it("notes a truncated fallback re-test with its budget", () => {
    render(<HeapPolicySummary />);
    done({
      heap_policy_effective: "user_data", heap_policy_source: "auto_floor0",
      heap_fallback: { ...FALLBACK_RAN, truncated: true, budget: 500, keys_added: 0 },
    });
    expect(screen.getByTestId("pipeline-heap-fallback")).toHaveTextContent("and added 0 keys.");
    expect(screen.getByTestId("pipeline-heap-fallback-truncated"))
      .toHaveTextContent("The re-test was truncated at its budget of 500 candidates.");
  });

  it("shows an explicit policy without a fallback line", () => {
    render(<HeapPolicySummary />);
    done({
      heap_policy_effective: "mask", heap_policy_source: "explicit",
      heap_fallback: { ...FALLBACK_RAN, eligible: false, ran: false, reason: null },
    });
    expect(screen.getByTestId("pipeline-heap-policy-line")).toHaveTextContent("Heap policy: Mask metadata (chosen)");
    expect(screen.queryByTestId("pipeline-heap-fallback")).toBeNull();
  });

  it("repaints from a reloaded task record's run_summary", () => {
    render(<HeapPolicySummary />);
    hydrate({ heap_policy_effective: "annotate", heap_policy_source: "default", heap_fallback: null });
    expect(screen.getByTestId("pipeline-heap-policy-line")).toHaveTextContent("Heap policy: Annotate (default)");
  });

  it("keeps an unknown source by its raw name", () => {
    render(<HeapPolicySummary />);
    done({ heap_policy_effective: "annotate", heap_policy_source: "future_source" });
    expect(screen.getByTestId("pipeline-heap-policy-line")).toHaveTextContent("Heap policy: Annotate (future_source)");
  });
});

describe("runSummaryPatch heap-policy fields", () => {
  it("contributes nothing when all three are absent or null", () => {
    expect(runSummaryPatch({ heap_policy_effective: null, heap_fallback: null })).toEqual({});
  });

  it("groups the three fields into heapPolicyOutcome", () => {
    expect(runSummaryPatch({ heap_policy_effective: "user_data", heap_policy_source: "auto_floor0" })).toEqual({
      heapPolicyOutcome: { heap_policy_effective: "user_data", heap_policy_source: "auto_floor0", heap_fallback: null },
    });
  });
});

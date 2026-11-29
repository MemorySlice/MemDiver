/**
 * Pipeline store: the N-scaled floor / rank / escalate-on defaults, the v3 -> v4
 * migration that moves saved browsers onto them, the request options both
 * builders share, and the run-verdict / escalation / oracle-refusal summary.
 */
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import type { TaskRecord } from "@/api/pipeline";
import {
  mergeEscalatedHits,
  migratePipelineState,
  heapMethodOf,
  reductionMethodBody,
  runOptionsFromForm,
  runSummaryPatch,
  usesHeapMethod,
  usePipelineStore,
  type HitRecord,
} from "@/stores/pipeline-store";

const PRISTINE = usePipelineStore.getState();
const KEY = "memdiver-pipeline";

function hit(offset: number, key_hex: string, extra: Partial<HitRecord> = {}): HitRecord {
  return {
    offset, size: 32, region_index: 0, key_hex, neighborhood_start: offset,
    neighborhood_variance: [], verified: true, confirmedBy: "oracle", ...extra,
  };
}

function ingest(type: string, extra: Record<string, unknown> = {}, stage?: string, seq = 1): void {
  usePipelineStore.getState().ingestEvent({ task_id: "t", seq, ts: seq, type, stage, extra } as never);
}

afterEach(() => {
  usePipelineStore.setState(PRISTINE, true);
  localStorage.clear();
});

describe("defaults", () => {
  it("ranks candidates, derives the floor from N and escalates by default", () => {
    const { form } = usePipelineStore.getInitialState();
    expect(form.reduce.order).toBe("rank");
    expect(form.reduce.min_variance).toBeNull();
    expect(form.escalate).toBe(true);
    expect(form.expectedKeys).toBeNull();
  });
});

describe("v3 -> v4 migration", () => {
  const base = { sourcePaths: ["/a"], bruteForce: { stride: 1, jobs: 0 } };

  it("rewrites the stale v3 defaults (variance order, 3000 floor)", () => {
    const out = migratePipelineState(
      { form: { ...base, reduce: { order: "variance", min_variance: 3000, alignment: 4 } } }, 3);
    expect(out.form.reduce.order).toBe("rank");
    expect(out.form.reduce.min_variance).toBeNull();
    expect(out.form.reduce.alignment).toBe(4);
    expect(out.form.escalate).toBe(true);
  });

  it("keeps an explicit offset order, a non-default floor and an explicit escalate=false", () => {
    const out = migratePipelineState(
      { form: { ...base, escalate: false, expectedKeys: 2, reduce: { order: "offset", min_variance: 2200 } } }, 3);
    expect(out.form.reduce.order).toBe("offset");
    expect(out.form.reduce.min_variance).toBe(2200);
    expect(out.form.escalate).toBe(false);
    expect(out.form.expectedKeys).toBe(2);
  });

  it("gives an unset order the new default instead of the old forced offset", () => {
    const out = migratePipelineState({ form: { ...base, reduce: { min_variance: 1500 } } }, 1);
    expect(out.form.reduce.order).toBe("rank");
    expect(out.form.reduce.min_variance).toBe(1500);
  });

  it("does not touch a v4 blob that chose variance order deliberately", () => {
    const out = migratePipelineState({ form: { ...base, reduce: { order: "variance", min_variance: 3000 } } }, 4);
    expect(out.form.reduce.order).toBe("variance");
    expect(out.form.reduce.min_variance).toBe(3000);
  });

  it("runs through rehydrate for a saved v3 browser and re-persists at v4", async () => {
    localStorage.setItem(KEY, JSON.stringify({
      version: 3,
      state: { stage: "thresholds", taskId: null, lastSeq: 0,
        form: { ...base, reduce: { order: "variance", min_variance: 3000 } } },
    }));
    await usePipelineStore.persist.rehydrate();
    const { form } = usePipelineStore.getState();
    expect(form.reduce.order).toBe("rank");
    expect(form.reduce.min_variance).toBeNull();
    expect(JSON.parse(localStorage.getItem(KEY) as string).version).toBe(4);
  });
});

describe("runOptionsFromForm", () => {
  it("sends nothing for the defaults (escalation ON server-side)", () => {
    expect(runOptionsFromForm({ escalate: true, expectedKeys: null, scudo: null })).toEqual({});
    expect(runOptionsFromForm({ scudo: null })).toEqual({});
  });

  it("sends an explicit escalate=false and expected_keys when set", () => {
    expect(runOptionsFromForm({ escalate: false, expectedKeys: 2, scudo: null }))
      .toEqual({ escalate: false, expected_keys: 2 });
  });

  it("never sends escalate for Scudo, which refuses the key", () => {
    expect(runOptionsFromForm({ escalate: false, scudo: { allocator: "auto" } })).toEqual({});
  });

  it("never sends escalate for the Windows heap method either", () => {
    expect(runOptionsFromForm({ escalate: false, scudo: null, windowsHeap: { allocator: "auto" } })).toEqual({});
  });
});

describe("heap method helpers", () => {
  const REDUCE = usePipelineStore.getInitialState().form.reduce;

  it("names the selected heap method, or none for positional", () => {
    expect(heapMethodOf({ scudo: null, windowsHeap: null })).toBeNull();
    expect(heapMethodOf({ scudo: { allocator: "auto" }, windowsHeap: null })).toBe("scudo");
    expect(heapMethodOf({ scudo: null, windowsHeap: { allocator: "nt_heap" } })).toBe("windowsHeap");
    // A form persisted before the Windows heap field existed.
    expect(usesHeapMethod({ scudo: null })).toBe(false);
  });

  it("puts exactly one reduction method in the request", () => {
    // No heap method: ``auto`` (untouched reduce omitted) or explicit positional.
    expect(reductionMethodBody({ scudo: null, windowsHeap: null, reduce: REDUCE })).toEqual({ method: "auto" });
    expect(reductionMethodBody({ scudo: null, windowsHeap: null, autoMethod: false, reduce: REDUCE }))
      .toEqual({ method: "positional", reduce: REDUCE });
    expect(reductionMethodBody({ scudo: { allocator: "auto" }, windowsHeap: null, reduce: REDUCE }))
      .toEqual({ scudo: { allocator: "auto" } });
    expect(reductionMethodBody({ scudo: null, windowsHeap: { allocator: "segment_heap" }, reduce: REDUCE }))
      .toEqual({ windows_heap: { allocator: "segment_heap" } });
  });

  it("defaults to the automatic method", () => {
    const { form } = usePipelineStore.getInitialState();
    expect(form.windowsHeap).toBeNull();
    expect(form.goHeap).toBeNull();
    expect(form.autoMethod).toBe(true);
  });
});

describe("run summary", () => {
  it("reads run_verdict and oracle_self_test from the summary", () => {
    const patch = runSummaryPatch({
      run_verdict: { verdict: "RECOVERED", keys_found: 3, expected_keys: 2 },
      oracle_self_test: { code: "brute_force.oracle_unhealthy", oracle_health: { negatives_ok: false } },
    });
    expect(patch.runVerdict?.keys_found).toBe(3);
    expect(patch.oracleSelfTest?.code).toBe("brute_force.oracle_unhealthy");
  });

  it("merges escalated keys into the hit list, marked as found by escalation", () => {
    usePipelineStore.setState({ hits: [hit(0x100, "aa")] });
    ingest("done", {
      escalation: {
        verdict: "FLOOR_WAS_TOO_HIGH", known_keys: 1,
        hits: [
          { offset: 0x100, length: 32, key_hex: "aa" },
          { offset: 0x40, length: 32, key_hex: "bb", phi_star: 900 },
        ],
      },
    });
    const { hits } = usePipelineStore.getState();
    expect(hits.map((h) => h.key_hex)).toEqual(["bb", "aa"]);
    expect(hits[0].source).toBe("escalate");
    expect(hits[1].source).toBeUndefined();
  });

  it("dedupes by place and by key like the backend merge", () => {
    const base = [hit(0x10, "aa")];
    expect(mergeEscalatedHits(base, [{ offset: 0x10, length: 32, key_hex: "cc" }])).toBe(base);
    expect(mergeEscalatedHits(base, [{ offset: 0x80, length: 32, key_hex: "aa" }])).toBe(base);
  });

  it("keeps the neighborhood the backend gives an escalated row", () => {
    const merged = mergeEscalatedHits([], [
      { offset: 0x80, length: 32, key_hex: "bb", neighborhood_start: 0x40, neighborhood_variance: [1, 2] },
    ]);
    expect(merged[0].neighborhood_start).toBe(0x40);
    expect(merged[0].neighborhood_variance).toEqual([1, 2]);
  });

  it("merges a persisted (key-less) escalated row by place only", () => {
    const base = [hit(0x10, "aa")];
    expect(mergeEscalatedHits(base, [{ offset: 0x10, length: 32 }])).toBe(base);
    const merged = mergeEscalatedHits(base, [{ offset: 0x80, length: 32 }]);
    expect(merged.map((h) => [h.offset, h.key_hex])).toEqual([[0x10, "aa"], [0x80, ""]]);
  });

  it("keeps the applied floor from the search-reduce stage_end, ignoring events without it", () => {
    ingest("stage_end", { num_regions: 2 }, "search_reduce", 1);
    expect(usePipelineStore.getState().reduceFloor).toBeNull();
    ingest("stage_end", { min_variance_effective: 1500, min_variance_source: "auto_n" }, "search_reduce", 2);
    expect(usePipelineStore.getState().reduceFloor).toEqual({ min_variance: 1500, min_variance_source: "auto_n" });
  });

  it("reads a persisted run_verdict from the task record", () => {
    usePipelineStore.getState().hydrateFromRecord({
      task_id: "t", kind: "pipeline", status: "succeeded", params: {}, stages: [], artifacts: [],
      run_summary: { run_verdict: { verdict: "FLOOR_WAS_TOO_HIGH", keys_found: 2, expected_keys: 2 } },
    } as unknown as TaskRecord);
    expect(usePipelineStore.getState().runVerdict?.keys_found).toBe(2);
  });

  it("keeps the source a brute-force wire hit carries", () => {
    ingest("stage_end", { hits: [{ offset: 1, length: 32, key_hex: "aa", source: "escalate" }] }, "brute_force");
    expect(usePipelineStore.getState().hits[0].source).toBe("escalate");
  });
});

describe("escalate stage lifecycle", () => {
  beforeEach(() => {
    usePipelineStore.getState().setLastRunRequest({ source_paths: ["/a"], oracle_id: "o" });
  });

  it("is requested for a run with an oracle file, and skipped when it never starts", () => {
    expect(usePipelineStore.getState().escalateStage).toBe("requested");
    ingest("done", {});
    expect(usePipelineStore.getState().escalateStage).toBe("skipped");
  });

  it("is started once the escalate stage begins", () => {
    ingest("stage_start", {}, "escalate", 1);
    ingest("done", {}, undefined, 2);
    expect(usePipelineStore.getState().escalateStage).toBe("started");
  });

  it("is not part of a run that opted out or uses a pcap", () => {
    usePipelineStore.getState().setLastRunRequest({ source_paths: ["/a"], oracle_id: "o", escalate: false });
    expect(usePipelineStore.getState().escalateStage).toBeNull();
    usePipelineStore.getState().setLastRunRequest({ source_paths: ["/a"], pcap_path: "/c.pcap" });
    expect(usePipelineStore.getState().escalateStage).toBeNull();
  });

  it("reads 'skipped' from a finished record whose seeded escalate stage stayed pending", () => {
    const stage = (name: string, status: string) =>
      ({ name, status, pct: 0, msg: "", started_at: null, ended_at: null });
    const record = {
      task_id: "t", kind: "pipeline", status: "succeeded", params: {}, artifacts: [],
      stages: [stage("brute_force", "succeeded"), stage("escalate", "pending")],
      created_at: 0, started_at: 0, ended_at: 1, error: null, schema_version: 1,
    } as unknown as TaskRecord;
    usePipelineStore.getState().hydrateFromRecord(record);
    expect(usePipelineStore.getState().escalateStage).toBe("skipped");
  });
});

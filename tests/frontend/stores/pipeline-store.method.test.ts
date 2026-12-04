/**
 * Pipeline store: the reduction-method selection (automatic by default,
 * positional, Scudo, Windows heap, Go heap), the request body each one posts,
 * the Go heap summary capture and the run summary's method fields.
 */
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import type { PipelineRunRequest, TaskRecord } from "@/api/pipeline";
import {
  autoPositionalOptions,
  heapMethodKeyOf,
  heapMethodOf,
  methodSelectionPatch,
  methodOutcome,
  migratePipelineState,
  pipelineMethodOf,
  reduceChangedFromDefaults,
  reductionMethodBody,
  selectRunHeapMethod,
  usePipelineStore,
} from "@/stores/pipeline-store";

const PRISTINE = usePipelineStore.getState();
const FORM = usePipelineStore.getInitialState().form;
const REDUCE = FORM.reduce;
const KEY = "memdiver-pipeline";

const GO_HEAP_EXTRA = {
  source: "search-reduce:goheap",
  method: "go_heap",
  num_regions: 3,
  num_dumps: 2,
  reference_dump: "/d/a.msl",
  funnel: { dynamic_residue: { chunks: 4, bytes: 256 } },
  totals: { regions: 3, bytes: 256, key_sizes: [32], stride: 1, windows: 120 },
  skipped: {},
  consensus: null,
  region_scope: null,
  not_judged: { chunks: 0, bytes: 0 },
  diagnostics: [],
  go_heap: {
    span_pairing: { paired_spans: 12, signature_pairs: 9, content_pairs: 2, shift_pairs: 1 },
    anchor_pairing: { label_pairs: 5, anchor_spans: 3 },
    rows: { span: 40, anchor_span: 3, anchor: 5, block: 7 },
  },
};

function ingest(type: string, extra: Record<string, unknown> = {}, stage?: string, seq = 1): void {
  usePipelineStore.getState().ingestEvent({ task_id: "t", seq, ts: seq, type, stage, extra } as never);
}

beforeEach(() => {
  usePipelineStore.setState({ ...PRISTINE, status: "running" });
});

afterEach(() => {
  usePipelineStore.setState(PRISTINE, true);
  localStorage.clear();
});

describe("method selection", () => {
  it("defaults to auto and names every method", () => {
    expect(pipelineMethodOf(FORM)).toBe("auto");
    expect(pipelineMethodOf({ ...FORM, autoMethod: false })).toBe("positional");
    expect(pipelineMethodOf({ ...FORM, scudo: { allocator: "auto" } })).toBe("scudo");
    expect(pipelineMethodOf({ ...FORM, windowsHeap: { allocator: "auto" } })).toBe("windows_heap");
    expect(pipelineMethodOf({ ...FORM, goHeap: { allocator: "auto" } })).toBe("go_heap");
    // A form persisted before ``autoMethod`` / ``goHeap`` existed is on auto.
    expect(pipelineMethodOf({ scudo: null, windowsHeap: null })).toBe("auto");
    expect(heapMethodOf({ goHeap: { allocator: "golang" } })).toBe("goHeap");
  });

  it("maps wire method names to heap method keys", () => {
    expect(heapMethodKeyOf("go_heap")).toBe("goHeap");
    expect(heapMethodKeyOf("windows_heap")).toBe("windowsHeap");
    expect(heapMethodKeyOf("scudo")).toBe("scudo");
    expect(heapMethodKeyOf("positional")).toBeNull();
    expect(heapMethodKeyOf("auto")).toBeNull();
  });

  it("selects exactly one method and clears what a heap method refuses", () => {
    const busy = { ...FORM, emit: { name: "p" }, nsweep: { n_values: [2] }, windowsHeap: { allocator: "nt_heap" as const } };
    const go = methodSelectionPatch("go_heap", busy);
    expect(go).toMatchObject({ goHeap: { allocator: "auto" }, scudo: null, windowsHeap: null, emit: null, nsweep: null });
    // Scudo writes its own plugin: the request stays, pinned to its only template.
    const scudo = methodSelectionPatch("scudo", { ...busy, emit: { name: "p", template: "proven" } });
    expect(scudo).toMatchObject({ scudo: { allocator: "auto" }, emit: { name: "p", template: "auto" }, nsweep: null });

    const auto = methodSelectionPatch("auto", { ...FORM, bruteForce: { ...FORM.bruteForce, key_sizes: [48] } });
    expect(auto).toMatchObject({ autoMethod: true, scudo: null, windowsHeap: null, goHeap: null });
    expect(auto.bruteForce?.key_sizes).toEqual([32]);
    expect(methodSelectionPatch("positional", FORM)).toMatchObject({ autoMethod: false, goHeap: null });
  });
});

describe("request body", () => {
  it("sends method auto and no reduce while reduce is at its defaults", () => {
    expect(reductionMethodBody(FORM)).toEqual({ method: "auto" });
  });

  it("sends reduce on auto once the user changed it", () => {
    const reduce = { ...REDUCE, min_variance: 2200 };
    expect(reductionMethodBody({ ...FORM, reduce })).toEqual({ method: "auto", reduce });
    // A heap policy chosen explicitly is a reduce field as well.
    expect(reduceChangedFromDefaults({ ...REDUCE, heap_policy: "mask" })).toBe(true);
    expect(reduceChangedFromDefaults({ ...REDUCE })).toBe(false);
  });

  it("sends method positional plus reduce for an explicit positional choice", () => {
    expect(reductionMethodBody({ ...FORM, autoMethod: false })).toEqual({ method: "positional", reduce: REDUCE });
  });

  it("sends only the go_heap params for the Go heap method", () => {
    expect(reductionMethodBody({ ...FORM, goHeap: { allocator: "golang" } })).toEqual({ go_heap: { allocator: "golang" } });
  });

  it("lists the options that make auto resolve to positional", () => {
    expect(autoPositionalOptions(FORM)).toEqual([]);
    expect(autoPositionalOptions({ ...FORM, emit: { name: "p" }, nsweep: { n_values: [2] },
      reduce: { ...REDUCE, alignment: 4 } })).toEqual(["plugin", "nsweep", "reduce"]);
    expect(autoPositionalOptions(FORM, { regionFilter: true })).toEqual(["region_filter"]);
  });

  it("lets a plugin request alone keep a detected Scudo cohort, as the server does", () => {
    const plugin = { ...FORM, emit: { name: "p", template: "auto" as const } };
    expect(autoPositionalOptions(plugin, { detected: "scudo" })).toEqual([]);
    expect(autoPositionalOptions(plugin, { detected: "windows_heap" })).toEqual(["plugin"]);
    expect(autoPositionalOptions(plugin, { detected: null })).toEqual(["plugin"]);
    // Another template, or a second positional-only option, still forces positional.
    expect(autoPositionalOptions({ ...plugin, emit: { name: "p", template: "anchor" } },
      { detected: "scudo" })).toEqual(["plugin"]);
    expect(autoPositionalOptions(plugin, { detected: "scudo", regionFilter: true }))
      .toEqual(["plugin", "region_filter"]);
  });
});

describe("escalate stage guess", () => {
  const body = (extra: Partial<PipelineRunRequest>): PipelineRunRequest =>
    ({ source_paths: ["/a", "/b"], oracle_id: "o", ...extra });

  it("expects an escalate stage for an auto or positional body, never for a heap method", () => {
    const { setLastRunRequest } = usePipelineStore.getState();
    setLastRunRequest(body({ method: "auto" }));
    expect(usePipelineStore.getState().escalateStage).toBe("requested");
    setLastRunRequest(body({ go_heap: { allocator: "auto" } }));
    expect(usePipelineStore.getState().escalateStage).toBeNull();
    setLastRunRequest(body({ method: "go_heap" }));
    expect(usePipelineStore.getState().escalateStage).toBeNull();
  });

  it("does not call an auto run that resolved to a heap method 'skipped'", () => {
    usePipelineStore.setState({ escalateStage: "requested" });
    ingest("done", { method_effective: "go_heap", method_source: "auto", method_reason: "Go." });
    expect(usePipelineStore.getState().escalateStage).toBeNull();
  });

  it("does not call an auto run that resolved to Scudo 'skipped'", () => {
    usePipelineStore.setState({ escalateStage: "requested" });
    ingest("done", { method_effective: "scudo", method_source: "auto", method_reason: "Scudo." });
    expect(usePipelineStore.getState().escalateStage).toBeNull();
    expect(selectRunHeapMethod(usePipelineStore.getState())).toBe("scudo");
  });

  it("still reports a skipped escalation when auto resolved to positional", () => {
    usePipelineStore.setState({ escalateStage: "requested" });
    ingest("done", { method_effective: "positional", method_source: "auto", method_reason: "Not Go." });
    expect(usePipelineStore.getState().escalateStage).toBe("skipped");
  });
});

describe("Go heap summary", () => {
  it("captures the search-reduce:goheap stage_end like the Windows one", () => {
    ingest("stage_end", GO_HEAP_EXTRA, "search_reduce");
    const state = usePipelineStore.getState();
    const summary = state.heapSummary;
    expect(summary && "go_heap" in summary ? summary.go_heap?.span_pairing?.paired_spans : null).toBe(12);
    expect(state.heapSummaryMethod).toBe("go_heap");
    expect(summary?.source).toBe("search-reduce:goheap");
    expect(selectRunHeapMethod(state)).toBe("goHeap");
  });
});

describe("method outcome", () => {
  it("reads method_effective / source / reason from the live done event", () => {
    ingest("done", { method_effective: "windows_heap", method_source: "auto", method_reason: "Windows." });
    const state = usePipelineStore.getState();
    expect(state.methodOutcome).toEqual({
      method_effective: "windows_heap", method_source: "auto", method_reason: "Windows.",
      // An older server's event: no structured reason.
      method_reason_code: null, method_reason_params: null,
    });
    expect(selectRunHeapMethod(state)).toBe("windowsHeap");
  });

  it("reads the same fields from a reloaded task's run_summary", () => {
    usePipelineStore.getState().hydrateFromRecord({
      task_id: "t", kind: "pipeline", status: "succeeded", params: {}, stages: [], artifacts: [],
      run_summary: { method_effective: "positional", method_source: "explicit", method_reason: "requested" },
    } as unknown as TaskRecord);
    const state = usePipelineStore.getState();
    expect(state.methodOutcome?.method_effective).toBe("positional");
    expect(state.methodOutcome?.method_source).toBe("explicit");
    expect(selectRunHeapMethod(state)).toBeNull();
  });

  it("stays null for a summary from an older server", () => {
    ingest("done", {});
    expect(usePipelineStore.getState().methodOutcome).toBeNull();
  });

  it("lets the run's own method win over an auto form", () => {
    usePipelineStore.setState({ form: { ...FORM, scudo: { allocator: "auto" } } });
    expect(selectRunHeapMethod(usePipelineStore.getState())).toBe("scudo");
    ingest("done", { method_effective: "positional", method_source: "explicit" });
    expect(selectRunHeapMethod(usePipelineStore.getState())).toBeNull();
  });
});

describe("method announced at submit", () => {
  const GO_AUTO = {
    method_effective: "go_heap", method_source: "auto", method_reason: "Go.",
    method_reason_code: "method.go_heap", method_reason_params: { go_version: "go1.22.2" },
  };
  const record = (extra: Partial<TaskRecord>): TaskRecord => ({
    task_id: "t", kind: "pipeline", status: "running", params: {}, stages: [], artifacts: [],
    ...extra,
  } as unknown as TaskRecord);

  it("reads the method fields of a submit response", () => {
    expect(methodOutcome({ task_id: "t", status: "pending", ...GO_AUTO } as never)).toEqual(GO_AUTO);
    expect(methodOutcome({ task_id: "t", status: "pending" } as never)).toBeNull();
  });

  it("knows an auto run's heap method from setTaskId, before any event", () => {
    usePipelineStore.getState().setTaskId("t", methodOutcome({ ...GO_AUTO }));
    const state = usePipelineStore.getState();
    expect(state.status).toBe("pending");
    expect(state.methodOutcome).toEqual(GO_AUTO);
    expect(selectRunHeapMethod(state)).toBe("goHeap");
  });

  it("leaves the method unknown for an older server's response", () => {
    usePipelineStore.setState({ methodOutcome: { method_effective: "scudo" } });
    usePipelineStore.getState().setTaskId("t", null);
    expect(usePipelineStore.getState().methodOutcome).toBeNull();
  });

  it("reads a running task's method from its record params on reload", () => {
    usePipelineStore.getState().hydrateFromRecord(record({ params: { source_paths: ["/a"], ...GO_AUTO } }));
    expect(usePipelineStore.getState().methodOutcome).toEqual(GO_AUTO);
  });

  it("lets a finished run's summary win over its params", () => {
    usePipelineStore.getState().hydrateFromRecord(record({
      status: "succeeded", params: { ...GO_AUTO },
      run_summary: { method_effective: "positional", method_source: "explicit", method_reason: "requested" },
    }));
    expect(usePipelineStore.getState().methodOutcome?.method_effective).toBe("positional");
  });

  it("keeps the current method for a record without method params", () => {
    usePipelineStore.setState({ methodOutcome: GO_AUTO });
    usePipelineStore.getState().hydrateFromRecord(record({ params: { source_paths: ["/a"] } }));
    expect(usePipelineStore.getState().methodOutcome).toEqual(GO_AUTO);
  });
});

describe("persisted forms", () => {
  /** A form persisted before ``autoMethod`` / ``goHeap`` existed. */
  function seed(form: Record<string, unknown>, version: number): void {
    localStorage.setItem(KEY, JSON.stringify({ version, state: { stage: "thresholds", taskId: null, lastSeq: 0, form } }));
  }

  it("puts a current-version blob without the new fields on auto, keeping its settings", async () => {
    const old = { ...FORM, sourcePaths: ["/d/a.msl"], reduce: { ...REDUCE, alignment: 4 } } as Record<string, unknown>;
    delete old.autoMethod;
    delete old.goHeap;
    seed(old, 4);
    await usePipelineStore.persist.rehydrate();
    const { form } = usePipelineStore.getState();
    expect(form.autoMethod).toBe(true);
    expect(form.goHeap).toBeNull();
    expect(form.reduce.alignment).toBe(4);
    expect(pipelineMethodOf(form)).toBe("auto");
  });

  it("keeps a persisted heap method selected", async () => {
    const old = { ...FORM, windowsHeap: { allocator: "nt_heap" } } as Record<string, unknown>;
    delete old.autoMethod;
    seed(old, 4);
    await usePipelineStore.persist.rehydrate();
    expect(pipelineMethodOf(usePipelineStore.getState().form)).toBe("windows_heap");
  });

  it("backfills the new fields through migrate on an older blob", () => {
    const out = migratePipelineState({ form: { sourcePaths: ["/a"] } }, 3);
    expect(out.form.autoMethod).toBe(true);
    expect(out.form.goHeap).toBeNull();
  });
});

import { afterEach, describe, it, expect, beforeEach, vi } from "vitest";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
// See ErrorBoundary.test.tsx: needed so `tsc -b` sees jest-dom's augmentation.
import "@testing-library/jest-dom/vitest";
import "@/i18n";

import * as clientApi from "@/api/client";
import * as pipelineApi from "@/api/pipeline";
import { useAppStore } from "@/stores/app-store";
import { useHexStore } from "@/stores/hex-store";
import { usePipelineStore, type HitRecord } from "@/stores/pipeline-store";

import { HitsList, PipelineRunDashboard, RunDiagnostics } from "@/components/pipeline/run/PipelineRunDashboard";

/**
 * Unit-level mirror of the Playwright assertion in
 * `tests/e2e/specs/pcap-upload-run.spec.ts`: a key confirmed against a real
 * capture must say so in the DOM. Catches a broken wire-up without a backend.
 */

const PCAP_HIT: HitRecord = {
  offset: 585148,
  size: 32,
  region_index: 0,
  key_hex: "34733aa526c1213555d78f7ca9da1b9c0e03b7d7ef203441ea5913a51521a43e",
  neighborhood_start: 585100,
  neighborhood_variance: [],
  verified: true,
  confirmedBy: "pcap",
};

function seedHits(hits: HitRecord[]): void {
  usePipelineStore.setState({ hits, form: { ...usePipelineStore.getState().form } });
}

describe("HitsList", () => {
  beforeEach(() => {
    seedHits([]);
  });

  it("renders nothing when the run produced no hits", () => {
    const { container } = render(<HitsList />);
    expect(container).toBeEmptyDOMElement();
  });

  it("shows the pcap provenance on a capture-confirmed hit", () => {
    seedHits([PCAP_HIT]);
    render(<HitsList />);

    const row = screen.getByTestId("pipeline-hit-row");
    expect(row).toHaveAttribute("data-hit-offset", String(PCAP_HIT.offset));
    expect(row).toHaveTextContent("0x0008edbc");

    const badge = within(screen.getByTestId("pipeline-hit-row")).getByTestId("verification-badge");
    expect(badge).toHaveAttribute("data-confirmed-by", "pcap");
    expect(badge).toHaveTextContent("Verified via pcap capture");
  });

  it("shows the oracle provenance on a script-confirmed hit", () => {
    seedHits([{ ...PCAP_HIT, confirmedBy: "oracle" }]);
    render(<HitsList />);

    const badge = within(screen.getByTestId("pipeline-hit-row")).getByTestId("verification-badge");
    expect(badge).toHaveAttribute("data-confirmed-by", "oracle");
    expect(badge).toHaveTextContent("Verified via oracle script");
  });

  it("falls back to the neutral badge when the hit carries no provenance", () => {
    seedHits([{ ...PCAP_HIT, verified: undefined, confirmedBy: null }]);
    render(<HitsList />);

    const badge = within(screen.getByTestId("pipeline-hit-row")).getByTestId("verification-badge");
    expect(badge).toHaveAttribute("data-confirmed-by", "");
    expect(badge).not.toHaveTextContent("Verified via");
  });

  it("shows image PIDs and masks selected bytes even if a preview misclassifies them", async () => {
    const previous = usePipelineStore.getState();
    const previousFolder = useAppStore.getState().captureFolder;
    const hit = { ...PCAP_HIT, size: 2 };
    const preview = vi.spyOn(pipelineApi, "getHuntSignaturePreview").mockResolvedValue({
      start: hit.offset - 1,
      cells: ["ab", "de", "ad", "cd"].map((reference) => ({ type: "anchor", reference, variance: 0 })),
      blocked: [], anchors: 4, threshold: 2000, num_dumps: 2,
    });
    const location = vi.spyOn(pipelineApi, "getHuntReferenceLocation").mockResolvedValue(null);
    useAppStore.setState({ captureFolder: {
      path: "/fixtures", kind: "memory-images", last_view: "hunt",
      captures: [{ path: "/fixtures/image.lime", size: 1, selected: true, excluded: false, check: "ready", pid: 2211 }],
    } });
    usePipelineStore.setState({ taskId: "test", status: "succeeded", hits: [hit], selectedHit: 0 });
    try {
      render(<HitsList />);
      expect(screen.getByRole("table", { name: "Images in this hunt" })).toHaveTextContent("2211");
      expect(await screen.findByText("ab •• •• cd")).toBeVisible();
      expect(screen.queryByText(/de ad/)).not.toBeInTheDocument();
    } finally {
      useAppStore.setState({ captureFolder: previousFolder });
      usePipelineStore.setState(previous);
      preview.mockRestore();
      location.mockRestore();
    }
  });

  it("copies the recorded Scudo source and packed coordinates directly from a hit", async () => {
    const previous = usePipelineStore.getState();
    const path = "/recorded/run.msl";
    const record = vi.spyOn(pipelineApi, "getPipelineRun").mockResolvedValue({
      task_id: "scudo-run", kind: "pipeline", status: "succeeded", stages: [], artifacts: [],
      created_at: 0, started_at: 0, ended_at: 1, error: null, schema_version: 1,
      params: { scudo: { allocator: "auto" }, source_paths: [path] },
    });
    const stat = vi.spyOn(clientApi, "getPathInfo").mockResolvedValue({
      exists: true, is_file: true, file_size: 1024, mtime_ns: "123",
    } as Awaited<ReturnType<typeof clientApi.getPathInfo>>);
    const writeText = vi.fn().mockResolvedValue(undefined);
    vi.stubGlobal("navigator", { ...navigator, clipboard: { writeText } });
    usePipelineStore.setState({ taskId: "scudo-run", hits: [PCAP_HIT],
      form: { ...previous.form, scudo: { allocator: "auto" }, sourcePaths: ["/other.msl"] } });
    try {
      render(<HitsList />);
      fireEvent.click(screen.getByRole("button", { name: "Copy finding reference" }));
      await waitFor(() => expect(writeText).toHaveBeenCalledOnce());
      expect(JSON.parse(writeText.mock.calls[0][0])).toMatchObject({
        path, view: "vas", offset: PCAP_HIT.offset, length: PCAP_HIT.size,
        hunt: { id: "scudo-run", kind: "scudo", offset: PCAP_HIT.offset },
      });
    } finally {
      vi.unstubAllGlobals();
      usePipelineStore.setState(previous);
      record.mockRestore();
      stat.mockRestore();
    }
  });

  it("renders one row per hit", () => {
    seedHits([PCAP_HIT, { ...PCAP_HIT, offset: 663776 }]);
    render(<HitsList />);
    expect(screen.getAllByTestId("pipeline-hit-row")).toHaveLength(2);
  });
});

/**
 * The zero-hit silence bug: the brute-force stage tests offsets on an
 * absolute stride grid, so at stride=8 a secret at offset 585148 (585148 % 8
 * === 4) is never tested. `HitsList` renders nothing on that run, so without
 * `RunDiagnostics` the results screen says absolutely nothing and a missed
 * key is indistinguishable from an absent one.
 */

const PARTIAL_COVERAGE_MESSAGE =
  "No candidate was confirmed. The search tested 110,326 of 701,084 possible " +
  "32-byte windows (15.7%): stride=8 only tests offsets that are multiples of " +
  "8, so a secret that is not 8-aligned cannot be found at this setting. " +
  "Re-run with a smaller stride (e.g. --stride 4 or 1) to widen coverage.";

const PARTIAL_COVERAGE = {
  tested: 110326,
  possible: 701084,
  stride: 8,
  fraction: 0.1573,
};

describe("RunDiagnostics", () => {
  beforeEach(() => {
    usePipelineStore.setState({ hits: [], coverage: null, warnings: [] });
  });

  it("renders nothing before the brute-force stage reports coverage", () => {
    const { container } = render(<RunDiagnostics />);
    expect(container).toBeEmptyDOMElement();
  });

  it("breaks the silence on a zero-hit run", () => {
    usePipelineStore.setState({
      hits: [],
      coverage: PARTIAL_COVERAGE,
      warnings: [
        {
          code: "brute_force.partial_coverage",
          message: PARTIAL_COVERAGE_MESSAGE,
          severity: "warning",
          details: { stride: 8 },
        },
      ],
    });
    render(<RunDiagnostics />);

    const coverage = screen.getByTestId("pipeline-coverage");
    expect(coverage).toHaveAttribute(
      "data-coverage-fraction",
      String(PARTIAL_COVERAGE.fraction),
    );
    expect(coverage).toHaveTextContent("110,326");
    expect(coverage).toHaveTextContent("701,084");
    expect(coverage).toHaveTextContent("15.7%");
    expect(coverage).toHaveTextContent("stride 8");

    const warning = screen.getByTestId("pipeline-warning");
    expect(warning).toHaveAttribute(
      "data-warning-code",
      "brute_force.partial_coverage",
    );
    // The backend sentence is rendered verbatim, remediation hint included.
    expect(warning).toHaveTextContent(PARTIAL_COVERAGE_MESSAGE);
    expect(warning).toHaveAttribute("role", "status");
  });

  it("still reports coverage when the run DID find a key", () => {
    // "1 hit" out of a 16%-covered space is a lower bound, not a total.
    usePipelineStore.setState({
      hits: [PCAP_HIT],
      coverage: PARTIAL_COVERAGE,
      warnings: [],
    });
    render(<RunDiagnostics />);

    expect(screen.getByTestId("pipeline-coverage")).toHaveTextContent("15.7%");
    expect(screen.queryByTestId("pipeline-warning")).toBeNull();
  });

  it("calls out an exhaustive search", () => {
    usePipelineStore.setState({
      hits: [],
      coverage: { tested: 701084, possible: 701084, stride: 1, fraction: 1 },
      warnings: [],
    });
    render(<RunDiagnostics />);
    expect(screen.getByTestId("pipeline-coverage")).toHaveTextContent(
      "The search was exhaustive",
    );
  });

  it("renders one block per warning", () => {
    usePipelineStore.setState({
      coverage: PARTIAL_COVERAGE,
      warnings: [
        { code: "brute_force.partial_coverage", message: "a" },
        { code: "brute_force.other", message: "b" },
      ],
    });
    render(<RunDiagnostics />);
    expect(screen.getAllByTestId("pipeline-warning")).toHaveLength(2);
  });
});

/**
 * Check that the dashboard displays the live rate and estimated time remaining.
 *
 * Seed the progress state with known values to check the rendering.
 */
describe("PipelineRunDashboard throughput row", () => {
  beforeEach(() => {
    usePipelineStore.setState({
      status: "running",
      activeStage: "brute_force",
      activeStagePct: 0.12,
      activeStageMsg: "tried=84000/701084 hits=0",
      hits: [],
      coverage: null,
      warnings: [],
      throughput: null,
    });
  });

  it("renders the rate and the ETA once a rate exists", () => {
    usePipelineStore.setState({
      throughput: {
        perSec: 256,
        etaSeconds: 2736.6,
        lastTs: 101,
        lastTried: 512,
      },
    });
    render(<PipelineRunDashboard />);

    const row = screen.getByTestId("pipeline-throughput");
    expect(row).toHaveTextContent("256 candidates/sec");
    expect(row).toHaveTextContent("45m 36s remaining");
  });

  it("says it is still estimating while the ETA is unknown", () => {
    usePipelineStore.setState({
      throughput: { perSec: 40, etaSeconds: null, lastTs: 101, lastTried: 512 },
    });
    render(<PipelineRunDashboard />);
    expect(screen.getByTestId("pipeline-throughput")).toHaveTextContent(
      "estimating time remaining",
    );
  });

  it("renders nothing before the first rate is known", () => {
    render(<PipelineRunDashboard />);
    expect(screen.queryByTestId("pipeline-throughput")).toBeNull();
  });

  it("stays hidden on a seeded-but-rateless first sample", () => {
    usePipelineStore.setState({
      throughput: { perSec: 0, etaSeconds: null, lastTs: 100, lastTried: 256 },
    });
    render(<PipelineRunDashboard />);
    expect(screen.queryByTestId("pipeline-throughput")).toBeNull();
  });
});

describe("Android Scudo run", () => {
  const PRISTINE = usePipelineStore.getState();
  const HEX_PRISTINE = useHexStore.getState();
  const REFERENCE = "/dumps/run-1.msl";
  const HIT: HitRecord = { ...PCAP_HIT, offset: 4096, size: 40, neighborhood_variance: [] };

  function seedScudoRun(diagnostics: { code: string; message: string; severity: string }[]): void {
    usePipelineStore.setState({
      form: { ...PRISTINE.form, sourcePaths: [REFERENCE, "/dumps/run-2.msl"], scudo: { allocator: "auto" } },
      hits: [HIT],
      heapSummaryMethod: "scudo",
      heapSummary: {
        source: "search-reduce:scudo",
        num_regions: 1,
        num_dumps: 2,
        reference_dump: REFERENCE,
        funnel: { signature_unique: { chunks: 1, bytes: 40 } },
        totals: { regions: 1, bytes: 40, key_sizes: [40], stride: 1, windows: 1 },
        not_judged: { chunks: 0, bytes: 0 },
        diagnostics,
      },
    });
  }

  beforeEach(() => {
    usePipelineStore.setState(PRISTINE, true);
  });

  afterEach(() => {
    usePipelineStore.setState(PRISTINE, true);
    useHexStore.setState(HEX_PRISTINE, true);
  });

  it("shows the verdict table instead of the positional funnel", () => {
    seedScudoRun([]);
    render(<PipelineRunDashboard />);
    expect(screen.getByTestId("pipeline-scudo-funnel")).toBeInTheDocument();
    expect(screen.queryByText("Reduction funnel")).toBeNull();
  });

  it("keeps the positional funnel on a positional run", () => {
    render(<PipelineRunDashboard />);
    expect(screen.queryByTestId("pipeline-scudo-funnel")).toBeNull();
    expect(screen.getByText("Reduction funnel")).toBeInTheDocument();
  });

  it("separates warnings from notes and prints the backend sentence", () => {
    seedScudoRun([
      { code: "scudo.scope_fallback", message: "no VAS map named the heap", severity: "warning" },
      { code: "scudo.not_judged", message: "3 chunks were never compared", severity: "info" },
    ]);
    render(<RunDiagnostics />);

    const [warning, note] = screen.getAllByTestId("pipeline-scudo-diagnostic");
    expect(warning).toHaveAttribute("data-severity", "warning");
    expect(warning).toHaveTextContent("Scudo scan warning");
    expect(warning).toHaveTextContent("no VAS map named the heap");
    expect(note).toHaveAttribute("data-severity", "info");
    expect(note).toHaveTextContent("Scudo scan note");
    expect(note).toHaveTextContent("3 chunks were never compared");
  });

  it("opens a hit in the reference dump's flat view", async () => {
    seedScudoRun([]);
    render(<HitsList />);

    fireEvent.click(screen.getByRole("button", { name: "Open in hex" }));

    await waitFor(() => expect(useHexStore.getState().dumpPath).toBe(REFERENCE));
    expect(useHexStore.getState().format).toBe("msl");
    expect(useHexStore.getState().requestedView).toBe("vas");
  });

  it("replaces another open dump, where the offset would mean nothing", async () => {
    useHexStore.getState().setDumpPath("/dumps/other.msl", 0, "msl");
    seedScudoRun([]);
    render(<HitsList />);

    fireEvent.click(screen.getByRole("button", { name: "Open in hex" }));

    await waitFor(() => expect(useHexStore.getState().dumpPath).toBe(REFERENCE));
  });

  it("leaves a positional run's open dump alone", async () => {
    useHexStore.getState().setDumpPath("/dumps/other.msl", 0, "msl");
    usePipelineStore.setState({
      form: { ...PRISTINE.form, sourcePaths: [REFERENCE] },
      hits: [HIT],
    });
    render(<HitsList />);

    fireEvent.click(screen.getByRole("button", { name: "Open in hex" }));

    await waitFor(() =>
      expect(screen.getByRole("button", { name: "Open in hex" })).toBeEnabled(),
    );
    expect(useHexStore.getState().dumpPath).toBe("/dumps/other.msl");
    expect(useHexStore.getState().requestedView).toBeNull();
  });
});

describe("Windows heap run", () => {
  const PRISTINE = usePipelineStore.getState();
  const HEX_PRISTINE = useHexStore.getState();
  const REFERENCE = "/dumps/proc-1.msl";
  const HIT: HitRecord = { ...PCAP_HIT, offset: 8192, size: 32, neighborhood_variance: [] };

  function seedWindowsHeapRun(diagnostics: { code: string; message: string; severity: string }[]): void {
    usePipelineStore.setState({
      form: { ...PRISTINE.form, sourcePaths: [REFERENCE, "/dumps/proc-2.msl"], windowsHeap: { allocator: "auto" } },
      hits: [HIT],
      heapSummaryMethod: "windows_heap",
      heapSummary: {
        source: "search-reduce:winheap",
        method: "windows_heap",
        num_regions: 1,
        num_dumps: 2,
        reference_dump: REFERENCE,
        funnel: { signature_unique: { chunks: 1, bytes: 32 } },
        totals: { regions: 1, bytes: 32, key_sizes: [32], stride: 1, windows: 1 },
        not_judged: { chunks: 0, bytes: 0 },
        opaque: { areas: 1, bytes: 4096, by_reason: { lfh_encoded: { areas: 1, bytes: 4096 } } },
        diagnostics,
      },
    });
  }

  beforeEach(() => {
    usePipelineStore.setState(PRISTINE, true);
  });

  afterEach(() => {
    usePipelineStore.setState(PRISTINE, true);
    useHexStore.setState(HEX_PRISTINE, true);
  });

  it("shows the block verdicts and the undecoded bytes instead of the positional funnel", () => {
    seedWindowsHeapRun([]);
    render(<PipelineRunDashboard />);
    expect(screen.getByTestId("pipeline-windows-heap-funnel")).toBeInTheDocument();
    expect(screen.getByTestId("pipeline-heap-opaque")).toHaveTextContent("Not judged (undecoded heap areas)");
    expect(screen.queryByText("Reduction funnel")).toBeNull();
  });

  it("titles its diagnostics as Windows heap scan warnings and notes", () => {
    seedWindowsHeapRun([
      { code: "winheap.opaque", message: "1 heap area could not be decoded", severity: "warning" },
      { code: "winheap.not_judged", message: "1 block was never compared", severity: "info" },
    ]);
    render(<RunDiagnostics />);

    const [warning, note] = screen.getAllByTestId("pipeline-windows-heap-diagnostic");
    expect(warning).toHaveAttribute("data-diagnostic-code", "winheap.opaque");
    expect(warning).toHaveTextContent("Windows heap scan warning");
    expect(warning).toHaveTextContent("1 heap area could not be decoded");
    expect(note).toHaveTextContent("Windows heap scan note");
    expect(screen.queryByTestId("pipeline-scudo-diagnostic")).toBeNull();
  });

  it("opens a hit in the reference dump's flat view", async () => {
    seedWindowsHeapRun([]);
    render(<HitsList />);

    fireEvent.click(screen.getByRole("button", { name: "Open in hex" }));

    await waitFor(() => expect(useHexStore.getState().dumpPath).toBe(REFERENCE));
    expect(useHexStore.getState().requestedView).toBe("vas");
  });

  it("copies a finding reference marked as a Windows heap hunt", async () => {
    const path = "/recorded/proc-1.msl";
    const record = vi.spyOn(pipelineApi, "getPipelineRun").mockResolvedValue({
      task_id: "winheap-run", kind: "pipeline", status: "succeeded", stages: [], artifacts: [],
      created_at: 0, started_at: 0, ended_at: 1, error: null, schema_version: 1,
      params: { windows_heap: { allocator: "auto" }, source_paths: [path] },
    });
    const stat = vi.spyOn(clientApi, "getPathInfo").mockResolvedValue({
      exists: true, is_file: true, file_size: 1024, mtime_ns: "123",
    } as Awaited<ReturnType<typeof clientApi.getPathInfo>>);
    const writeText = vi.fn().mockResolvedValue(undefined);
    vi.stubGlobal("navigator", { ...navigator, clipboard: { writeText } });
    seedWindowsHeapRun([]);
    usePipelineStore.setState({ taskId: "winheap-run" });
    try {
      render(<HitsList />);
      fireEvent.click(screen.getByRole("button", { name: "Copy finding reference" }));
      await waitFor(() => expect(writeText).toHaveBeenCalledOnce());
      expect(JSON.parse(writeText.mock.calls[0][0])).toMatchObject({
        path, view: "vas", offset: HIT.offset,
        hunt: { id: "winheap-run", kind: "windows_heap", offset: HIT.offset },
      });
    } finally {
      vi.unstubAllGlobals();
      record.mockRestore();
      stat.mockRestore();
    }
  });
});

describe("Go heap run chosen automatically", () => {
  const PRISTINE = usePipelineStore.getState();
  const REFERENCE = "/dumps/go-1.msl";
  const HIT: HitRecord = { ...PCAP_HIT, offset: 4096, size: 32, neighborhood_variance: [] };
  const GO_EXTRA = {
    source: "search-reduce:goheap",
    method: "go_heap",
    num_regions: 1,
    num_dumps: 2,
    reference_dump: REFERENCE,
    funnel: { dynamic_residue: { chunks: 2, bytes: 64 } },
    totals: { regions: 1, bytes: 64, key_sizes: [32], stride: 1, windows: 33 },
    skipped: {},
    consensus: null,
    region_scope: null,
    not_judged: { chunks: 0, bytes: 0 },
    diagnostics: [{ code: "goheap.untyped", message: "3 slots carried no type", severity: "info" }],
    go_heap: {
      span_pairing: { paired_spans: 12, signature_pairs: 9, content_pairs: 2, shift_pairs: 1 },
      anchor_pairing: { label_pairs: 5, anchor_spans: 3 },
      rows: { span: 40, anchor_span: 3, anchor: 5, block: 7 },
    },
  };

  /** An ``auto`` form: only the run's own events say it was a Go heap run. */
  function seedAutoRun(): void {
    usePipelineStore.setState({
      form: { ...PRISTINE.form, sourcePaths: [REFERENCE, "/dumps/go-2.msl"] },
      hits: [HIT], status: "running", lastSeq: 0,
    });
    usePipelineStore.getState().ingestEvent(
      { task_id: "t", seq: 1, ts: 1, type: "stage_end", stage: "search_reduce", extra: GO_EXTRA } as never);
  }

  beforeEach(() => {
    usePipelineStore.setState(PRISTINE, true);
  });

  afterEach(() => {
    usePipelineStore.setState(PRISTINE, true);
  });

  it("shows the slot verdicts and the pairing counts instead of the positional funnel", () => {
    seedAutoRun();
    render(<PipelineRunDashboard />);
    const funnel = screen.getByTestId("pipeline-go-heap-funnel");
    expect(funnel).toHaveTextContent("Go heap slot verdicts");
    expect(funnel).toHaveTextContent("slots");
    expect(screen.getByTestId("pipeline-go-heap-pairing")).toHaveTextContent(
      "12 spans paired across processes (9 by signature, 2 by content, 1 by shift), 5 slots paired by anchor label");
    expect(screen.queryByText("Reduction funnel")).toBeNull();
  });

  it("titles its diagnostics as Go heap scan notes", () => {
    seedAutoRun();
    render(<RunDiagnostics />);
    expect(screen.getByTestId("pipeline-go-heap-diagnostic")).toHaveTextContent("Go heap scan note");
  });

  it("treats the hits as heap-method hits although the form is on auto", async () => {
    seedAutoRun();
    render(<HitsList />);
    fireEvent.click(screen.getByRole("button", { name: "Open in hex" }));
    await waitFor(() => expect(useHexStore.getState().dumpPath).toBe(REFERENCE));
    expect(useHexStore.getState().requestedView).toBe("vas");
  });

  it("shows the effective method, its source and the backend's reason from the done event", () => {
    seedAutoRun();
    usePipelineStore.getState().ingestEvent({
      task_id: "t", seq: 2, ts: 2, type: "done",
      extra: { method_effective: "go_heap", method_source: "auto", method_reason: "every dump is a Go process slice" },
    } as never);
    render(<PipelineRunDashboard />);
    const summary = screen.getByTestId("pipeline-method-summary");
    expect(summary).toHaveAttribute("data-method", "go_heap");
    expect(screen.getByTestId("pipeline-method-line")).toHaveTextContent("Method: Go heap (picked automatically)");
    expect(screen.getByTestId("pipeline-method-reason")).toHaveTextContent("every dump is a Go process slice");
  });
});

describe("method summary", () => {
  const PRISTINE = usePipelineStore.getState();

  afterEach(() => {
    usePipelineStore.setState(PRISTINE, true);
  });

  it("shows an explicit method from a reloaded run_summary, without the 'requested' reason", () => {
    usePipelineStore.getState().hydrateFromRecord({
      task_id: "t", kind: "pipeline", status: "succeeded", stages: [], artifacts: [], params: {},
      created_at: 0, started_at: 0, ended_at: 1, error: null, schema_version: 1,
      run_summary: { method_effective: "positional", method_source: "explicit", method_reason: "requested" },
    });
    render(<PipelineRunDashboard />);
    expect(screen.getByTestId("pipeline-method-line")).toHaveTextContent("Method: Positional consensus (chosen)");
    expect(screen.queryByTestId("pipeline-method-reason")).toBeNull();
  });

  it("hides itself when the summary carried no method (older servers)", () => {
    usePipelineStore.setState({ status: "succeeded" });
    render(<PipelineRunDashboard />);
    expect(screen.queryByTestId("pipeline-method-summary")).toBeNull();
  });
});

/**
 * Results-screen rendering of the run verdict, the applied variance floor,
 * "no additional key" escalation verdicts, escalated hits, and the oracle
 * self-test refusal.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, render, screen, waitFor } from "@testing-library/react";
// See ErrorBoundary.test.tsx: needed so `tsc -b` sees jest-dom's augmentation.
import "@testing-library/jest-dom/vitest";
// Real i18n bundle on purpose: these tests assert the rendered ENGLISH strings.
import "@/i18n";

import { usePipelineStore } from "@/stores/pipeline-store";

const { getRunFloorMock, previewMock } = vi.hoisted(() => ({ getRunFloorMock: vi.fn(), previewMock: vi.fn() }));

vi.mock("@/api/pipeline", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/api/pipeline")>()),
  getRunFloor: getRunFloorMock,
  getHuntSignaturePreview: previewMock,
}));

import { EmitRefusalNotice } from "@/components/pipeline/run/EmitRefusalNotice";
import { EscalationVerdict } from "@/components/pipeline/run/EscalationVerdict";
import { OracleRefusalNotice } from "@/components/pipeline/run/OracleRefusalNotice";
import { HitsList, RunDiagnostics } from "@/components/pipeline/run/PipelineRunDashboard";
import { RunVerdictSummary } from "@/components/pipeline/run/RunVerdictSummary";

const PRISTINE = usePipelineStore.getState();

function done(extra: Record<string, unknown>): void {
  act(() => {
    usePipelineStore.getState().ingestEvent({ task_id: "t1", seq: 1, ts: 0, type: "done", extra } as never);
  });
}

beforeEach(() => {
  getRunFloorMock.mockReset();
  getRunFloorMock.mockResolvedValue(null);
});

afterEach(() => {
  act(() => usePipelineStore.setState(PRISTINE, true));
});

describe("RunVerdictSummary", () => {
  it("renders nothing before a verdict or floor exists", () => {
    const { container } = render(<RunVerdictSummary />);
    expect(container).toBeEmptyDOMElement();
  });

  it("shows '{found} of at least {expected} keys found' (found may exceed the minimum)", () => {
    render(<RunVerdictSummary />);
    done({
      run_verdict: {
        verdict: "RECOVERED", verdict_label: "Recovered", verdict_source: "escalate",
        verdict_reason: "brute force verified 1 hit(s) at the run's floor; escalation found 2 more key(s)",
        exit_code: 0, expected_keys: 2, keys_found: 3,
      },
    });
    expect(screen.getByTestId("pipeline-run-verdict-label")).toHaveTextContent("Recovered");
    expect(screen.getByTestId("pipeline-run-verdict-keys")).toHaveTextContent("3 of at least 2 keys found");
    expect(screen.getByText("from escalation")).toBeInTheDocument();
  });

  it("counts keys without an expectation, and names a missing verdict", () => {
    render(<RunVerdictSummary />);
    done({ run_verdict: { verdict: null, verdict_reason: "no verified hit", keys_found: 1, expected_keys: null } });
    expect(screen.getByTestId("pipeline-run-verdict-keys")).toHaveTextContent("1 key found");
    expect(screen.getByTestId("pipeline-run-verdict-label")).toHaveTextContent("No verdict");
  });

  it("warns 'Only {found} of at least {expected} keys found' on a shortfall, keeping the verdict", () => {
    render(<RunVerdictSummary />);
    done({
      run_verdict: {
        verdict: "RECOVERED", verdict_source: "brute_force", exit_code: 0,
        expected_keys: 5, keys_found: 3, keys_short: true,
        warnings: [{ code: "pipeline.keys_short", keys_found: 3, expected_keys: 5,
          message: "only 3 of at least 5 expected keys were found" }],
      },
    });
    expect(screen.getByTestId("pipeline-run-verdict-label")).toHaveTextContent("Recovered");
    const [warning] = screen.getAllByTestId("pipeline-run-verdict-warning");
    expect(warning).toHaveAttribute("data-code", "pipeline.keys_short");
    expect(warning).toHaveTextContent("Only 3 of at least 5 keys found");
  });

  it("warns when escalation added implausibly many keys", () => {
    render(<RunVerdictSummary />);
    done({
      run_verdict: {
        verdict: "FLOOR_WAS_TOO_HIGH", verdict_source: "escalate", exit_code: 0,
        expected_keys: null, keys_found: 98, keys_short: null,
        warnings: [{ code: "pipeline.escalation_many_keys", escalated_keys: 98, limit: 8,
          message: "escalation added 98 keys \u2014 check that the oracle rejects wrong keys" }],
      },
    });
    expect(screen.getByTestId("pipeline-run-verdict-warning"))
      .toHaveTextContent("Escalation added 98 keys — check that the oracle rejects wrong keys");
  });

  it("shows no warning line when the run has none", () => {
    render(<RunVerdictSummary />);
    done({ run_verdict: { verdict: "RECOVERED", keys_found: 1, warnings: [] } });
    expect(screen.getByTestId("pipeline-run-verdict-keys")).toBeInTheDocument();
    expect(screen.queryByTestId("pipeline-run-verdict-warning")).toBeNull();
  });

  it("falls back to the server message for an unknown warning code", () => {
    render(<RunVerdictSummary />);
    done({ run_verdict: { verdict: "RECOVERED", keys_found: 1,
      warnings: [{ code: "pipeline.future", message: "something new" }] } });
    expect(screen.getByTestId("pipeline-run-verdict-warning")).toHaveTextContent("something new");
  });

  it("words an emit-stage warning by its code (shown only here, not in the emit outcome)", () => {
    render(<RunVerdictSummary />);
    done({ run_verdict: { verdict: "RECOVERED", keys_found: 1,
      warnings: [{ code: "pipeline.emit.self_test_unproven", message: "server text" }] } });
    const warning = screen.getByTestId("pipeline-run-verdict-warning");
    expect(warning).toHaveTextContent("The plugin's own self-test did not prove it on every capture.");
    expect(warning).not.toHaveTextContent("server text");
  });

  it("localizes the consensus private-memory warning with its dropped share", () => {
    render(<RunVerdictSummary />);
    done({ run_verdict: { verdict: null, keys_found: 0,
      warnings: [{ code: "alignment.private_memory_not_comparable", severity: "warning",
        message: "server text", details: { dropped_fraction: 0.4545 } }] } });
    const warning = screen.getByTestId("pipeline-run-verdict-warning");
    expect(warning).toHaveAttribute("data-code", "alignment.private_memory_not_comparable");
    expect(warning).toHaveTextContent("45.5% of captured bytes were dropped");
    expect(warning).not.toHaveTextContent("server text");
  });

  it.each([
    ["explicit_positional", {}, "choose Automatic, which picks a heap method"],
    ["positional_options", { options: ["nsweep", "region_filter"] },
      "because of these options: nsweep, region_filter. Heap methods don't support them"],
    ["no_heap_method", { reason: "not every dump is a Windows .msl" },
      "No heap method fits these dumps (not every dump is a Windows .msl)"],
  ])("renders the %s remedy for how the run chose its method", (code, params, expected) => {
    render(<RunVerdictSummary />);
    done({ run_verdict: { verdict: null, keys_found: 0,
      warnings: [{ code: "alignment.private_memory_not_comparable", severity: "warning",
        message: "server text", details: { dropped_fraction: 0.4545, remedy: "SERVER REMEDY",
          remedy_code: code, remedy_params: params } }] } });
    const warning = screen.getByTestId("pipeline-run-verdict-warning");
    expect(warning).toHaveTextContent("45.5% of captured bytes were dropped");
    expect(warning).toHaveTextContent(expected);
    expect(warning).not.toHaveTextContent("SERVER REMEDY");
  });

  it("falls back to the server message when the private-memory share is missing", () => {
    render(<RunVerdictSummary />);
    done({ run_verdict: { verdict: null, keys_found: 0,
      warnings: [{ code: "alignment.private_memory_not_comparable", message: "server text" }] } });
    expect(screen.getByTestId("pipeline-run-verdict-warning")).toHaveTextContent("server text");
  });

  it("ships the run-warning strings in the en bundle", async () => {
    const en = (await import("@/i18n/locales/en/pipeline.json")).default;
    const warnings: Record<string, string> = en.run.verdict.warnings;
    expect(warnings.keysShort).toContain("{{found}}");
    expect(warnings.keysShort).toContain("{{expected}}");
    expect(warnings.manyKeys_one).toContain("{{count}}");
    expect(warnings.manyKeys_other).toContain("{{count}}");
  });

  it("shows the floor brute force used from the escalation summary", () => {
    render(<RunVerdictSummary />);
    done({ escalation: { verdict: "ABSENT", brute_force_floor: 1500, brute_force_floor_source: "auto_n" } });
    expect(screen.getByTestId("pipeline-run-floor"))
      .toHaveTextContent("Variance floor used: 1500 (auto, from the dump count)");
    expect(getRunFloorMock).not.toHaveBeenCalled();
  });

  it("reads the floor from the candidates artifact when escalation did not run", async () => {
    getRunFloorMock.mockResolvedValue({ min_variance: 2200, min_variance_source: "explicit" });
    act(() => usePipelineStore.setState({
      taskId: "t1", status: "succeeded",
      artifacts: [{ name: "candidates", relpath: "search_reduce/candidates.json",
        media_type: "application/json", size: 1, sha256: null, registered_at: 0 }],
    }));
    render(<RunVerdictSummary />);
    await waitFor(() => expect(screen.getByTestId("pipeline-run-floor"))
      .toHaveTextContent("Variance floor used: 2200 (explicit)"));
    expect(getRunFloorMock).toHaveBeenCalledWith("t1");
  });

  it("prefers the floor the search-reduce stage_end carried over the artifact", () => {
    act(() => usePipelineStore.setState({
      taskId: "t1", status: "succeeded",
      artifacts: [{ name: "candidates", relpath: "search_reduce/candidates.json",
        media_type: "application/json", size: 1, sha256: null, registered_at: 0 }],
    }));
    act(() => {
      usePipelineStore.getState().ingestEvent({ task_id: "t1", seq: 1, ts: 0, type: "stage_end", stage: "search_reduce",
        extra: { num_regions: 3, min_variance_effective: 1800, min_variance_source: "auto_n" } } as never);
    });
    act(() => usePipelineStore.setState({ status: "succeeded" }));
    render(<RunVerdictSummary />);
    expect(screen.getByTestId("pipeline-run-floor"))
      .toHaveTextContent("Variance floor used: 1800 (auto, from the dump count)");
    expect(getRunFloorMock).not.toHaveBeenCalled();
  });
});

describe("EscalationVerdict", () => {
  it("names the floor used in FLOOR_WAS_TOO_HIGH, not a 'default floor'", () => {
    render(<EscalationVerdict />);
    done({ escalation: { verdict: "FLOOR_WAS_TOO_HIGH", brute_force_floor: 20000, brute_force_floor_source: "explicit" } });
    expect(screen.getByTestId("pipeline-escalation-hint")).toHaveTextContent(
      "only below the floor used (20000 (explicit)), so brute force at that floor would have missed it",
    );
    expect(screen.getByTestId("pipeline-escalation-hint")).not.toHaveTextContent(/default/);
  });

  it.each(["ABSENT", "INCONCLUSIVE"])("reads %s after known keys as 'no additional key'", (verdict) => {
    render(<EscalationVerdict />);
    done({ escalation: { verdict, known_keys: 2 } });
    expect(screen.getByTestId("pipeline-escalation-label")).toHaveTextContent("No additional key");
    expect(screen.getByTestId("pipeline-escalation-hint"))
      .toHaveTextContent("Brute force had already verified 2 keys; the floor-free sweep found no additional key.");
  });

  it("keeps ABSENT as 'no key' when brute force found nothing", () => {
    render(<EscalationVerdict />);
    done({ escalation: { verdict: "ABSENT", known_keys: 0 } });
    expect(screen.getByTestId("pipeline-escalation-label")).toHaveTextContent("Absent");
  });

  it("shows 'skipped' for a seeded escalate stage that never started", () => {
    act(() => usePipelineStore.getState().setLastRunRequest({ source_paths: ["/a"], oracle_id: "o" }));
    render(<EscalationVerdict />);
    done({});
    expect(screen.getByTestId("pipeline-escalation-skipped")).toHaveTextContent(/Skipped: brute force already verified enough keys/);
  });
});

describe("HitsList", () => {
  it("marks a key only escalation verified as found by escalation", () => {
    act(() => usePipelineStore.setState({ hits: [] }));
    render(<HitsList />);
    done({ escalation: { verdict: "FLOOR_WAS_TOO_HIGH", hits: [{ offset: 64, length: 32, key_hex: "ab" }] } });
    expect(screen.getByTestId("pipeline-hit-escalated")).toHaveTextContent("found by escalation");
  });

  it("previews the signature of an escalation-only key (the backend reads the merged hit set)", async () => {
    previewMock.mockReset();
    previewMock.mockReturnValue(new Promise(() => {}));
    act(() => usePipelineStore.setState({ taskId: "t1", hits: [] }));
    render(<HitsList />);
    done({ escalation: { verdict: "FLOOR_WAS_TOO_HIGH", hits: [{ offset: 64, length: 32, key_hex: "ab" }] } });
    expect(usePipelineStore.getState().status).toBe("succeeded");
    await waitFor(() => expect(previewMock).toHaveBeenCalled());
    expect(previewMock.mock.calls[0].slice(0, 3)).toEqual(["t1", 64, 32]);
  });
});

describe("oracle refusal", () => {
  const health = { negatives_ok: false, positive_ok: null, deterministic: true, healthy: false, detail: "3/3 decoys accepted" };

  it("explains a refused oracle from summary.oracle_self_test", () => {
    render(<OracleRefusalNotice />);
    done({
      oracle_self_test: { verdict: "INCONCLUSIVE", inconclusive_reason: "oracle",
        code: "brute_force.oracle_unhealthy", message: "...", oracle_health: health },
    });
    const notice = screen.getByTestId("pipeline-oracle-refusal");
    expect(notice).toHaveTextContent("Oracle refused: no keys were searched");
    expect(notice).toHaveTextContent("No keys and no plugin were produced.");
    expect(notice).toHaveTextContent("It accepted random decoys");
    expect(notice).not.toHaveTextContent("different answers");
    expect(notice).toHaveTextContent("Detail: 3/3 decoys accepted");
    expect(notice).toHaveTextContent(/Fix the oracle/);
  });

  it("explains a determinism failure from the brute-force warning, once", () => {
    act(() => usePipelineStore.setState({
      warnings: [{ code: "brute_force.oracle_unhealthy", message: "backend sentence", severity: "warning",
        details: { oracle_health: { ...health, negatives_ok: true, deterministic: false } } }],
    }));
    render(<><OracleRefusalNotice /><RunDiagnostics /></>);
    expect(screen.getByTestId("pipeline-oracle-refusal")).toHaveTextContent("different answers for the same candidate");
    // The generic warning row does not repeat it in raw English.
    expect(screen.queryByText("backend sentence")).not.toBeInTheDocument();
  });

  it("localizes the emit refusal for an unusable oracle", () => {
    render(<><EmitRefusalNotice /><OracleRefusalNotice /></>);
    done({ emit: { template: "anchor", refusal: { code: "pipeline.emit.oracle_unhealthy", message: "No plugin was emitted: x" } } });
    expect(screen.getByTestId("pipeline-emit-refusal")).toHaveTextContent("No plugin was written: the oracle failed its self-test");
    expect(screen.getByTestId("pipeline-oracle-refusal")).toBeInTheDocument();
  });
});

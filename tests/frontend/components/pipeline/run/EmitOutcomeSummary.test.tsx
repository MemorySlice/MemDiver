import { afterEach, describe, expect, it } from "vitest";
import { render, screen, within } from "@testing-library/react";
// See ErrorBoundary.test.tsx: needed so `tsc -b` sees jest-dom's augmentation.
import "@testing-library/jest-dom/vitest";
import "@/i18n";

import type { EmitSummary } from "@/api/pipeline";
import { EmitOutcomeSummary } from "@/components/pipeline/run/EmitOutcomeSummary";
import { runSummaryPatch, usePipelineStore } from "@/stores/pipeline-store";

const FALLBACK_SUMMARY: EmitSummary = {
  template: "anchor", template_requested: "auto", plugin_path: "/a/plugin.py",
  fallback: {
    code: "pipeline.emit.anchor_fallback", severity: "warning",
    cause: "pipeline.emit.proven_single_capture", cause_detail: null, message: "backend sentence",
  },
  keys: [
    { index: 0, dump_path: "/runs/a/dump0.msl", proof: "brute_force", detail: "verified", key_id: "0123456789abcdef" },
    { index: 1, dump_path: "/runs/b/dump1.msl", proof: "derived_state", detail: "hkdf", key_id: "fedcba9876543210" },
    { index: 2, dump_path: "/runs/c/dump2.msl", proof: "none", detail: "no anchor", key_id: null },
  ],
};

function show(outcome: EmitSummary | null) {
  usePipelineStore.setState({ emitOutcome: outcome });
  return render(<EmitOutcomeSummary />);
}

describe("runSummaryPatch emit outcome", () => {
  it("passes summary.emit through unchanged when it has a fallback or keys", () => {
    expect(runSummaryPatch({ emit: FALLBACK_SUMMARY }).emitOutcome).toBe(FALLBACK_SUMMARY);
    const keysOnly: EmitSummary = { template: "proven", keys: FALLBACK_SUMMARY.keys };
    expect(runSummaryPatch({ emit: keysOnly }).emitOutcome).toBe(keysOnly);
  });

  it("keeps no outcome for a missing emit or a refusal / warnings-only record", () => {
    expect(runSummaryPatch({}).emitOutcome).toBeUndefined();
    expect(runSummaryPatch({ emit: null }).emitOutcome).toBeUndefined();
    expect(runSummaryPatch({ emit: { template: "proven", keys: [],
      refusal: { code: "pipeline.emit.proven_single_capture" },
      warnings: [{ code: "pipeline.emit.proven_single_capture" }] } }).emitOutcome).toBeUndefined();
  });
});

describe("EmitOutcomeSummary", () => {
  const PRISTINE = usePipelineStore.getState();
  afterEach(() => usePipelineStore.setState(PRISTINE, true));

  it("self-hides without an outcome", () => {
    show(null);
    expect(screen.queryByTestId("pipeline-emit-outcome")).toBeNull();
  });

  it("words the template, the fallback and its cause from their codes", () => {
    show(FALLBACK_SUMMARY);
    expect(screen.getByTestId("pipeline-emit-template")).toHaveTextContent("Template: anchor (requested automatic)");
    const fallback = screen.getByTestId("pipeline-emit-fallback");
    expect(fallback).toHaveTextContent("The anchor plugin (no oracle inside) was written instead of a proven one.");
    expect(fallback).not.toHaveTextContent("backend sentence");
    expect(screen.getByTestId("pipeline-emit-fallback-cause"))
      .toHaveTextContent("Fewer than two captures had a key of their own.");
  });

  it("lists each capture's key with its proof kind and a short key id", () => {
    show(FALLBACK_SUMMARY);
    const rows = within(screen.getByTestId("pipeline-emit-keys")).getAllByTestId("pipeline-emit-key");
    expect(rows.map((r) => r.dataset.proof)).toEqual(["brute_force", "derived_state", "none"]);
    expect(rows[0]).toHaveTextContent("dump0.msl");
    expect(rows[0]).toHaveTextContent("Verified by the run's brute force");
    expect(rows[0]).toHaveTextContent("01234567");
    expect(rows[0]).not.toHaveTextContent("0123456789abcdef");
    expect(rows[1]).toHaveTextContent("Proven from this capture's memory alone (derived state)");
    expect(rows[2]).toHaveTextContent("No key found");
  });

  it("falls back to the backend message for an unknown fallback or cause code", () => {
    show({
      template: "anchor",
      fallback: { code: "pipeline.emit.from_the_future", cause: "pipeline.emit.new_cause", message: "newer server text" },
    });
    expect(screen.getByTestId("pipeline-emit-fallback")).toHaveTextContent("newer server text");
    expect(screen.getByTestId("pipeline-emit-fallback-cause")).toHaveTextContent("Cause: pipeline.emit.new_cause");
  });

  it("does not repeat the emit warnings (the run verdict lists them)", () => {
    show({ ...FALLBACK_SUMMARY, warnings: [{ code: "pipeline.emit.anchor_fallback", message: "w" }] });
    expect(screen.getByTestId("pipeline-emit-outcome")).toBeInTheDocument();
    expect(screen.queryByTestId("pipeline-emit-warnings")).toBeNull();
  });

  it("shows the file name of a dump path, Windows separators included", () => {
    show({ ...FALLBACK_SUMMARY, keys: [
      { index: 0, dump_path: "C:\\dumps\\win.dmp", proof: "brute_force", key_id: null }] });
    expect(screen.getByTestId("pipeline-emit-key")).toHaveTextContent("win.dmp");
  });

  it("is filled by a live done event's summary", () => {
    usePipelineStore.setState(runSummaryPatch({ emit: FALLBACK_SUMMARY }));
    render(<EmitOutcomeSummary />);
    expect(screen.getByTestId("pipeline-emit-outcome")).toHaveAttribute("data-template", "anchor");
  });
});

const SCUDO_SUMMARY: EmitSummary = {
  template: "scudo_block", plugin_path: "/out/emit_plugin/memdiver_plugin.py",
  sites: [
    { signature: "scudo:c16:o0:s960", proof_mappings: ["[anon:scudo:primary]"], mask_static_bytes: 12,
      keys: [{ label: "c16:o0:s960#0x2c0", offset: 0x2c0, length: 32, chains: ["aes"] }] },
    { signature: "scudo:c26:o0:s12736", proof_mappings: [], mask_static_bytes: 0,
      keys: [{ label: "c26:o0:s12736#0xf50", offset: 0xf50, length: 32, chains: [] }] },
  ],
  test: { dumps: 2, tested: 1, candidates: 9, both: 3, pcap_only: 1, memory_only: 4, unverified: 1,
    pcap_proven: 4, memory_recall: 0.75, held_out_recall: 0.5 },
  test_dumps: [
    { dump: "run-1.msl", role: "reference", tested: true, oracle: "run-1.pcap", pairing: "same stem",
      candidates: 5, both: 3, pcap_only: 1, memory_only: 0, unverified: 1 },
    { dump: "run-2.msl", role: "held_out", tested: false, oracle: null, pairing: "none found",
      candidates: 4, both: 0, pcap_only: 0, memory_only: 4, unverified: 0 },
  ],
  vol_command: 'vol -p "$(memdiver vol3 plugin-dir);/out/emit_plugin" -f <dump.msl> memdiver_plugin.MemdiverPlugin',
};

describe("EmitOutcomeSummary Scudo plugin", () => {
  const PRISTINE = usePipelineStore.getState();
  afterEach(() => usePipelineStore.setState(PRISTINE, true));

  it("keeps an outcome for a Scudo record with sites or a test and no keys", () => {
    expect(runSummaryPatch({ emit: SCUDO_SUMMARY }).emitOutcome).toBe(SCUDO_SUMMARY);
    const testOnly: EmitSummary = { template: "scudo_block", test: SCUDO_SUMMARY.test };
    expect(runSummaryPatch({ emit: testOnly }).emitOutcome).toBe(testOnly);
  });

  it("lists each block kind with its key offset and memory proof", () => {
    show(SCUDO_SUMMARY);
    expect(screen.getByTestId("pipeline-emit-template")).toHaveTextContent("Template: Scudo block");
    const rows = screen.getAllByTestId("pipeline-emit-scudo-site");
    expect(rows.map((row) => row.getAttribute("data-label")))
      .toEqual(["c16:o0:s960#0x2c0", "c26:o0:s12736#0xf50"]);
    expect(within(rows[0]).getByText("0x2c0")).toBeInTheDocument();
    expect(rows[0]).toHaveTextContent("32 bytes");
    expect(rows[0]).toHaveTextContent("aes");
    expect(rows[1]).toHaveTextContent("none (candidates only)");
  });

  it("counts the test per dump and flags a key only the oracle proved", () => {
    show(SCUDO_SUMMARY);
    expect(screen.getByTestId("pipeline-emit-scudo-totals")).toHaveTextContent(
      "3 key(s) proven from memory and by the oracle, 1 by the oracle only, 4 from memory only, 1 unverified (1/2 dumps tested)");
    expect(screen.getByTestId("pipeline-emit-scudo-recall")).toHaveTextContent("Held-out recall: 50 %");
    const [reference, heldOut] = screen.getAllByTestId("pipeline-emit-scudo-dump");
    expect(reference).toHaveAttribute("data-role", "reference");
    expect(reference).toHaveTextContent("run-1.pcap");
    expect(heldOut).toHaveAttribute("data-tested", "false");
    expect(heldOut).toHaveTextContent("held out");
    expect(heldOut).toHaveTextContent("untested");
    expect(screen.getByTestId("pipeline-emit-scudo-vol")).toHaveTextContent("memdiver vol3 plugin-dir");
  });

  it("shows no Scudo part on a positional outcome", () => {
    show(FALLBACK_SUMMARY);
    expect(screen.queryByTestId("pipeline-emit-scudo")).toBeNull();
  });
});

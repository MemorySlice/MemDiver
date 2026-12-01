import { afterEach, describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
// See ErrorBoundary.test.tsx: needed so `tsc -b` sees jest-dom's augmentation.
import "@testing-library/jest-dom/vitest";
import i18n from "@/i18n";

import { MethodSummary } from "@/components/pipeline/run/MethodSummary";
import { methodReasonText } from "@/components/pipeline/run/method-reason-text";
import { usePipelineStore } from "@/stores/pipeline-store";
import type { MethodOutcome } from "@/api/pipeline";

const t = i18n.getFixedT("en", "pipeline");

function renderOutcome(outcome: MethodOutcome) {
  usePipelineStore.setState({ methodOutcome: outcome });
  render(<MethodSummary />);
  return screen.getByTestId("pipeline-method-reason");
}

describe("MethodSummary reason", () => {
  const PRISTINE = usePipelineStore.getState();
  afterEach(() => usePipelineStore.setState(PRISTINE, true));

  it("words the reason from its code and params, not the backend sentence", () => {
    const reason = renderOutcome({
      method_effective: "go_heap", method_source: "auto",
      method_reason: "backend English", method_reason_code: "method.go_heap",
      method_reason_params: { go_version: "go1.22.2" },
    });
    expect(reason).toHaveTextContent(
      "Every dump is a Go process slice (go1.22.2, runtime metadata read). Go heaps of separate " +
      "processes are not at the same addresses, so slots are paired by span.");
    expect(reason).not.toHaveTextContent("backend English");
    expect(reason).toHaveAttribute("data-reason-code", "method.go_heap");
  });

  it("falls back to method_reason for an unknown code", () => {
    const reason = renderOutcome({
      method_effective: "positional", method_source: "auto",
      method_reason: "a newer server's reason", method_reason_code: "method.from_the_future",
      method_reason_params: {},
    });
    expect(reason).toHaveTextContent("a newer server's reason");
  });

  it("falls back to method_reason when an older server sent no code", () => {
    expect(renderOutcome({
      method_effective: "scudo", method_source: "auto", method_reason: "older server",
    })).toHaveTextContent("older server");
  });
});

describe("methodReasonText", () => {
  it("joins list params and keeps the code's wording", () => {
    expect(methodReasonText({
      code: "method.windows_mixed_cohort", params: { offenders: ["a.msl", "b.bin"] }, fallback: "x",
    }, t)).toBe("Not every dump is a Windows .msl with a parsed segment or NT heap: a.msl, b.bin.");
    expect(methodReasonText({
      code: "method.windows_heap", params: { heap_kinds: ["nt_heap", "segment_heap"] }, fallback: "x",
    }, t)).toContain("a parsed nt_heap + segment_heap heap");
    expect(methodReasonText({
      code: "method.positional_options", params: { options: ["plugin", "nsweep"] }, fallback: "x",
    }, t)).toBe("These options only work with positional consensus: plugin, nsweep.");
  });

  it("names an undetected allocator", () => {
    expect(methodReasonText({
      code: "method.scudo_not_detected", params: { dump: "r.msl", detected: null }, fallback: "x",
    }, t)).toBe("r.msl names a Scudo primary mapping, but its heap was detected as an unknown allocator, not Scudo.");
  });

  it("falls back when a param the sentence needs is missing", () => {
    expect(methodReasonText({ code: "method.encrypted", params: { dump: "r.msl" }, fallback: "English" }, t))
      .toBe("English");
    expect(methodReasonText({ code: null, params: null, fallback: null }, t)).toBeNull();
  });
});

import { afterEach, describe, expect, it } from "vitest";
import { act, render, screen } from "@testing-library/react";
// See ErrorBoundary.test.tsx: needed so `tsc -b` sees jest-dom's augmentation.
import "@testing-library/jest-dom/vitest";
// Real i18n bundle on purpose: these tests assert the rendered ENGLISH strings.
import "@/i18n";

import { EmitRefusalNotice } from "@/components/pipeline/run/EmitRefusalNotice";
import { EscalationVerdict } from "@/components/pipeline/run/EscalationVerdict";
import { usePipelineStore } from "@/stores/pipeline-store";

const PRISTINE = usePipelineStore.getState();

function done(extra: Record<string, unknown>): void {
  act(() => {
    usePipelineStore.getState().ingestEvent({
      task_id: "t1",
      seq: 1,
      ts: 0,
      type: "done",
      extra,
    } as never);
  });
}

afterEach(() => {
  act(() => usePipelineStore.setState(PRISTINE, true));
});

describe("EscalationVerdict", () => {
  it("renders nothing when the run did not escalate", () => {
    const { container } = render(<EscalationVerdict />);
    expect(container).toBeEmptyDOMElement();
  });

  it.each([
    ["RECOVERED", "Recovered", /at or above the floor used/],
    ["FLOOR_WAS_TOO_HIGH", "Floor too high", /would have missed it/],
    ["ABSENT", "Absent", /does not prove the key is not in memory/],
    ["INCONCLUSIVE", "Inconclusive", /could not decide/],
  ])("renders %s as '%s' with its explanation", (verdict, label, hint) => {
    render(<EscalationVerdict />);
    done({ escalation: { verdict, hit_tier: null, assumptions: [] } });
    expect(screen.getByTestId("pipeline-escalation-label")).toHaveTextContent(label);
    expect(screen.getByTestId("pipeline-escalation-label")).toHaveAttribute(
      "title",
      expect.stringMatching(hint),
    );
    expect(screen.getByTestId("pipeline-escalation-hint")).toHaveTextContent(hint);
    expect(screen.getByTestId("pipeline-escalation")).toHaveAttribute("data-verdict", verdict);
  });

  it("shows the reason and assumptions of a negative verdict", () => {
    render(<EscalationVerdict />);
    done({
      escalation: {
        verdict: "INCONCLUSIVE",
        inconclusive_reason: "coverage",
        assumptions: ["stride 1"],
      },
    });
    expect(screen.getByText(/search coverage was too low/)).toBeInTheDocument();
    expect(screen.getByText("stride 1")).toBeInTheDocument();
  });

  it("falls back to the raw name for an unknown verdict", () => {
    render(<EscalationVerdict />);
    done({ escalation: { verdict: "SOMETHING_NEW" } });
    expect(screen.getByTestId("pipeline-escalation-label")).toHaveTextContent("SOMETHING_NEW");
  });
});

describe("EmitRefusalNotice", () => {
  it("renders nothing without a refusal", () => {
    const { container } = render(<EmitRefusalNotice />);
    expect(container).toBeEmptyDOMElement();
  });

  it("renders the proven_needs_format_oracle refusal as a readable message", () => {
    render(<EmitRefusalNotice />);
    done({
      emit: {
        template: "proven",
        plugin_path: null,
        refusal: { code: "pipeline.emit.proven_needs_format_oracle", message: "raw english" },
      },
    });
    const notice = screen.getByTestId("pipeline-emit-refusal");
    expect(notice).toHaveTextContent(/needs a built-in format oracle/);
    expect(notice).not.toHaveTextContent("pipeline.emit.proven_needs_format_oracle");
  });

  it("shows an unknown refusal code with the backend message", () => {
    render(<EmitRefusalNotice />);
    done({ emit: { refusal: { code: "pipeline.emit.new_thing", message: "because" } } });
    expect(screen.getByTestId("pipeline-emit-refusal")).toHaveTextContent(
      "pipeline.emit.new_thing",
    );
  });
});

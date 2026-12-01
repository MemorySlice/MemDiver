import { describe, expect, it } from "vitest";
import { render, screen, within } from "@testing-library/react";
// See ErrorBoundary.test.tsx: needed so `tsc -b` sees jest-dom's augmentation.
import "@testing-library/jest-dom/vitest";
import "@/i18n";

import { CodedWarningList } from "@/components/common/CodedWarningList";

function show(warnings: { code: string; message?: string }[]) {
  render(<CodedWarningList warnings={warnings} namespace="pipeline"
    keyPrefix="run.emitOutcome.warnings.codes." testId="coded" />);
  return within(screen.getByTestId("coded")).getAllByRole("listitem");
}

describe("CodedWarningList", () => {
  it("words a known code, else the backend message, else the bare code", () => {
    const items = show([
      { code: "pipeline.emit.self_test_unproven", message: "server text" },
      { code: "pipeline.emit.unknown_warning", message: "raw warning text" },
      { code: "pipeline.emit.bare" },
    ]);
    expect(items[0]).toHaveTextContent("The plugin's own self-test did not prove it on every capture.");
    expect(items[1]).toHaveTextContent("raw warning text");
    expect(items[2]).toHaveTextContent("pipeline.emit.bare");
  });

  it("keeps the code and the backend message on each item, duplicates included", () => {
    const items = show([{ code: "x", message: "m" }, { code: "x", message: "m" }]);
    expect(items).toHaveLength(2);
    expect(items[0]).toHaveAttribute("data-code", "x");
    expect(items[0]).toHaveAttribute("title", "m");
  });
});

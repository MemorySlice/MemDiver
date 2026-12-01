import { afterEach, describe, it, expect } from "vitest";
import { render, screen } from "@testing-library/react";
// See ErrorBoundary.test.tsx: needed so `tsc -b` sees jest-dom's augmentation.
import "@testing-library/jest-dom/vitest";
import "@/i18n";

import type { AlignedWindowAlignment } from "@/api/aligned-window";
import {
  CLASSIFICATION_BASIS_MIXED,
  PRIVATE_MEMORY_NOT_COMPARABLE,
  genericWarningDiagnostics,
  privateMemoryDroppedPercent,
  type Diagnostic,
} from "@/api/diagnostics";
import { DiagnosticWarnings } from "@/components/analysis/DiagnosticWarnings";
import { HexAlignmentChip } from "@/components/hex/HexAlignmentChip";
import { useMultiHexStore } from "@/stores/multi-hex-store";

const BACKEND_PRIVATE_MESSAGE = "BACKEND ENGLISH: private memory dropped";

function privateMemory(droppedFraction: unknown): Diagnostic {
  return {
    code: PRIVATE_MEMORY_NOT_COMPARABLE,
    message: BACKEND_PRIVATE_MESSAGE,
    severity: "warning",
    details: {
      dropped_bytes: 4237,
      captured_bytes: 10000,
      dropped_fraction: droppedFraction,
      n_dumps: 2,
      alignment: "virtual_address",
      dropped_bytes_per_dump: [2000, 2237],
      heap_fully_dropped_dumps: [1],
      remedy: "use a known-key route (anchor or keylog) for keys stored on the heap",
    },
  };
}

const MIXED: Diagnostic = {
  code: CLASSIFICATION_BASIS_MIXED,
  message: "BACKEND ENGLISH: mixed",
  severity: "warning",
  details: { named_dumps: [0], stored_type_dumps: [1], total_dumps: 2 },
};

const EXPECTED_PRIVATE_TEXT =
  "Heap and private memory from separate processes is not at the same addresses, so it " +
  "can't be compared: 42.4% of captured bytes were dropped. Keys stored on the heap will " +
  "not be found by the differential search. Use a known-key (anchor/keylog) route instead.";

describe("privateMemoryDroppedPercent", () => {
  it.each([
    [0.4237, "42.4"],
    [0.05, "5.0"],
    [1, "100.0"],
    [0, "0.0"],
  ])("formats %s as %s", (fraction, expected) => {
    expect(privateMemoryDroppedPercent(privateMemory(fraction))).toBe(expected);
  });

  it.each([[undefined], ["0.4"], [Number.NaN]])("is undefined for %s", (fraction) => {
    expect(privateMemoryDroppedPercent(privateMemory(fraction))).toBeUndefined();
  });
});

describe("genericWarningDiagnostics", () => {
  const info: Diagnostic = { code: "module_relative_unkeyed", message: "i", severity: "info" };

  it("keeps warnings, drops info and codes with a dedicated banner", () => {
    const pm = privateMemory(0.5);
    expect(genericWarningDiagnostics([MIXED, info, pm])).toEqual([pm]);
    expect(genericWarningDiagnostics(undefined)).toEqual([]);
  });
});

describe("DiagnosticWarnings", () => {
  it("renders the localized private-memory sentence with a one-decimal percentage", () => {
    render(<DiagnosticWarnings diagnostics={[privateMemory(0.4237)]} scope="consensus" />);
    const banner = screen.getByTestId("diagnostic-warnings");
    expect(banner).toHaveAttribute("data-scope", "consensus");
    expect(banner).toHaveAttribute("role", "alert");
    const line = screen.getByTestId("diagnostic-warning");
    expect(line).toHaveAttribute("data-code", PRIVATE_MEMORY_NOT_COMPARABLE);
    expect(line).toHaveTextContent(EXPECTED_PRIVATE_TEXT);
    expect(banner).not.toHaveTextContent(BACKEND_PRIVATE_MESSAGE);
  });

  it("words the consensus remedy (heap_method) itself, not the server's remedy text", () => {
    const d = privateMemory(0.4237);
    d.details = { ...d.details, remedy: "SERVER REMEDY", remedy_code: "heap_method", remedy_params: {} };
    render(<DiagnosticWarnings diagnostics={[d]} scope="consensus" />);
    const line = screen.getByTestId("diagnostic-warning");
    expect(line).toHaveTextContent("42.4% of captured bytes were dropped");
    expect(line).toHaveTextContent("run the pipeline with the Windows heap reduction method");
    expect(line).not.toHaveTextContent("SERVER REMEDY");
  });

  it("shows the server's remedy text for a remedy code it does not know", () => {
    const d = privateMemory(0.4237);
    d.details = { ...d.details, remedy: "Future server remedy.", remedy_code: "future_code" };
    render(<DiagnosticWarnings diagnostics={[d]} scope="consensus" />);
    expect(screen.getByTestId("diagnostic-warning")).toHaveTextContent(
      "differential search. Future server remedy.");
  });

  it("falls back to the backend message when dropped_fraction is unusable", () => {
    render(<DiagnosticWarnings diagnostics={[privateMemory(undefined)]} scope="consensus" />);
    expect(screen.getByTestId("diagnostic-warning")).toHaveTextContent(BACKEND_PRIVATE_MESSAGE);
  });

  it("falls back to the backend message for an unknown warning code", () => {
    render(
      <DiagnosticWarnings
        diagnostics={[{ code: "future.unknown_warning", message: "Server says so.", severity: "warning" }]}
        scope="candidates"
      />,
    );
    const line = screen.getByTestId("diagnostic-warning");
    expect(line).toHaveAttribute("data-code", "future.unknown_warning");
    expect(line).toHaveTextContent("Server says so.");
  });

  it("falls back to the message when the code names an i18n branch, not a leaf", () => {
    render(
      <DiagnosticWarnings
        diagnostics={[{ code: "alignment", message: "Branch, not a sentence.", severity: "warning" }]}
        scope="consensus"
      />,
    );
    expect(screen.getByTestId("diagnostic-warning")).toHaveTextContent("Branch, not a sentence.");
  });

  it("does not duplicate the mixed-basis banner and ignores info diagnostics", () => {
    render(
      <DiagnosticWarnings
        diagnostics={[MIXED, { code: "x", message: "info only", severity: "info" }]}
        scope="consensus"
      />,
    );
    expect(screen.queryByTestId("diagnostic-warnings")).not.toBeInTheDocument();
  });

  it.each([["empty", []], ["missing", undefined], ["null", null]])(
    "renders nothing when diagnostics are %s",
    (_label, diagnostics) => {
      render(<DiagnosticWarnings diagnostics={diagnostics} scope="consensus" />);
      expect(screen.queryByTestId("diagnostic-warnings")).not.toBeInTheDocument();
    },
  );
});

describe("HexAlignmentChip private-memory warning", () => {
  const ALIGNED: AlignedWindowAlignment = {
    method: "virtual_address",
    bytes_compared: 4096,
    bytes_discarded: 4237,
    sizes_differed: false,
    n_sources: 2,
    warnings: [],
  };

  afterEach(() => {
    useMultiHexStore.setState({ alignment: null });
  });

  it("renders the localized warning from alignment.diagnostics, not the raw warning", () => {
    useMultiHexStore.setState({
      alignment: {
        ...ALIGNED,
        warnings: [BACKEND_PRIVATE_MESSAGE],
        diagnostics: [privateMemory(0.4237), MIXED],
      },
    });
    render(<HexAlignmentChip paths={["/a", "/b"]} hasMsl />);
    const banner = screen.getByTestId("diagnostic-warnings");
    expect(banner).toHaveAttribute("data-scope", "aligned-window");
    expect(banner).toHaveTextContent("42.4% of captured bytes were dropped");
    // Mixed basis keeps its own single banner.
    expect(screen.getAllByTestId("classification-basis-warning")).toHaveLength(1);
    expect(screen.getAllByTestId("diagnostic-warning")).toHaveLength(1);
    expect(screen.queryByTestId("hex-alignment-warning")).not.toBeInTheDocument();
  });
});

import { describe, expect, it } from "vitest";
import { render, screen, within } from "@testing-library/react";
// See ErrorBoundary.test.tsx: needed so `tsc -b` sees jest-dom's augmentation.
import "@testing-library/jest-dom/vitest";
// Real i18n bundle on purpose: these tests assert the rendered ENGLISH strings.
import "@/i18n";

import type { ScudoReduceSummary, WindowsHeapReduceSummary } from "@/api/progress-events";
import { ScudoFunnel } from "@/components/pipeline/run/ScudoFunnel";

const SUMMARY: ScudoReduceSummary = {
  source: "search-reduce:scudo",
  num_regions: 2,
  num_dumps: 3,
  reference_dump: "/dumps/a.msl",
  funnel: {
    signature_unique: { chunks: 2, bytes: 2048 },
    dynamic_residue: { chunks: 0, bytes: 0 },
    content_shared: { chunks: 1200, bytes: 1048576 },
    missing: { chunks: 3, bytes: 96 },
  },
  totals: { regions: 2, bytes: 2048, key_sizes: [32], stride: 1, windows: 1985 },
  not_judged: { chunks: 3, bytes: 96 },
  diagnostics: [],
};

function rowFor(verdict: string): HTMLElement {
  const row = screen
    .getAllByTestId("pipeline-scudo-verdict")
    .find((el) => el.getAttribute("data-verdict") === verdict);
  if (!row) throw new Error(`no row for ${verdict}`);
  return row;
}

describe("ScudoFunnel", () => {
  it("lists every verdict in the backend's order, zeros included", () => {
    render(<ScudoFunnel summary={SUMMARY} verified={1} />);
    expect(
      screen.getAllByTestId("pipeline-scudo-verdict").map((el) => el.getAttribute("data-verdict")),
    ).toEqual(["signature_unique", "dynamic_residue", "content_shared", "missing"]);
    expect(rowFor("dynamic_residue")).toHaveTextContent("0 B");
  });

  it("tells kept, dropped and not judged apart", () => {
    render(<ScudoFunnel summary={SUMMARY} verified={1} />);
    expect(rowFor("signature_unique")).toHaveAttribute("data-outcome", "kept");
    expect(within(rowFor("signature_unique")).getByText("kept")).toBeInTheDocument();
    expect(rowFor("content_shared")).toHaveAttribute("data-outcome", "dropped");
    expect(rowFor("missing")).toHaveAttribute("data-outcome", "notJudged");
    expect(within(rowFor("missing")).getByText("not judged")).toBeInTheDocument();
  });

  it("prints readable counts and sizes", () => {
    render(<ScudoFunnel summary={SUMMARY} verified={1} />);
    expect(rowFor("content_shared")).toHaveTextContent("1,200");
    expect(rowFor("content_shared")).toHaveTextContent("1.0 MiB");
    expect(screen.getByText("Unique signature, varies")).toBeInTheDocument();
  });

  it("names how many dumps were compared", () => {
    render(<ScudoFunnel summary={SUMMARY} verified={0} />);
    expect(screen.getByText(/compared across 3 dumps/)).toBeInTheDocument();
  });

  it("sums up the search space and the verified keys", () => {
    render(<ScudoFunnel summary={SUMMARY} verified={1} />);
    expect(screen.getByTestId("pipeline-scudo-totals")).toHaveTextContent(
      "2 regions, 2.0 KiB, 1,985 candidate windows, 1 verified",
    );
  });

  it("shows a verdict this build does not know instead of hiding it", () => {
    const summary = { ...SUMMARY, funnel: { future_verdict: { chunks: 4, bytes: 8 } } };
    render(<ScudoFunnel summary={summary} verified={0} />);
    expect(rowFor("future_verdict")).toHaveTextContent("future_verdict");
    expect(rowFor("future_verdict")).toHaveAttribute("data-outcome", "dropped");
  });
});

const WINDOWS_SUMMARY: WindowsHeapReduceSummary = {
  source: "search-reduce:winheap",
  method: "windows_heap",
  num_regions: 1,
  num_dumps: 2,
  reference_dump: "/dumps/proc-1.msl",
  funnel: {
    signature_unique: { chunks: 5, bytes: 640 },
    missing: { chunks: 1, bytes: 32 },
  },
  totals: { regions: 1, bytes: 640, key_sizes: [32], stride: 1, windows: 609 },
  not_judged: { chunks: 1, bytes: 32 },
  opaque: {
    areas: 3,
    bytes: 12288,
    by_reason: { lfh_subsegment_undecoded: { areas: 2, bytes: 8192 }, unknown_backend: { areas: 1, bytes: 4096 } },
  },
  diagnostics: [],
};

describe("ScudoFunnel on a Windows heap run", () => {
  it("speaks of heap blocks and processes' dumps, under its own test id", () => {
    render(<ScudoFunnel summary={WINDOWS_SUMMARY} verified={1} />);
    expect(screen.getByTestId("pipeline-windows-heap-funnel")).toBeInTheDocument();
    expect(screen.queryByTestId("pipeline-scudo-funnel")).toBeNull();
    expect(screen.getByText("Windows heap block verdicts")).toBeInTheDocument();
    expect(screen.getByText(/Every heap block of dump 1, compared across 2 dumps/)).toBeInTheDocument();
    expect(screen.getByText("blocks")).toBeInTheDocument();
    expect(rowFor("missing")).toHaveAttribute("data-outcome", "notJudged");
  });

  it("shows the undecoded heap areas as not judged, with each reason", () => {
    render(<ScudoFunnel summary={WINDOWS_SUMMARY} verified={1} />);
    const opaque = screen.getByTestId("pipeline-heap-opaque");
    expect(opaque).toHaveAttribute("data-bytes", "12288");
    expect(within(opaque).getByText("Not judged (undecoded heap areas)")).toBeInTheDocument();
    expect(opaque).toHaveTextContent("3 heap areas (12.0 KiB) could not be decoded into blocks");
    expect(opaque).toHaveTextContent("neither kept nor ruled out");
    expect(
      screen.getAllByTestId("pipeline-heap-opaque-reason").map((el) => el.textContent),
    ).toEqual([
      "LFH subsegment with no placed blocks: 2 areas, 8.0 KiB",
      // A reason with no locale entry still renders, humanised.
      "Unknown backend: 1 area, 4.0 KiB",
    ]);
  });

  it("still reports zero undecoded bytes rather than hiding the line", () => {
    const summary = { ...WINDOWS_SUMMARY, opaque: { areas: 0, bytes: 0, by_reason: {} } };
    render(<ScudoFunnel summary={summary} verified={0} />);
    expect(screen.getByTestId("pipeline-heap-opaque")).toHaveTextContent("0 heap areas (0 B)");
  });

  it("shows no opaque section on a Scudo run", () => {
    render(<ScudoFunnel summary={SUMMARY} verified={1} />);
    expect(screen.queryByTestId("pipeline-heap-opaque")).toBeNull();
  });
});

import { fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import "@testing-library/jest-dom/vitest";
import "@/i18n";

import { ConsensusReferenceCheck } from "@/components/analysis/ConsensusReferenceCheck";
import { useConsensusStore } from "@/stores/consensus-store";

const paths = ["/capture/first.msl", "/capture/second.msl"];
const emptyPage = { build_id: "window-build", total: 0, next_after: null, rows: [] };

beforeEach(() => {
  useConsensusStore.setState({ consensusId: "window-id", propagationEnabled: true, builtFrom: paths });
});

afterEach(() => {
  vi.unstubAllGlobals();
  useConsensusStore.getState().reset();
});

/**
 * A Windows minidump cohort propagates rows, but every one is window-bounded,
 * so the list is empty for a REASON. The plain "no allocator-backed rows" line
 * read as "nothing was paired", which is not what happened.
 */
it("says the rows are window-bounded instead of showing the plain empty state", async () => {
  vi.stubGlobal("fetch", vi.fn(async () => Response.json({
    ...emptyPage,
    reason: {
      code: "consensus.reference_no_heap_bounded_rows",
      message: "server-side English",
      details: { window_rows: 1736 },
    },
  })));
  render(<ConsensusReferenceCheck />);

  fireEvent.click(screen.getByRole("button", { name: "Check reference" }));

  const reason = await screen.findByTestId("reference-empty-reason");
  expect(reason).toHaveTextContent(/All 1736 propagated rows are window-bounded/);
  expect(reason).toHaveTextContent(/Windows minidump heap rows are window-bounded/);
  expect(screen.queryByText("This consensus has no allocator-backed rows.")).not.toBeInTheDocument();
  expect(screen.queryByText("server-side English")).not.toBeInTheDocument();
});

it("keeps the plain empty state when the server gives no reason", async () => {
  vi.stubGlobal("fetch", vi.fn(async () => Response.json({ ...emptyPage, reason: null })));
  render(<ConsensusReferenceCheck />);

  fireEvent.click(screen.getByRole("button", { name: "Check reference" }));

  expect(await screen.findByText("This consensus has no allocator-backed rows.")).toBeInTheDocument();
  expect(screen.queryByTestId("reference-empty-reason")).not.toBeInTheDocument();
});

it("falls back to the plain empty state for a reason code it cannot translate", async () => {
  vi.stubGlobal("fetch", vi.fn(async () => Response.json({
    ...emptyPage, reason: { code: "consensus.some_future_reason", message: "x", details: {} },
  })));
  render(<ConsensusReferenceCheck />);

  fireEvent.click(screen.getByRole("button", { name: "Check reference" }));

  expect(await screen.findByText("This consensus has no allocator-backed rows.")).toBeInTheDocument();
});

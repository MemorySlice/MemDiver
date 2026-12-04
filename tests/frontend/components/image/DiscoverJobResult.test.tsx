import { describe, expect, it, vi } from "vitest";
import { act, render, screen, within } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import "@/i18n";

import type { DiscoverResult } from "@/api/vol3-discover";
import { DiscoverJobResult } from "@/components/image/DiscoverJobResult";
import { DiscoverSynthesisSummary } from "@/components/image/DiscoverSynthesisSummary";
import type { ImageJobState } from "@/components/image/useImageJob";
import { DISCOVERY } from "./discover-fixtures";

const DONE = {
  status: "done", pct: 1, msg: null, stage: null, elapsedS: null, totalElapsedS: null,
  cancelling: false, error: null, result: null,
} as unknown as ImageJobState<DiscoverResult>;

function show(result: DiscoverResult) {
  render(<DiscoverJobResult state={DONE} result={result} onCancel={vi.fn()} testIdPrefix="d" />);
}

describe("DiscoverJobResult", () => {
  it("names the proving chains in the verdict", () => {
    show({ ...DISCOVERY, proven_by: ["ds:aes", "ks:chacha20-poly1305+packet-residue"] });
    expect(screen.getByTestId("d-proven-by")).toHaveTextContent("Proven by ds:aes, ks:chacha20-poly1305+packet-residue.");
  });

  it("shows no proven-by, propagation or warnings for an older payload", () => {
    show(DISCOVERY);
    expect(screen.queryByTestId("d-proven-by")).toBeNull();
    expect(screen.queryByTestId("d-propagation")).toBeNull();
    expect(screen.queryByTestId("d-warnings")).toBeNull();
  });

  it("says when propagation was requested but skipped, and words the coded warning", () => {
    show({
      ...DISCOVERY,
      differential: { mode: "dumps", propagate: true, propagate_effective: false },
      warnings: [{ code: "discover.propagation_skipped", severity: "warning", message: "backend text" }],
    });
    const line = screen.getByTestId("d-propagation");
    expect(line).toHaveAttribute("data-effective", "false");
    expect(line).toHaveTextContent(/requested, but these dumps cannot propagate/);
    const item = within(screen.getByTestId("d-warnings")).getByRole("listitem");
    expect(item).toHaveTextContent(/Pointer propagation was skipped/);
    expect(item).not.toHaveTextContent("backend text");
  });

  it("reads the Windows image flags and falls back to the message for an unknown warning", () => {
    show({
      ...DISCOVERY,
      differential: { mode: "image", propagate: true, propagate_effective: true },
      warnings: [{ code: "discover.something_new", message: "a newer server's warning" }],
    });
    expect(screen.getByTestId("d-propagation")).toHaveTextContent("Pointer propagation: on.");
    expect(screen.getByTestId("d-warnings")).toHaveTextContent("a newer server's warning");
  });
});

it("shows the running phase and elapsed time, then clears the timer on completion", () => {
  vi.useFakeTimers();
  try {
    const running = { ...DONE, status: "running" as const, pct: 0.94, msg: "Verifying held-out capture" };
    const props = { onCancel: vi.fn(), testIdPrefix: "d", result: null };
    const view = render(<DiscoverJobResult {...props} state={running} />);
    act(() => vi.advanceTimersByTime(2000));
    expect(screen.getByTestId("d-progress-text")).toHaveTextContent("Verifying held-out capture");
    expect(screen.getByText("2s elapsed")).toBeVisible();
    view.rerender(<DiscoverJobResult {...props} state={DONE} />);
    expect(screen.queryByText("2s elapsed")).toBeNull();
  } finally {
    vi.useRealTimers();
  }
});

it("shows a successful export alongside failed verification", () => {
  render(<DiscoverSynthesisSummary testIdPrefix="d" synthesis={{
    status: "done", held_out: 3, plugin_path: "/tmp/plugin.py",
    result: { proven: false, held_out_proven: false },
  }} />);
  expect(screen.getByTestId("d-synthesis-path")).toHaveTextContent("Plugin written /tmp/plugin.py");
  expect(screen.getByText("Plugin verification failed")).toBeVisible();
});

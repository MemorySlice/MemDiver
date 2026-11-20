import { beforeEach, expect, it } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import "@/i18n";

import { AddressSpaceBand } from "@/components/hex/AddressSpaceBand";
import { useHexStore } from "@/stores/hex-store";

const path = "/fixture.msl";

beforeEach(() => {
  useHexStore.getState().reset();
  useHexStore.setState({
    dumpPath: path,
    viewMode: "va",
    vaSpanStart: 0x1000,
    pageStateIntervals: [
      { va: 0x1000, end: 0x1100, state: "CAPTURED", vasOffset: 0 },
      { va: 0x1600, end: 0x1700, state: "FAILED" },
    ],
    searchOffsets: [0, 1, 2],
    bookmarks: [{ offset: 1, length: 1, label: "fixture", view: "va" }],
  });
});

it("maps gap labels and shared swatches to the selected scale, and lets the user jump", () => {
  render(<AddressSpaceBand dumpPath={path} size={0x700} first={0} end={32} />);
  const gap = screen.getByText("Unmapped (collapsed)");
  const segment = screen.getByTitle(/Unmapped \(collapsed\)/);
  expect(gap.firstChild).toHaveStyle({ backgroundColor: "var(--md-border)" });
  expect(segment).toHaveStyle({ backgroundColor: "var(--md-border)" });
  expect(screen.getByRole("button", { name: "Search hits (3)" })).toHaveAttribute("aria-pressed", "true");
  fireEvent.click(screen.getByRole("button", { name: "Linear" }));
  expect(screen.getByText("Unmapped")).toBeInTheDocument();
  fireEvent.keyDown(screen.getByRole("button", { name: /jump in address space/i }), { key: "End" });
  expect(useHexStore.getState().cursorOffset).toBe(0x6ff);
});

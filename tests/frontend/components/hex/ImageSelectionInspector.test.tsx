import { render, screen } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import { afterEach, expect, it, vi } from "vitest";
import "@/i18n";

import { ImageSelectionInspector } from "@/components/hex/ImageSelectionInspector";
import { useHexStore } from "@/stores/hex-store";

const initial = useHexStore.getState();

afterEach(() => {
  useHexStore.setState(initial, true);
});

it("reports the virtual address and suppresses placeholder bytes for uncaptured pages", () => {
  const getByteAt = vi.fn(() => 0);
  useHexStore.setState({
    viewMode: "va",
    vaSpanStart: 0x1000,
    cursorOffset: 0x40,
    selection: { anchor: 0x40, active: 0x40 },
    getPageStateAt: () => "FAILED",
    getByteAt,
  });
  render(<ImageSelectionInspector />);

  expect(screen.getByText("0x1040")).toBeVisible();
  expect(screen.getByText("Page not in the image")).toBeVisible();
  expect(screen.getByText("—")).toBeVisible();
  expect(getByteAt).not.toHaveBeenCalled();
});

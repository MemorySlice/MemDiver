import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import { expect, it, vi } from "vitest";
import "@/i18n";

const transport = vi.hoisted(() => ({ request: vi.fn() }));
const navigation = vi.hoisted(() => ({ openRamMapHex: vi.fn() }));
vi.mock("@/api/client", async (original) => ({
  ...await original<typeof import("@/api/client")>(),
  ...transport,
}));
vi.mock("@/components/image/ram-map-navigation", async (original) => ({
  ...await original<typeof import("@/components/image/ram-map-navigation")>(),
  ...navigation,
}));
vi.mock("@/hooks/useTaskProgress", () => ({ useTaskProgress: () => {} }));

import { RamMap } from "@/components/image/RamMap";

it("keeps unknown coverage visible and takes the selected frame to physical hex", async () => {
  transport.request.mockImplementation(async (url: string) => {
    if (url.startsWith("/api/image/ram-map?")) {
      return { capture_id: "synthetic", profiled: true, ready: true, runs: [["0x0", "0x1000"], ["0x4000", "0x5000"]] };
    }
    if (url.startsWith("/api/image/ram-map/tiles?")) {
      return {
        spaces: [[23, "example", "observed", 1, 1, 1]], partial_spaces: 0, walk_notes: [],
        captured: Array.from({ length: 64 }, (_, i) => i === 0 || i === 4 ? 1 : 0),
        counts: [[23, 4, 1]], union: [[4, 1]],
      };
    }
    if (url.startsWith("/api/image/ram-map/page?")) {
      return { physical: "0x4000", more: false, mappings: [[23, "0x246000", "heap", "rw-", 4096]] };
    }
    throw new Error(`Unexpected request ${url}`);
  });
  render(<RamMap viewPath="/case/views/kernel.mdview" onClose={vi.fn()} />);
  const map = within(screen.getByRole("region", { name: "RAM map" }));
  expect(await map.findByRole("button", { name: "Capture coverage · 0x1000 · 0 / 1 frames" })).toBeVisible();
  fireEvent.click(await map.findByRole("button", { name: "example · 23 · 0x4000 · 1 / 1 frames" }));
  expect(await map.findByText(/PID 23 · VA 0x246000/)).toBeVisible();
  fireEvent.click(map.getByRole("button", { name: "Open physical hex" }));
  expect(navigation.openRamMapHex).toHaveBeenCalledWith("/case/views/kernel.mdview", "0x4000", 4096, undefined);
});

it("jumps to an exact byte and carries its offset through each alias", async () => {
  transport.request.mockImplementation(async (url: string) => {
    if (url.startsWith("/api/image/ram-map?")) {
      return { capture_id: "jump", profiled: true, ready: true, runs: [["0x4080", "0x5000"]] };
    }
    if (url.startsWith("/api/image/ram-map/tiles?")) {
      return { spaces: [], partial_spaces: 0, walk_notes: [], captured: Array(64).fill(0), counts: [], union: [] };
    }
    if (url.includes("/ram-map/page?") && url.includes("pfn=4")) {
      return { physical: "0x4000", more: false, mappings: [
        [23, "0x246000", "heap", "rw-", 4096],
        [25, "0xffff800000004000", "shared", "r--", 4096],
      ] };
    }
    throw new Error(`Unexpected request ${url}`);
  });
  navigation.openRamMapHex.mockClear();
  render(<RamMap viewPath="/case/views/kernel.mdview" onClose={vi.fn()} />);
  const input = await screen.findByRole("textbox", { name: "Physical address (hex)" });
  const go = screen.getByRole("button", { name: "Go to physical address" });
  fireEvent.change(input, { target: { value: "0x10000000000000000" } });
  fireEvent.click(go);
  expect(screen.getByRole("alert")).toHaveTextContent("up to 16 digits");
  fireEvent.change(input, { target: { value: " 0X4081 " } });
  fireEvent.click(go);
  expect(await screen.findByText(/PID 23 · VA 0x246081/)).toBeVisible();
  expect(screen.getByText(/PID 25 · VA 0xffff800000004081/)).toBeVisible();
  fireEvent.click(screen.getByRole("button", { name: "Open physical hex" }));
  expect(navigation.openRamMapHex).toHaveBeenLastCalledWith("/case/views/kernel.mdview", "0x4081", 1, undefined);
  const processHex = screen.getByRole("button", { name: "Open process 25 hex at 0xffff800000004081" });
  await waitFor(() => expect(processHex).toBeEnabled());
  fireEvent.click(processHex);
  expect(navigation.openRamMapHex).toHaveBeenLastCalledWith("/case/views/kernel.mdview", "0xffff800000004081", 1, 25);
  fireEvent.change(input, { target: { value: "4001" } });
  fireEvent.click(go);
  expect(screen.getByText(/Byte unavailable in this capture/)).toBeVisible();
  expect(screen.getByRole("button", { name: "Open physical hex" })).toBeDisabled();
});

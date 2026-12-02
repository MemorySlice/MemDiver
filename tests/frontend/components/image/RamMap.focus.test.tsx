import { render, screen } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import { expect, it, vi } from "vitest";
import "@/i18n";

const transport = vi.hoisted(() => ({ request: vi.fn() }));
vi.mock("@/api/client", async (original) => ({
  ...await original<typeof import("@/api/client")>(),
  ...transport,
}));
vi.mock("@/hooks/useTaskProgress", () => ({ useTaskProgress: () => {} }));

import { RamMap } from "@/components/image/RamMap";

it("opens focused on a physical address handed over from a process sub-view", async () => {
  transport.request.mockImplementation(async (url: string) => {
    if (url.startsWith("/api/image/ram-map?")) {
      return { capture_id: "focus", profiled: true, ready: true, runs: [["0x4000", "0x5000"]] };
    }
    if (url.startsWith("/api/image/ram-map/tiles?")) {
      return { spaces: [], partial_spaces: 0, walk_notes: [], captured: Array(64).fill(0), counts: [], union: [] };
    }
    if (url.includes("/ram-map/page?") && url.includes("pfn=4")) {
      return { physical: "0x4000", more: false, mappings: [[9945, "0x7f0000001000", "heap", "rw-", 4096]] };
    }
    throw new Error(`Unexpected request ${url}`);
  });
  render(<RamMap viewPath="/case/views/kernel.mdview" onClose={vi.fn()} focusPhysical="0x4020" />);
  expect(await screen.findByRole("textbox", { name: "Physical address (hex)" })).toHaveValue("0x4020");
  expect(await screen.findByText(/PID 9945 · VA 0x7f0000001020/)).toBeVisible();
});

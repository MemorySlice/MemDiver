import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import { afterEach, expect, it, vi } from "vitest";
import "@/i18n";

const transport = vi.hoisted(() => ({ request: vi.fn() }));
vi.mock("@/api/client", async (original) => ({
  ...await original<typeof import("@/api/client")>(),
  ...transport,
}));
vi.mock("@/hooks/useTaskProgress", () => ({ useTaskProgress: () => {} }));

import { RamMap } from "@/components/image/RamMap";

afterEach(() => vi.useRealTimers());

const tileRequests = () => transport.request.mock.calls
  .map(([url]) => String(url)).filter((url) => url.startsWith("/api/image/ram-map/tiles?"));

it("refetches tiles once the process filter rests for 250 ms, not per keystroke", async () => {
  transport.request.mockImplementation(async (url: string) => {
    if (url.startsWith("/api/image/ram-map?")) {
      return { capture_id: "debounce", profiled: true, ready: true, runs: [["0x0", "0x1000"]] };
    }
    if (url.startsWith("/api/image/ram-map/tiles?")) {
      return { spaces: [], partial_spaces: 0, walk_notes: [], captured: Array(64).fill(0), counts: [], union: [] };
    }
    throw new Error(`Unexpected request ${url}`);
  });
  render(<RamMap viewPath="/case/views/kernel.mdview" onClose={vi.fn()} />);
  const filter = await screen.findByRole("textbox", { name: "Filter processes" });
  await waitFor(() => expect(tileRequests()).toHaveLength(1));

  vi.useFakeTimers();
  for (const value of ["s", "ss", "ssh"]) fireEvent.change(filter, { target: { value } });
  expect(filter).toHaveValue("ssh");
  act(() => { vi.advanceTimersByTime(249); });
  expect(tileRequests()).toHaveLength(1);

  act(() => { vi.advanceTimersByTime(1); });
  expect(tileRequests()).toHaveLength(2);
  expect(new URLSearchParams(tileRequests()[1].split("?")[1]).get("search")).toBe("ssh");
});

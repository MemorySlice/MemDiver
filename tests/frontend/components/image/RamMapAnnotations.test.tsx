import { fireEvent, render, screen } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import { expect, it, vi } from "vitest";
import "@/i18n";

const transport = vi.hoisted(() => ({ request: vi.fn() }));
const navigation = vi.hoisted(() => ({ openRamMapHex: vi.fn() }));

vi.mock("@/api/client", () => ({ request: transport.request, readableFailure: String }));
vi.mock("@/components/image/ram-map-navigation", async (original) => ({
  ...await original<typeof import("@/components/image/ram-map-navigation")>(),
  ...navigation,
}));

import { RamMapAnnotations } from "@/components/image/RamMapAnnotations";

it("loads notes for the selected physical range and opens the mapped process bytes", async () => {
  transport.request.mockResolvedValue({
    entries: [{
      id: "fixture", kind: "annotation", label: "Relevant case note",
      physical: "0x5004", virtual: "0xffff000000004004", pid: 43, length: 4,
    }],
    more: false,
  });
  render(<RamMapAnnotations viewPath="/case/kernel.mdview" start="0x5000" end="0x6000" />);
  fireEvent.click(screen.getByRole("button", { name: "Show case annotations" }));
  const [url] = transport.request.mock.calls[0] as [string];
  expect([...new URL(url, "http://localhost").searchParams]).toEqual([
    ["view_path", "/case/kernel.mdview"], ["start", "0x5000"], ["end", "0x6000"], ["offset", "0"],
  ]);
  fireEvent.click(await screen.findByRole("button", { name: "Open Relevant case note in hex" }));
  expect(navigation.openRamMapHex).toHaveBeenCalledWith("/case/kernel.mdview", "0xffff000000004004", 4, 43);
});

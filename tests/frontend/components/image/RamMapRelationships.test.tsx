import { fireEvent, render, screen } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import { useState } from "react";
import { expect, it, vi } from "vitest";
import "@/i18n";
import { RamMapRelationships, type Projection } from "@/components/image/RamMapRelationships";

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

it("pins the resolved fragments and opens the exact virtual range in process hex", async () => {
  const projection = {
    fragments: [
      { virtual: "0x2003", physical: "0x9003", length: 4093 },
      { virtual: "0x3000", physical: "0x1000", length: 3 },
    ],
    covered_bytes: 4096,
    requested_bytes: 8192,
  };
  transport.request.mockResolvedValue(projection);
  navigation.openRamMapHex.mockResolvedValue(undefined);
  const showPhysical = vi.fn();
  const pinProjection = vi.fn();
  const path = "/case/views/kernel.mdview";
  function Harness() {
    const [pinned, setPinned] = useState<Projection>();
    return <RamMapRelationships viewPath={path} spaces={[]} onShowPhysical={showPhysical}
      pinned={pinned} onPinProjection={(next) => { setPinned(next); pinProjection(next); }} />;
  }
  render(<Harness />);

  fireEvent.click(screen.getByText("Mapping relationships"));
  fireEvent.change(screen.getByLabelText("PID", { exact: true }), { target: { value: "23" } });
  fireEvent.change(screen.getByLabelText("Virtual start (hex)"), { target: { value: "2003" } });
  fireEvent.change(screen.getByLabelText("Bytes"), { target: { value: "8192" } });
  fireEvent.click(screen.getByRole("button", { name: "Show physical fragments" }));

  fireEvent.click(await screen.findByRole("button", { name: "Open range in process hex" }));
  expect(pinProjection).toHaveBeenCalledWith(projection);
  expect(navigation.openRamMapHex).toHaveBeenCalledWith(path, "0x2003", 8192, 23);
  const scatterPoints = screen.getAllByRole("button", { name: "0x3000 → 0x1000 · 3 bytes" });
  fireEvent.click(scatterPoints[0]);
  expect(showPhysical).toHaveBeenCalledWith(1, expect.objectContaining(projection.fragments[1]));
  fireEvent.click(screen.getByRole("button", { name: "Clear pinned range" }));
  expect(pinProjection).toHaveBeenLastCalledWith(undefined);
});

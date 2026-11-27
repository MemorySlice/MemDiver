import { fireEvent, render, screen } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import { afterEach, expect, it, vi } from "vitest";
import "@/i18n";

import { RamMapFindingTrack } from "@/components/image/RamMapFindingTrack";
import { useYaraStore } from "@/stores/yara-store";
import type { YaraScanResult } from "@/api/yara";

const api = vi.hoisted(() => ({ postJson: vi.fn(), readableFailure: String }));
vi.mock("@/api/client", () => api);
afterEach(() => useYaraStore.getState().setLatestScan(null));

it("shows only fragments mapped by the selected process and navigates to their exact bytes", async () => {
  useYaraStore.getState().setLatestScan({
    dump_path: "/fixture/process.mdview", space: "process_va",
    rows: [{ va: "4094", rule: "marker", string_id: "$m", length: 4 }],
  } as YaraScanResult);
  const fragment = { physical: "0x3ffe", virtual: "0xffe", length: 2, mapped: true };
  api.postJson.mockResolvedValue([{
    fragments: [fragment, { physical: "0x1000", length: 2, mapped: false }],
    covered_bytes: 4, requested_bytes: 4,
  }]);
  const onSelect = vi.fn();
  render(<RamMapFindingTrack viewPath="/fixture/kernel.mdview" start={0} width={1} cells={4}
    selectedCell={3} pid={27} onSelect={onSelect} />);
  fireEvent.click(screen.getByRole("button", { name: "Show findings on map" }));
  expect(await screen.findByRole("button", { name: "1 finding in cell 4" })).toBeVisible();
  expect(screen.queryByRole("button", { name: "1 finding in cell 2" })).toBeNull();
  expect(api.postJson).toHaveBeenCalledWith("/api/image/ram-map/findings", {
    view_path: "/fixture/kernel.mdview", source_view_path: "/fixture/process.mdview", pid: 27,
    findings: [{ address: "ffe", length: 4 }],
  });
  fireEvent.click(screen.getByRole("button", { name: /YARA · marker.*0x3ffe/ }));
  expect(onSelect).toHaveBeenCalledWith(3, fragment);
});

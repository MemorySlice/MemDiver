import { beforeEach, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import "@/i18n";

import { previewImport } from "@/api/client";
import { AddressSpaceBand } from "@/components/hex/AddressSpaceBand";
import { useHexStore } from "@/stores/hex-store";

vi.mock("@/api/client", async (importOriginal) => ({
  ...await importOriginal<typeof import("@/api/client")>(),
  previewImport: vi.fn(() => Promise.reject(new Error("No mapping metadata"))),
}));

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
  const uncaptured = screen.getByText("Not in image");
  expect(uncaptured.compareDocumentPosition(gap) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  const segment = screen.getAllByTestId("address-band-range")[1];
  expect(gap.firstChild).toHaveStyle({ backgroundColor: "var(--md-band-gap)" });
  expect(segment).toHaveStyle({ backgroundColor: "var(--md-band-gap)" });
  fireEvent.pointerEnter(segment);
  expect(screen.getByRole("tooltip")).toHaveTextContent("Unmapped (collapsed)");
  expect(screen.getByRole("tooltip")).toHaveTextContent("0x1100–0x15ff");
  fireEvent.pointerLeave(screen.getByRole("button", { name: /jump in address space/i }));
  expect(screen.queryByRole("tooltip")).toBeNull();
  expect(screen.getByRole("checkbox", { name: "Search hits (3)" })).toBeChecked();
  fireEvent.click(screen.getByRole("button", { name: "Linear" }));
  expect(screen.getByText("Unmapped")).toBeInTheDocument();
  fireEvent.keyDown(screen.getByRole("button", { name: /jump in address space/i }), { key: "End" });
  expect(useHexStore.getState().cursorOffset).toBe(0x6ff);
});

it("keeps full-view marker controls available and the unmarked raw legend compact", () => {
  useHexStore.setState({ searchOffsets: [], bookmarks: [] });
  const { rerender } = render(<AddressSpaceBand dumpPath={path} size={0x700} first={0} end={32} />);
  const bookmarks = screen.getByRole("checkbox", { name: "Bookmarks" });
  expect(bookmarks).toBeChecked();
  fireEvent.click(bookmarks);
  expect(bookmarks).not.toBeChecked();
  expect(screen.getByRole("checkbox", { name: "Vol3 rows" })).toBeChecked();
  expect(screen.queryByRole("checkbox", { name: /Search hits/ })).toBeNull();

  useHexStore.setState({ viewMode: "raw" });
  rerender(<AddressSpaceBand dumpPath={path} size={0x700} first={0} end={32} />);
  expect(screen.queryByRole("checkbox")).toBeNull();
  expect(screen.getByText("Data", { exact: true })).toBeInTheDocument();
});


it("labels virtual dump mappings using preview metadata and preserves raw byte coordinates", async () => {
  vi.mocked(previewImport).mockResolvedValueOnce({
    regions: [
      { base_addr: 0x1000, size: 0x100, protection: 5, region_type: 5, category: "image_code",
        module_path: "/fixture", captured_bytes: 0x100, name: "Executable mapping" },
    ],
  } as Awaited<ReturnType<typeof previewImport>>);
  const { rerender } = render(<AddressSpaceBand dumpPath={path} size={0x700} first={0} end={32} />);
  expect(await screen.findByText("Code", { exact: true })).toBeInTheDocument();
  expect(screen.getByText(/Executable mapping/)).toBeInTheDocument();
  useHexStore.setState({ viewMode: "raw" });
  rerender(<AddressSpaceBand dumpPath={path} size={0x700} first={0} end={32} />);
  expect(screen.queryByText("Code", { exact: true })).toBeNull();
  expect(screen.getByText("Data", { exact: true })).toBeInTheDocument();
});

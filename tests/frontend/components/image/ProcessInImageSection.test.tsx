import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import "@/i18n";

import type { TranslateResult } from "@/api/image";

const api = vi.hoisted(() => ({
  request: vi.fn(),
  postJson: vi.fn(),
  previewImport: vi.fn(),
}));
vi.mock("@/api/client", () => ({
  ...api,
  getPathInfo: vi.fn(async () => ({ file_size: 1 })),
  readableFailure: (e: unknown) => (e instanceof Error ? e.message : String(e)),
}));
vi.mock("@/hooks/useTaskProgress", () => ({ useTaskProgress: () => {} }));

import { ProcessInImageSection } from "@/components/image/ProcessInImageSection";
import { TRANSLATE_DEBOUNCE_MS } from "@/components/image/useCursorTranslation";
import { useAppStore } from "@/stores/app-store";
import { useDumpStore } from "@/stores/dump-store";
import { useHexStore } from "@/stores/hex-store";
import { useImageStore, type ImageSubView } from "@/stores/image-store";
import { invalidateImageViewFacts } from "@/hooks/useImageViewFacts";

const KERNEL = "/case/host.kernel.mdview";
const PROCESS = "/case/p9945.mdview";
const SUB: ImageSubView = { pid: 9945, comm: "gocryptfs", sourceView: KERNEL, origin: "processes" };

const PRESENT: TranslateResult = {
  view_path: PROCESS, view: "process", pid: 9945, capture_id: "c", image_path: "/evidence/host.lime",
  image_offset_basis: "file", va: "0x7f0000001000", length: 1, pa: "0x3a2b1000", image_offset: "0x3a2b1020",
  page_size: 4096, present: true, captured: true,
  fragments: [{ va: "0x7f0000001000", pa: "0x3a2b1000", image_offset: "0x3a2b1020", size: 1, page_size: 4096,
    present: true, captured: true, reason: null }],
  unmapped: [],
};
const SWAPPED: TranslateResult = {
  ...PRESENT, pa: null, image_offset: null, page_size: null, present: false, captured: false,
  fragments: [{ ...PRESENT.fragments[0], pa: null, image_offset: null, page_size: null, present: false, captured: false,
    reason: "non_present_entry" }],
};

let translations: TranslateResult[];
let ramMap: { ready: boolean; profiled: boolean } | null;
const translateCalls = () => api.request.mock.calls.filter(([url]) => String(url).startsWith("/api/image/translate"));

beforeEach(() => {
  translations = [PRESENT];
  ramMap = { ready: true, profiled: true };
  api.request.mockImplementation(async (url: string) => {
    if (url.startsWith("/api/image/translate")) return translations.shift() ?? PRESENT;
    if (url.startsWith("/api/image/ram-map")) {
      if (!ramMap) throw new Error("no case directory");
      return { capture_id: "c", runs: [], ...ramMap };
    }
    throw new Error(`unexpected ${url}`);
  });
  api.previewImport.mockResolvedValue({ view: { kind: "kernel", has_profile: true, image_path: "/evidence/host.lime",
    profile: { origin: "pakunoda", sha256: null, isf_name: "host.isf.json" } } });
  invalidateImageViewFacts();
  useAppStore.setState({ inputMode: "file", inputPath: KERNEL });
  useDumpStore.getState().clearAll();
  useImageStore.getState().reset();
  useImageStore.setState({ imagePath: "/evidence/host.lime", kernelViewPath: KERNEL });
  useImageStore.getState().addImageSubView(PROCESS, SUB);
  const id = useDumpStore.getState().addDump({ path: PROCESS, name: "p9945.mdview", size: 1, format: "raw" });
  useDumpStore.getState().setActiveDump(id);
  useHexStore.setState({ viewMode: "va", cursorOffset: 0x1000, selection: null, pageStatesLoaded: true });
});
afterEach(() => {
  vi.clearAllMocks();
  useHexStore.setState({ cursorOffset: null, selection: null, pageStatesLoaded: false });
});

describe("ProcessInImageSection", () => {
  it("shows the process, its image and the kernel profile", async () => {
    render(<ProcessInImageSection subView={SUB} />);
    const section = screen.getByRole("region", { name: "Process in image" });
    expect(section).toHaveTextContent("9945");
    expect(section).toHaveTextContent("gocryptfs");
    expect(section).toHaveTextContent("host.lime");
    expect(await screen.findByText("Profile in use: host.isf.json (pakunoda)")).toBeInTheDocument();
  });

  it("translates the cursor VA to PA and image offset", async () => {
    render(<ProcessInImageSection subView={SUB} />);
    expect(await screen.findByTestId("translate-pa")).toHaveTextContent("0x3a2b1000");
    expect(screen.getByTestId("translate-image-offset")).toHaveTextContent("0x3a2b1020");
    expect(screen.getByTestId("translate-state")).toHaveTextContent("Present and in the image");
    expect(screen.getByText("4096 bytes")).toBeInTheDocument();
    // W1: the client sends the hex view's own coordinate; the server answers with the VA.
    expect(translateCalls()[0][0]).toBe(
      `/api/image/translate?view_path=${encodeURIComponent(PROCESS)}&length=1&offset=4096&coordinate=va`);
    expect(screen.getByTestId("translate-va")).toHaveTextContent("0x7f0000001000");
  });

  it("states why a non-present page has no physical address, and disables the jump", async () => {
    translations = [SWAPPED];
    render(<ProcessInImageSection subView={SUB} />);
    expect(await screen.findByTestId("translate-state")).toHaveTextContent(
      "Not present: the page is swapped out or not yet loaded");
    expect(screen.getByTestId("translate-pa")).toHaveTextContent("—");
    expect(screen.getByRole("button", { name: "Open physical view here" })).toBeDisabled();
  });

  it("debounces cursor moves: one translate for a burst", async () => {
    render(<ProcessInImageSection subView={SUB} />);
    await screen.findByTestId("translate-pa");
    expect(translateCalls()).toHaveLength(1);
    act(() => { useHexStore.setState({ cursorOffset: 0x1001 }); });
    act(() => { useHexStore.setState({ cursorOffset: 0x1002 }); });
    act(() => { useHexStore.setState({ cursorOffset: 0x1003 }); });
    await waitFor(() => expect(translateCalls()).toHaveLength(2), { timeout: TRANSLATE_DEBOUNCE_MS * 8 });
    expect(String(translateCalls()[1][0])).toContain("offset=4099&coordinate=va");
  });

  it("translates a selection (capped) instead of the single cursor byte", async () => {
    useHexStore.setState({ selection: { anchor: 0x1000, active: 0x1000 + 100_000 } });
    render(<ProcessInImageSection subView={SUB} />);
    await screen.findByTestId("translate-pa");
    expect(String(translateCalls()[0][0])).toContain("length=16384");
    expect(screen.getByText(/Only the first 16384 bytes/)).toBeInTheDocument();
  });

  it("asks for a memory view when the hex view shows the raw file", () => {
    useHexStore.setState({ viewMode: "raw" });
    render(<ProcessInImageSection subView={SUB} />);
    expect(screen.getByTestId("translate-no-cursor")).toBeInTheDocument();
    expect(translateCalls()).toHaveLength(0);
  });

  it("in the packed Memory (VAS) view the packed offset goes to the server as is", async () => {
    useHexStore.setState({ viewMode: "vas", cursorOffset: 0x1010, selection: { anchor: 0x1010, active: 0x1010 + 0x2000 } });
    render(<ProcessInImageSection subView={SUB} />);
    await screen.findByTestId("translate-pa");
    expect(String(translateCalls()[0][0])).toContain("length=8193&offset=4112&coordinate=vas");
    expect(String(translateCalls()[0][0])).not.toContain("va=");
  });

  it("shows loading, never a translation, until the hex view's page states are loaded", async () => {
    useHexStore.setState({ pageStatesLoaded: false });
    render(<ProcessInImageSection subView={SUB} />);
    expect(screen.getByText("Translating the address...")).toBeInTheDocument();
    await new Promise((resolve) => setTimeout(resolve, TRANSLATE_DEBOUNCE_MS * 2));
    expect(translateCalls()).toHaveLength(0);
    act(() => { useHexStore.setState({ pageStatesLoaded: true }); });
    expect(await screen.findByTestId("translate-pa", {}, { timeout: TRANSLATE_DEBOUNCE_MS * 8 }))
      .toHaveTextContent("0x3a2b1000");
  });

  it("renders a kernel VA above 2^53 exactly as the server sent it", async () => {
    translations = [{ ...PRESENT, view: "kernel", pid: null, va: "0xffff888000001fff",
      fragments: [{ ...PRESENT.fragments[0], va: "0xffff888000001fff" }] }];
    render(<ProcessInImageSection subView={SUB} />);
    expect(await screen.findByTestId("translate-va")).toHaveTextContent(/^0xffff888000001fff$/);
  });

  it("Open physical view here opens the physical view focused at the PA", async () => {
    api.postJson.mockResolvedValue({ view_path: "/case/ram-map/views/physical-x.mdview", view: "vas", offset: 0x3a2b1000, length: 1 });
    render(<ProcessInImageSection subView={SUB} />);
    await screen.findByTestId("translate-pa");
    fireEvent.click(screen.getByRole("button", { name: "Open physical view here" }));
    await waitFor(() => expect(useAppStore.getState().hexFocus).toMatchObject({
      dumpPath: "/case/ram-map/views/physical-x.mdview", offset: 0x3a2b1000 }));
    // Resolved from the KERNEL view, like the RAM Map, not from the process view.
    expect(api.postJson).toHaveBeenCalledWith("/api/image/ram-map/hex-target",
      { view_path: KERNEL, address: "0x3a2b1000", length: 1, pid: undefined });
    expect(useImageStore.getState().physicalViewPath).toBe("/case/ram-map/views/physical-x.mdview");
  });

  it("with a RAM-map index: Show in RAM Map requests the kernel view's map at the PA", async () => {
    render(<ProcessInImageSection subView={SUB} />);
    await screen.findByTestId("translate-pa");
    fireEvent.click(await screen.findByRole("button", { name: "Show in RAM Map" }));
    expect(useImageStore.getState().ramMapRequest).toMatchObject({ viewPath: KERNEL, physical: "0x3a2b1000" });
    expect(screen.queryByRole("button", { name: "Build RAM map" })).toBeNull();
  });

  it("without a RAM-map index: Build RAM map starts the build for the kernel view", async () => {
    ramMap = { ready: false, profiled: true };
    api.postJson.mockResolvedValue({ task_id: "t1", status: "pending" });
    render(<ProcessInImageSection subView={SUB} />);
    fireEvent.click(await screen.findByRole("button", { name: "Build RAM map" }));
    expect(screen.queryByRole("button", { name: "Show in RAM Map" })).toBeNull();
    await waitFor(() => expect(api.postJson).toHaveBeenCalledWith("/api/image/ram-map/build", { view_path: KERNEL }));
  });

  it("when the RAM map is unavailable no RAM-map action is offered", async () => {
    ramMap = null;
    render(<ProcessInImageSection subView={SUB} />);
    await screen.findByTestId("translate-pa");
    expect(screen.queryByRole("button", { name: "Show in RAM Map" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Build RAM map" })).toBeNull();
  });
});

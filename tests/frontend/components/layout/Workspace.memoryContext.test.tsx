import { act, fireEvent, render, screen } from "@testing-library/react";
import { beforeEach, expect, it, vi } from "vitest";
import "@/i18n";

vi.mock("@/components/hex/HexViewer", () => ({
  HexViewer: ({ dumpPath }: { dumpPath: string }) => <div data-testid="single-hex-test">{dumpPath}</div>,
}));
vi.mock("@/components/hex/MultiHexViewer", () => ({
  MultiHexViewer: () => <div data-testid="split-hex-test" />,
}));
vi.mock("@/components/hex/HexComparison", () => ({
  HexComparison: () => <div data-testid="pairwise-hex-test" />,
}));

vi.mock("@/hooks/useImageViewFacts", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/hooks/useImageViewFacts")>();
  return {
    ...actual,
    useImageViewFacts: (path: string) => path.endsWith(".mdview")
      ? { status: "ready", preview: { view: {
        kind: path.includes(".process.") ? "process" : path.includes(".physical.") ? "physical"
          : path.includes(".image.") ? "image" : "kernel",
        has_profile: true, image_path: "/d/host.lime",
        pid: path.includes(".process.") ? Number(/\.process\.(\d+)\./.exec(path)?.[1]) : null,
      } } }
      : { status: "idle" },
  };
});
vi.mock("@/api/client", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/api/client")>();
  return {
    ...actual,
    getNotebookStatus: vi.fn(async () => ({ available: false })),
    getVasRegions: vi.fn(() => new Promise(() => {})),
  };
});
vi.mock("@/api/image", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/api/image")>();
  return { ...actual, probeImage: vi.fn(() => new Promise(() => {})) };
});

import { Workspace } from "@/components/layout/Workspace";
import { ThemeProvider } from "@/providers/ThemeProvider";
import { useAppStore } from "@/stores/app-store";
import { useDumpStore } from "@/stores/dump-store";
import { useImageStore } from "@/stores/image-store";

class NoopObserver { observe() {} unobserve() {} disconnect() {} takeRecords() { return []; } }
vi.stubGlobal("ResizeObserver", NoopObserver);
vi.stubGlobal("IntersectionObserver", NoopObserver);

beforeEach(() => {
  useAppStore.setState({ inputPath: "/d/host.kernel.mdview", inputMode: "file", mode: "verification", captureFolder: null });
  useDumpStore.setState({ dumps: [], activeDumpId: null, selectedDumpIds: [], mainView: "single", viewMode: "single", comparisonDumpIds: null });
  useImageStore.setState({ imagePath: "/d/host.lime", kernelViewPath: "", imageSubViews: {} });
});

it("shows the selected captures in the viewer for a saved folder session", () => {
  const firstPath = "/d/run_1/memory.msl";
  const secondPath = "/d/run_2/memory.msl";
  useAppStore.setState({
    inputPath: "/d", inputMode: "directory",
    captureFolder: { kind: "process-dumps", path: "/d", last_view: "compare", captures: [] },
  });
  const store = useDumpStore.getState();
  const first = store.addDump({ name: "run_1", path: firstPath, size: 1000, format: "msl" });
  const second = store.addDump({ name: "run_2", path: secondPath, size: 1000, format: "msl" });
  store.setActiveDump(first);
  store.setSelectedDumps([first, second]);
  store.setMainView("sideBySide");

  render(<ThemeProvider><Workspace /></ThemeProvider>);
  expect(screen.getByTestId("split-hex-test")).toBeInTheDocument();
  expect(screen.getByTestId("main-area-dump-bar")).toBeInTheDocument();
  expect(screen.queryByTestId("dataset-overview")).toBeNull();

  act(() => { store.setMainView("single"); });
  expect(screen.getByTestId("single-hex-test")).toHaveTextContent(firstPath);
});

it("shows physical bytes and keeps the originating image's Volatility workspace", () => {
  const source = "/d/windows.image.profile.mdview";
  const physical = "/d/windows.physical.evidence.mdview";
  const dumps = useDumpStore.getState();
  const sourceId = dumps.addDump({ path: source, name: "Windows image", size: 1, format: "raw" });
  const physicalId = dumps.addDump({ path: physical, name: "Physical evidence", size: 1, format: "raw" });
  useImageStore.getState().setPhysicalViewPath(physical);
  useImageStore.getState().setPhysicalViewSource(physical, source);
  dumps.setActiveDump(physicalId);

  render(<ThemeProvider><Workspace /></ThemeProvider>);
  expect(screen.getByTestId("single-hex-test")).toHaveTextContent(physical);
  expect(screen.getByTestId("tab-vol3")).toBeInTheDocument();
  expect(screen.getByTestId("tab-processes")).toBeInTheDocument();
  expect(screen.getByTestId("breadcrumb-physical")).toHaveAttribute("aria-current", "page");
  fireEvent.click(screen.getByTestId("breadcrumb-image-view"));
  expect(useDumpStore.getState().activeDumpId).toBe(sourceId);
  expect(screen.queryByTestId("single-hex-test")).toBeNull();
  fireEvent.click(screen.getByTestId("breadcrumb-physical"));
  expect(useDumpStore.getState().activeDumpId).toBe(physicalId);
  expect(screen.getByTestId("single-hex-test")).toHaveTextContent(physical);
});

it("switches tools with the active capture instead of a previously opened image", () => {
  render(<ThemeProvider><Workspace /></ThemeProvider>);
  expect(screen.getByTestId("tab-image")).toBeInTheDocument();
  expect(screen.getByTestId("tab-processes")).toBeInTheDocument();
  expect(screen.getByTestId("tab-vol3")).toBeInTheDocument();
  expect(screen.getByTestId("tab-isf")).toBeInTheDocument();
  expect(screen.queryByTestId("tab-import")).toBeNull();
  expect(screen.getByTestId("tab-pipeline")).toBeInTheDocument();

  // A process view of the OPEN image is a sub-view: the image tools stay, the process tools join them.
  act(() => {
    useImageStore.setState({ kernelViewPath: "/d/host.kernel.mdview" });
    useAppStore.setState({ inputPath: "/d/host.process.813.mdview" });
  });
  expect(screen.getByTestId("tab-image")).toBeInTheDocument();
  expect(screen.getByTestId("tab-processes")).toBeInTheDocument();
  expect(screen.getByTestId("tab-vol3")).toBeInTheDocument();
  expect(screen.getByTestId("tab-isf")).toBeInTheDocument();
  expect(screen.getByTestId("tab-format")).toBeInTheDocument();
  expect(screen.queryByTestId("tab-import")).toBeNull();
  expect(screen.getByTestId("tab-pipeline")).toBeInTheDocument();
  expect(screen.getByTestId("image-breadcrumb")).toHaveTextContent("PID 813");
  expect(screen.queryByTestId("main-area-dump-bar")).toBeNull();

  // A process view of ANOTHER image is a stand-alone process capture, as before.
  act(() => { useImageStore.setState({ imagePath: "/d/other.lime" }); });
  expect(screen.queryByTestId("tab-image")).toBeNull();
  expect(screen.queryByTestId("tab-processes")).toBeNull();
  expect(screen.queryByTestId("tab-vol3")).toBeNull();
  expect(screen.queryByTestId("tab-isf")).toBeNull();
  expect(screen.getByTestId("tab-import")).toBeInTheDocument();
  expect(screen.getByTestId("tab-pipeline")).toBeInTheDocument();

  act(() => { useAppStore.setState({ inputPath: "/d/p813.msl" }); });
  expect(screen.queryByTestId("tab-image")).toBeNull();
  expect(screen.queryByTestId("tab-isf")).toBeNull();
  fireEvent.click(screen.getByTestId("tab-vol3"));
  expect(screen.getByTestId("vol3-exec-plugin")).toHaveValue("msl.info");
  expect(screen.queryByTestId("vol3-mode")).toBeNull();
  // An emitted plugin runs on the .msl too: its -p directory is offered.
  expect(screen.getByTestId("vol3-exec-plugin-dirs")).toBeInTheDocument();
});


it("uses a single image view while preserving the process comparison layout", () => {
  const store = useDumpStore.getState();
  const first = store.addDump({ name: "p813.msl", path: "/d/p813.msl", size: 1000, format: "msl" });
  const second = store.addDump({ name: "p814.msl", path: "/d/p814.msl", size: 1000, format: "msl" });
  const kernel = store.addDump({ name: "host.kernel.mdview", path: "/d/host.kernel.mdview", size: 10000, format: "raw" });
  store.setActiveDump(kernel);
  store.setSelectedDumps([first, second, kernel]);
  store.setMainView("sideBySide");

  render(<ThemeProvider><Workspace /></ThemeProvider>);
  expect(screen.getByTestId("single-hex-test")).toHaveTextContent("/d/host.kernel.mdview");
  expect(screen.queryByTestId("main-view-switcher")).toBeNull();
  expect(screen.queryByTestId("dump-selection-strip")).toBeNull();
  expect(screen.queryByTestId("split-hex-test")).toBeNull();
  expect(useDumpStore.getState().mainView).toBe("sideBySide");

  act(() => { store.setActiveDump(first); });
  expect(screen.getByTestId("split-hex-test")).toBeInTheDocument();
  expect(screen.getByTestId("main-view-switcher")).toBeInTheDocument();

  act(() => {
    store.setComparisonPair(first, second);
    store.setViewMode("comparison");
    store.setActiveDump(kernel);
  });
  expect(screen.getByTestId("single-hex-test")).toHaveTextContent("/d/host.kernel.mdview");
  expect(screen.queryByTestId("pairwise-hex-test")).toBeNull();
  expect(useDumpStore.getState().comparisonDumpIds).toEqual([first, second]);
  expect(useDumpStore.getState().viewMode).toBe("comparison");

  act(() => { store.setActiveDump(second); });
  expect(screen.getByTestId("pairwise-hex-test")).toBeInTheDocument();
});

it("keeps a process sub-view in one single view with the breadcrumb instead of the dump bar", () => {
  const store = useDumpStore.getState();
  const first = store.addDump({ name: "p813.msl", path: "/d/p813.msl", size: 1000, format: "msl" });
  const second = store.addDump({ name: "p814.msl", path: "/d/p814.msl", size: 1000, format: "msl" });
  const sub = store.addDump({ name: "host.process.9945.mdview", path: "/d/host.process.9945.mdview", size: 1, format: "raw" });
  useImageStore.getState().addImageSubView("/d/host.process.9945.mdview",
    { pid: 9945, comm: "gocryptfs", sourceView: "/d/host.kernel.mdview", origin: "processes" });
  store.setActiveDump(sub);
  store.setSelectedDumps([first, second, sub]);
  store.setMainView("sideBySide");

  render(<ThemeProvider><Workspace /></ThemeProvider>);
  expect(screen.getByTestId("single-hex-test")).toHaveTextContent("/d/host.process.9945.mdview");
  expect(screen.queryByTestId("split-hex-test")).toBeNull();
  expect(screen.queryByTestId("main-area-dump-bar")).toBeNull();
  expect(screen.getByTestId("breadcrumb-process")).toHaveTextContent("PID 9945 gocryptfs");
  expect(screen.getByTestId("process-in-image")).toBeInTheDocument();
  expect(useDumpStore.getState().mainView).toBe("sideBySide");
});

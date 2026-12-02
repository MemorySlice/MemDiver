import { beforeEach, describe, expect, it, vi } from "vitest";
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import "@/i18n";

const getPathInfo = vi.hoisted(() => vi.fn());
const browsePath = vi.hoisted(() => vi.fn());
const startCaptureFolderJob = vi.hoisted(() => vi.fn());
const completeJobs = vi.hoisted(() => new Map<string, (event: { extra: unknown }) => void>());
vi.mock("@/hooks/useTaskProgress", () => ({
  useTaskProgress: (taskId: string | null, { onDone }: { onDone?: (event: { extra: unknown }) => void }) => {
    if (taskId && onDone) completeJobs.set(taskId, onDone);
  },
}));
vi.mock("@/api/image", async (orig) => ({
  ...(await orig<typeof import("@/api/image")>()),
  startCaptureFolderJob,
  probeImage: vi.fn(async (path: string) => ({
    image: path, size: 4096, image_sha256: null,
    profile: { status: "unknown" }, physical_layer_chain: ["LiME"], versions: {},
  })),
}));
vi.mock("@/api/client", async (orig) => ({
  ...(await orig<typeof import("@/api/client")>()),
  getPathInfo,
  browsePath,
}));
vi.mock("@/api/algorithms", () => ({
  getAlgorithmAvailability: vi.fn(async () => ({ availability: {} })),
}));

const { ThemeProvider } = await import("@/providers/ThemeProvider");
const { Wizard } = await import("@/components/wizard/Wizard");
const { useAppStore } = await import("@/stores/app-store");
const { useImageStore } = await import("@/stores/image-store");
const { useDumpStore } = await import("@/stores/dump-store");
const { useBrowserStore } = await import("@/stores/browser-store");

const renderWizard = () => render(<ThemeProvider><Wizard /></ThemeProvider>);

beforeEach(() => {
  getPathInfo.mockReset();
  getPathInfo.mockResolvedValue({ exists: false, is_file: false, is_directory: false });
  browsePath.mockReset();
  startCaptureFolderJob.mockReset();
  completeJobs.clear();
  useImageStore.getState().reset();
  useDumpStore.getState().clearAll();
  useAppStore.setState({ inputPath: "/img.lime", analysisApproach: "auto", wizardStep: 0, appView: "wizard", wizardComplete: false });
});

describe("wizard Memory image choice", () => {
  it("browses and selects a LiME image", async () => {
    useBrowserStore.setState({ loaded: true, lastDir: "/captures" });
    browsePath.mockResolvedValue({
      current: "/captures",
      parent: "/",
      entries: [{ name: "memory.lime", path: "/captures/memory.lime", is_dir: false, size: 4096, extension: ".lime" }],
    });
    renderWizard();
    fireEvent.click(screen.getByRole("button", { name: /^Memory image$/ }));
    fireEvent.click(screen.getByRole("button", { name: "Browse…" }));
    fireEvent.click(await screen.findByRole("button", { name: /memory\.lime/ }));
    expect(browsePath).toHaveBeenCalledWith("/captures", true, false, expect.any(AbortSignal));
    expect(useAppStore.getState().inputPath).toBe("/captures/memory.lime");
  });

  it("detects a LiME image and offers the setup steps before opening a view", async () => {
    getPathInfo.mockResolvedValue({ exists: true, is_file: true, is_directory: false, file_size: 4096, memory_kind: "image" });
    renderWizard();
    fireEvent.click(screen.getByRole("button", { name: "Next" }));
    expect(await screen.findByRole("heading", { name: "Kernel profile" })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Continue without a profile" }));
    expect(screen.getByRole("radio", { name: /Physical view/ })).toBeChecked();
    fireEvent.click(screen.getByRole("radio", { name: /Page-table walk/ }));
    expect(screen.getByRole("radio", { name: /Page-table walk/ })).toBeChecked();
    expect(screen.getByRole("button", { name: "Walk page tables" })).toBeInTheDocument();
    expect(useAppStore.getState().appView).toBe("wizard");
    expect(useDumpStore.getState().dumps).toHaveLength(0);
  });

  it("revisits image steps with their inputs and removes old destinations for a different source", async () => {
    getPathInfo.mockResolvedValue({ exists: true, is_file: true, is_directory: false, file_size: 4096, memory_kind: "image" });
    renderWizard();
    fireEvent.click(screen.getByRole("button", { name: "Next" }));
    expect(await screen.findByRole("heading", { name: "Kernel profile" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "View" })).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Continue without a profile" }));
    const profileStep = screen.getByRole("button", { name: "Kernel profile" }).closest("li");
    expect(profileStep?.querySelector(".wizard-step-complete")).toBeNull();
    fireEvent.click(screen.getByRole("radio", { name: /Page-table walk/ }));
    fireEvent.change(screen.getByRole("textbox", { name: "Case directory" }), { target: { value: "/cases/memory" } });
    fireEvent.change(screen.getByTestId("paging-pgd"), { target: { value: "123000" } });
    fireEvent.click(screen.getByRole("button", { name: "Select Data" }));
    fireEvent.click(screen.getByRole("button", { name: "Kernel profile" }));
    const isf = screen.getByRole("textbox", { name: /ISF file/i });
    fireEvent.change(isf, { target: { value: "symbols/linux/kernel.isf.json" } });
    expect(screen.getByRole("button", { name: "Continue without a profile" })).toBeDisabled();
    expect(screen.queryByRole("button", { name: "View" })).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Select Data" }));
    fireEvent.click(screen.getByRole("button", { name: "Kernel profile" }));
    expect(screen.getByRole("textbox", { name: /ISF file/i })).toHaveValue("symbols/linux/kernel.isf.json");
    fireEvent.change(screen.getByRole("textbox", { name: /ISF file/i }), { target: { value: "" } });
    fireEvent.click(screen.getByRole("button", { name: "View" }));
    expect(screen.getByRole("textbox", { name: "Case directory" })).toHaveValue("/cases/memory");
    expect(screen.getByRole("radio", { name: /Page-table walk/ })).toBeChecked();
    expect(screen.getByTestId("paging-pgd")).toHaveValue("123000");

    fireEvent.click(screen.getByRole("button", { name: "Select Data" }));
    fireEvent.change(screen.getByRole("textbox", { name: "File or directory" }), { target: { value: "/other.lime" } });
    expect(screen.queryByRole("button", { name: "Kernel profile" })).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Next" }));
    expect(await screen.findByRole("heading", { name: "Kernel profile" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "View" })).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Continue without a profile" }));
    expect(screen.getByRole("textbox", { name: "Case directory" })).toHaveValue("");
  });

  it("discards path validation requested before changing the input type", async () => {
    const info = { exists: true, is_file: true, is_directory: false, memory_kind: "dump", file_size: 4096 };
    let resolve: (value: typeof info) => void = () => {};
    getPathInfo.mockImplementationOnce(() => new Promise<typeof info>((finish) => { resolve = finish; }));
    getPathInfo.mockResolvedValue(info);
    renderWizard();
    fireEvent.click(screen.getByRole("button", { name: "Next" }));
    fireEvent.click(screen.getByRole("button", { name: /^Memory image$/ }));
    await act(async () => resolve(info));
    expect(useAppStore.getState().wizardStep).toBe(0);
    fireEvent.click(screen.getByRole("button", { name: "Next" }));
    expect(await screen.findByRole("heading", { name: "Kernel profile" })).toBeVisible();
  });

  it("labels a recognized MemSlice dump and marks the finished step green", async () => {
    useAppStore.setState({ inputPath: "/extensionless" });
    getPathInfo.mockResolvedValue({
      exists: true, is_file: true, is_directory: false,
      file_size: 4096, memory_kind: "dump", memory_format: "msl",
    });
    renderWizard();
    await waitFor(() => expect(screen.getAllByText(/MemSlice \.msl/)).toHaveLength(2));
    fireEvent.click(screen.getByRole("button", { name: "Next" }));
    await waitFor(() => expect(useAppStore.getState().wizardStep).toBe(1));
    const finishedStep = screen.getByText("Select Data").closest("li");
    expect(finishedStep?.querySelector(".wizard-step-complete use")).toHaveAttribute("href", "/session-icons.svg#md-check");
  });

  it("uses the combined filter before the operator chooses a type", async () => {
    useBrowserStore.setState({ loaded: true, lastDir: "/captures" });
    browsePath.mockResolvedValue({ current: "/captures", parent: "/", entries: [] });
    renderWizard();
    fireEvent.click(screen.getByRole("button", { name: "Browse…" }));
    await waitFor(() => expect(browsePath).toHaveBeenCalledWith("/captures", false, true, expect.any(AbortSignal)));
  });

  it("treats an explicitly selected directory as an image capture folder", async () => {
    getPathInfo.mockResolvedValue({ exists: true, is_file: false, is_directory: true });
    startCaptureFolderJob.mockResolvedValue({ task_id: "folder-inventory", status: "pending" });
    renderWizard();
    fireEvent.click(screen.getByRole("button", { name: /^Memory image$/ }));
    fireEvent.click(screen.getByRole("button", { name: "Next" }));
    expect(await screen.findByRole("heading", { name: "Image captures" })).toBeInTheDocument();
    expect(startCaptureFolderJob).toHaveBeenCalledWith({ path: "/img.lime", include_ambiguous: true });
    expect(useImageStore.getState().imagePath).toBe("");
  });

  it("revisits a checked image folder and requires rechecking edited capture inputs", async () => {
    getPathInfo.mockResolvedValue({ exists: true, is_file: false, is_directory: true, image_count: 2 });
    startCaptureFolderJob.mockResolvedValue({ task_id: "folder-inventory", status: "pending" });
    renderWizard();
    fireEvent.click(screen.getByRole("button", { name: "Next" }));
    await screen.findByRole("heading", { name: "Image captures" });
    await waitFor(() => expect(completeJobs.has("folder-inventory")).toBe(true));
    const captures = ["a.lime", "b.lime"].map((name) => ({
      path: `/img.lime/${name}`, size: 4096, error: null, pids: [],
    }));
    act(() => completeJobs.get("folder-inventory")!({ extra: { captures } }));
    fireEvent.click(screen.getByRole("button", { name: "Next" }));
    fireEvent.change(screen.getByRole("combobox"), { target: { value: captures[1].path } });
    fireEvent.click(screen.getByRole("button", { name: "Select Data" }));
    fireEvent.click(screen.getByRole("button", { name: "Goal" }));
    expect(screen.getByRole("combobox")).toHaveValue(captures[1].path);
    fireEvent.click(screen.getByRole("button", { name: "Image captures" }));
    fireEvent.change(screen.getByRole("textbox", { name: /ISF file/i }), { target: { value: "different.isf.json" } });
    expect(screen.getByRole("button", { name: "Next" })).toBeDisabled();
    expect(screen.queryByRole("button", { name: "Goal" })).not.toBeInTheDocument();
  });

  it("keeps the normal flow when the choice is off", async () => {
    getPathInfo.mockResolvedValue({ exists: true, is_file: true, is_directory: false, dump_count: 1 });
    renderWizard();
    fireEvent.click(screen.getByRole("button", { name: "Next" }));
    await waitFor(() => expect(useAppStore.getState().wizardStep).toBe(1));
    expect(useImageStore.getState().imagePath).toBe("");
  });
});

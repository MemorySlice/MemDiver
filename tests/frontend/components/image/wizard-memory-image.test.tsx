import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import "@/i18n";

const getPathInfo = vi.hoisted(() => vi.fn());
const browsePath = vi.hoisted(() => vi.fn());
const startCaptureFolderJob = vi.hoisted(() => vi.fn());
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
    fireEvent.click(screen.getByRole("button", { name: "Next" }));
    expect(screen.getByRole("radio", { name: /Physical view/ })).toBeChecked();
    fireEvent.click(screen.getByRole("radio", { name: /Page-table walk/ }));
    expect(screen.getByRole("radio", { name: /Page-table walk/ })).toBeChecked();
    expect(screen.getByRole("button", { name: "Walk page tables" })).toBeInTheDocument();
    expect(useAppStore.getState().appView).toBe("wizard");
    expect(useDumpStore.getState().dumps).toHaveLength(0);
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

  it("keeps the normal flow when the choice is off", async () => {
    getPathInfo.mockResolvedValue({ exists: true, is_file: true, is_directory: false, dump_count: 1 });
    renderWizard();
    fireEvent.click(screen.getByRole("button", { name: "Next" }));
    await waitFor(() => expect(useAppStore.getState().wizardStep).toBe(1));
    expect(useImageStore.getState().imagePath).toBe("");
  });
});

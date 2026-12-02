import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor, act } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import "@/i18n";

import type { ImportPreview } from "@/api/types";
import { invalidateImageViewFacts } from "@/hooks/useImageViewFacts";
import { useAppStore } from "@/stores/app-store";
import { useDumpStore } from "@/stores/dump-store";
import { useImageStore } from "@/stores/image-store";
import { recordViewDescriptor } from "@/components/image/record-view-descriptor";

const api = vi.hoisted(() => ({
  probeImage: vi.fn(), startProfileJob: vi.fn(), cancelImageJob: vi.fn(),
  startOpenViewJob: vi.fn(), startExtractProcessJob: vi.fn(), listImageProcesses: vi.fn(),
  getImageBanner: vi.fn(),
}));
const client = vi.hoisted(() => ({ previewImport: vi.fn(), postJson: vi.fn() }));
vi.mock("@/api/image", () => api);
vi.mock("@/api/client", () => ({
  getPathInfo: vi.fn(async () => ({ file_size: 1 })),
  previewImport: client.previewImport,
  postJson: client.postJson,
  readableFailure: (e: unknown) => {
    const raw = e instanceof Error ? e.message : String(e);
    try { return (JSON.parse(raw) as { error: string }).error; } catch { return raw; }
  },
}));
vi.mock("@/hooks/useTaskProgress", () => ({ useTaskProgress: () => {} }));

const { ImagePanel } = await import("@/components/image/ImagePanel");
const { KernelBannerFocus } = await import("@/components/image/KernelBannerFocus");

const VIEW = "/c/views/opened-elsewhere.mdview";
const SHA = "ab".repeat(32);

/** The exact shape `app/image_preview.py::view_block` sends inside `POST /api/dumps/preview`. */
const preview = (kind: "physical" | "kernel" | "process", withProfile: boolean): ImportPreview => ({
  format: "image_view", is_msl: false, regions: [], totals: {}, notes: [],
  summary: { included_count: 0, excluded_count: 0, included_bytes: 0, excluded_bytes: 0 },
  view_kind: kind, selection_applicable: false,
  view: {
    kind, pid: kind === "process" ? 7 : null, capture_id: SHA, view_path: VIEW,
    has_profile: withProfile,
    profile: withProfile ? { origin: "explicit", sha256: null, isf_name: "p.json" } : null,
    paging: null, image_path: "/c/img.lime", image_sha256: SHA,
  },
} as unknown as ImportPreview);

/** A `.mdview` added the way the wizard / file browser / session restore add it, not via the panel. */
const addMdviewDump = () => {
  useAppStore.setState({ inputMode: "file", inputPath: VIEW });
  useDumpStore.getState().addDump({ path: VIEW, name: "v.mdview", size: 1, format: "raw" });
};

beforeEach(() => {
  Object.values(api).forEach((m) => m.mockReset());
  client.previewImport.mockReset();
  client.postJson.mockReset();
  invalidateImageViewFacts();
  useDumpStore.getState().clearAll();
  useAppStore.getState().setHexFocus(null);
  useImageStore.getState().reset();
  api.probeImage.mockResolvedValue({ image: "/c/img.lime", size: 1, physical_layer_chain: [],
    image_sha256: null, profile: { status: "found" }, versions: {} });
  api.listImageProcesses.mockResolvedValue({ processes: [] });
  api.getImageBanner.mockResolvedValue({ banner: null });
});

describe("ImagePanel process list gated by the view facts", () => {
  it("shows a verified banner from the loaded profile and focuses its captured bytes", async () => {
    client.previewImport.mockResolvedValue(preview("kernel", true));
    api.getImageBanner.mockResolvedValue({
      banner: "Linux version 6.8.0-test", length: 25,
      location: { space: "kernel_va", value: "0xffffffff8dbb2600", capture_id: SHA },
    });
    client.postJson.mockResolvedValue({
      view_path: VIEW, view: "vas", kind: "kernel", source_kind: "kernel", offset: 0x800, length: 25,
    });
    addMdviewDump();
    render(<ImagePanel section="image" sourcePath="/c/img.lime" />);
    const banner = await screen.findByRole("button", { name: "Linux version 6.8.0-test" });
    expect(api.getImageBanner).toHaveBeenCalledWith(VIEW);
    expect(api.probeImage).toHaveBeenCalledWith("/c/img.lime", false, undefined);
    fireEvent.click(banner);
    await waitFor(() => expect(useAppStore.getState().hexFocus).toEqual({
      dumpPath: VIEW, view: "vas", offset: 0x800, length: 25, restoreSelection: true,
    }));
    expect(client.postJson).toHaveBeenCalledWith("/api/image/hex-target", {
      view_path: VIEW, space: "kernel_va", address: "0xffffffff8dbb2600", capture_id: SHA, length: 25,
    });
    useAppStore.getState().setHexFocus(null);
  });

  it("automatically focuses a newly opened kernel banner even without the image sidebar", async () => {
    api.getImageBanner.mockResolvedValue({
      banner: "Linux version 6.8.0-test", length: 25,
      location: { space: "kernel_va", value: "0xffffffff8dbb2600", capture_id: SHA },
    });
    client.postJson.mockResolvedValue({
      view_path: VIEW, view: "vas", kind: "kernel", source_kind: "kernel", offset: 0x800, length: 25,
    });
    recordViewDescriptor(VIEW, { view: "kernel", profile: { isf: "p.json" } });
    addMdviewDump();
    const mounted = render(<KernelBannerFocus activePath={VIEW} />);
    await waitFor(() => expect(useAppStore.getState().hexFocus?.dumpPath).toBe(VIEW));
    expect(useImageStore.getState().pendingBannerView).toBe("");
    mounted.rerender(<KernelBannerFocus activePath="/c/other.mdview" />);
    mounted.rerender(<KernelBannerFocus activePath={VIEW} />);
    expect(client.postJson).toHaveBeenCalledTimes(1);
  });

  it("a profile-less view opened elsewhere: no request, the profile note", async () => {
    client.previewImport.mockResolvedValue(preview("kernel", false));
    addMdviewDump();
    render(<ImagePanel />);
    expect(await screen.findByTestId("processes-need-profile")).toBeInTheDocument();
    expect(client.previewImport).toHaveBeenCalledWith(VIEW);
    expect(api.listImageProcesses).not.toHaveBeenCalled();
  });

  it("a physical view: no request, the kernel-view note", async () => {
    client.previewImport.mockResolvedValue(preview("physical", false));
    addMdviewDump();
    render(<ImagePanel />);
    expect(await screen.findByTestId("processes-need-kernel-view")).toBeInTheDocument();
    expect(api.listImageProcesses).not.toHaveBeenCalled();
  });

  it("a profiled kernel view lists processes", async () => {
    client.previewImport.mockResolvedValue(preview("kernel", true));
    addMdviewDump();
    render(<ImagePanel />);
    await waitFor(() => expect(api.listImageProcesses).toHaveBeenCalledWith(VIEW));
  });

  it("a profiled process view lists processes", async () => {
    client.previewImport.mockResolvedValue(preview("process", true));
    addMdviewDump();
    render(<ImagePanel />);
    await waitFor(() => expect(api.listImageProcesses).toHaveBeenCalledWith(VIEW));
  });

  it("while the facts load nothing is requested and a quiet status shows", async () => {
    let settle!: (p: ImportPreview) => void;
    client.previewImport.mockReturnValue(new Promise<ImportPreview>((r) => { settle = r; }));
    addMdviewDump();
    render(<ImagePanel />);
    await waitFor(() => expect(client.previewImport).toHaveBeenCalled());
    expect(screen.getByText("Listing processes...")).toBeInTheDocument();
    expect(api.listImageProcesses).not.toHaveBeenCalled();
    await act(async () => { settle(preview("kernel", true)); });
    await waitFor(() => expect(api.listImageProcesses).toHaveBeenCalledTimes(1));
  });

  it("a failed facts request falls back to asking, and kernel_view_required becomes the note", async () => {
    client.previewImport.mockRejectedValue(new Error("offline"));
    api.listImageProcesses.mockRejectedValue(
      new Error(JSON.stringify({ error: "x", code: "kernel_view_required" })));
    addMdviewDump();
    render(<ImagePanel />);
    await waitFor(() => expect(api.listImageProcesses).toHaveBeenCalledWith(VIEW));
    expect(await screen.findByTestId("processes-need-profile")).toBeInTheDocument();
    expect(screen.queryByTestId("image-error")).toBeNull();
  });

  it("the panel-primed flag is a fast path that skips the wait", async () => {
    client.previewImport.mockReturnValue(new Promise(() => {}));
    useImageStore.setState({ kernelViewPath: VIEW });
    useImageStore.getState().setViewHasProfile(VIEW, true);
    render(<ImagePanel />);
    await waitFor(() => expect(api.listImageProcesses).toHaveBeenCalledWith(VIEW));
  });
});

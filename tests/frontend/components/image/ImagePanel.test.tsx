import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import "@/i18n";

import { stubVirtualizerLayout } from "../../helpers/virtualizer";
import type { ProcessRow } from "@/api/image";
import { useAppStore } from "@/stores/app-store";
import { useDumpStore } from "@/stores/dump-store";
import { useImageStore } from "@/stores/image-store";

const api = vi.hoisted(() => ({
  probeImage: vi.fn(),
  startProfileJob: vi.fn(),
  cancelImageJob: vi.fn(),
  startOpenViewJob: vi.fn(),
  startExtractProcessJob: vi.fn(),
  listImageProcesses: vi.fn(),
  getImageBanner: vi.fn(),
}));
vi.mock("@/api/image", () => api);
const previewImport = vi.hoisted(() => vi.fn());
vi.mock("@/api/client", () => ({
  previewImport,
  getPathInfo: vi.fn(async () => ({ file_size: 123 })),
  // The RAM map's own requests stay in flight: only whether it opens is tested here.
  request: vi.fn(() => new Promise(() => {})),
  readableFailure: (e: unknown) => {
    const raw = e instanceof Error ? e.message : String(e);
    try { return (JSON.parse(raw) as { error: string }).error; } catch { return raw; }
  },
}));

// Capture each job's callbacks so the test can play the WebSocket.
type TaskCallbacks = Record<string, (...args: unknown[]) => void>;
const ws = vi.hoisted(() => ({ calls: [] as { taskId: string | null; cbs: TaskCallbacks }[] }));
vi.mock("@/hooks/useTaskProgress", () => ({
  useTaskProgress: (taskId: string | null, cbs: TaskCallbacks) => { ws.calls.push({ taskId, cbs }); },
}));

const { ImagePanel } = await import("@/components/image/ImagePanel");

const row = (pid: number, comm: string): ProcessRow => ({
  pid, ppid: 1, comm, uid: 0, has_mm: true, task_offset: pid * 16,
  location: { space: "kernel_va", value: pid * 16, capture_id: "c" },
});
const PROBE = {
  image: "/img.lime", size: 2 * 1024 ** 3, physical_layer_chain: ["LimeLayer"],
  image_sha256: null, profile: { status: "missing" }, versions: { volatility3: "2.5", pakunoda: null },
};

/** Fire the callbacks of the latest render that is subscribed to `taskId`. */
const task = (taskId: string) =>
  [...ws.calls].reverse().find((c) => c.taskId === taskId)!.cbs;

beforeEach(() => {
  stubVirtualizerLayout(400, 240);
  Object.values(api).forEach((m) => m.mockReset());
  ws.calls.length = 0;
  previewImport.mockReset();
  previewImport.mockRejectedValue(new Error("no facts"));
  useDumpStore.getState().clearAll();
  useImageStore.getState().reset();
  useImageStore.setState({ imagePath: "/img.lime" });
  api.probeImage.mockResolvedValue(PROBE);
  api.getImageBanner.mockResolvedValue({ banner: null });
  api.listImageProcesses.mockResolvedValue({ processes: [row(30, "sshd"), row(2, "kthreadd"), row(1, "systemd")] });
});

// What the backend's ViewDescriptor.to_dict() sends: `profile` only when the view has one.
const PROFILED = { image: "/img.lime", image_sha256: "c", view: "kernel",
  profile: { isf: "/x.isf.json", sha256: null, origin: "explicit" } };
const PROFILE_LESS = { image: "/img.lime", image_sha256: "c", view: "kernel",
  paging: { pgd_phys: 44089344, arch: "x86_64", va_bits: 48, page_size: 4096 } };

describe("ImagePanel", () => {
  it("renders the probe card", async () => {
    render(<ImagePanel />);
    expect(await screen.findByTestId("probe-format")).toHaveTextContent("LimeLayer");
    expect(screen.getByTestId("probe-size")).toHaveTextContent("2.0 GiB");
    expect(screen.getByTestId("probe-sha")).toHaveTextContent("not hashed yet");
    expect(screen.getByTestId("probe-profile")).toHaveTextContent("No kernel profile found");
    expect(api.probeImage).toHaveBeenCalledWith("/img.lime", false, undefined);
  });

  it("keeps scanned banners when the ISF changes and the image is re-probed", async () => {
    const BANNER = "Linux version 5.14.0 (builder) #1 SMP";
    api.probeImage.mockImplementation(async (_p: string, banners: boolean) =>
      (banners ? { ...PROBE, banners: [BANNER] } : PROBE));
    render(<ImagePanel />);
    await screen.findByTestId("probe-format");
    fireEvent.click(screen.getByRole("button", { name: "Scan banners" }));
    await waitFor(() => expect(screen.getByTestId("probe-banner")).toHaveTextContent(BANNER));
    act(() => { useImageStore.setState({ isfPath: "/k.isf.json" }); });
    await waitFor(() => expect(api.probeImage).toHaveBeenLastCalledWith("/img.lime", false, "/k.isf.json"));
    expect(screen.getByTestId("probe-banner")).toHaveTextContent(BANNER);
  });

  it("shows the scanned banner again when the panel is unmounted and reopened", async () => {
    const BANNER = "Linux version 5.14.0 (builder) #1 SMP";
    api.probeImage.mockImplementation(async (_p: string, banners: boolean) =>
      (banners ? { ...PROBE, banners: [BANNER] } : PROBE));
    const first = render(<ImagePanel />);
    await screen.findByTestId("probe-format");
    fireEvent.click(screen.getByRole("button", { name: "Scan banners" }));
    await waitFor(() => expect(screen.getByTestId("probe-banner")).toHaveTextContent(BANNER));
    first.unmount();
    render(<ImagePanel />);
    expect(screen.getByTestId("probe-banner")).toHaveTextContent(BANNER);
    await waitFor(() => expect(api.probeImage).toHaveBeenCalledTimes(3));
    expect(screen.getByTestId("probe-banner")).toHaveTextContent(BANNER);
    expect(useImageStore.getState().probes["/img.lime"]?.banners).toEqual([BANNER]);
  });

  it("renders a backend CapabilityError as text with the install hint", async () => {
    api.probeImage.mockRejectedValue(new Error(JSON.stringify({
      error: 'volatility3 is not installed (pip install "memdiver[image]")', code: "x",
    })));
    render(<ImagePanel />);
    const alert = await screen.findByTestId("image-error");
    expect(alert).toHaveTextContent("volatility3 is not installed");
    expect(alert).toHaveTextContent("memdiver[image]");
    expect(alert.textContent).not.toContain("{");
  });

  it("shows profile progress and the resulting ISF", async () => {
    api.startProfileJob.mockResolvedValue({ task_id: "tp", status: "pending" });
    render(<ImagePanel />);
    await screen.findByTestId("probe-format");
    fireEvent.click(screen.getByRole("button", { name: "Extract profile with pakunoda" }));
    await waitFor(() => expect(screen.getByTestId("profile-progress")).toBeInTheDocument());
    await waitFor(() => expect(ws.calls.some((c) => c.taskId === "tp")).toBe(true));
    act(() => task("tp").onProgress(0.5, "mapping", {}));
    expect(screen.getByTestId("profile-progress")).toHaveTextContent("mapping 50%");
    act(() => task("tp").onDone({ extra: { isf: "/cache/k.json", image: "/img.lime", image_sha256: "s" } }));
    expect(await screen.findByTestId("profile-done")).toHaveTextContent("/cache/k.json");
  });

  describe("pakunoda third-party link", () => {
    const PAKUNODA_REPO = "https://github.com/monkeywave/pakunoda";
    const profileButton = () => screen.getByRole("button", { name: "Extract profile with pakunoda" });

    it("links the pakunoda repo in a new tab, with a third-party hover note", async () => {
      render(<ImagePanel />);
      await screen.findByTestId("probe-format");
      const link = screen.getByTestId("pakunoda-link");
      expect(link).toHaveAttribute("href", PAKUNODA_REPO);
      expect(link).toHaveAttribute("target", "_blank");
      expect(link.getAttribute("rel")).toContain("noopener");
      expect(link.getAttribute("title")).toContain("third-party");
      expect(link).toHaveTextContent("pakunoda");
      expect(screen.getByRole("link", { name: "pakunoda" })).toBe(link);
    });

    it("keeps the visible label inside the accessible name of the button", async () => {
      render(<ImagePanel />);
      await screen.findByTestId("probe-format");
      expect(profileButton()).toHaveTextContent("Extract profile");
      expect(profileButton()).toHaveAccessibleName(expect.stringContaining("Extract profile"));
    });

    it("places the link beside the button, never inside it", async () => {
      render(<ImagePanel />);
      await screen.findByTestId("probe-format");
      const link = screen.getByTestId("pakunoda-link");
      expect(profileButton().contains(link)).toBe(false);
      expect(link.closest("button")).toBeNull();
      expect(profileButton().parentElement?.contains(link)).toBe(true);
    });

    it("clicking the link does not start the profile job; the button still does", async () => {
      api.startProfileJob.mockResolvedValue({ task_id: "tl", status: "pending" });
      render(<ImagePanel />);
      await screen.findByTestId("probe-format");
      fireEvent.click(screen.getByTestId("pakunoda-link"));
      expect(api.startProfileJob).not.toHaveBeenCalled();
      fireEvent.click(profileButton());
      await waitFor(() => expect(api.startProfileJob).toHaveBeenCalledTimes(1));
      expect(api.startProfileJob).toHaveBeenCalledWith("/img.lime", undefined);
    });
  });

  it("shows the pakunoda stage and elapsed time on an indeterminate bar", async () => {
    api.startProfileJob.mockResolvedValue({ task_id: "ts", status: "pending" });
    render(<ImagePanel />);
    await screen.findByTestId("probe-format");
    fireEvent.click(screen.getByRole("button", { name: "Extract profile with pakunoda" }));
    await waitFor(() => expect(ws.calls.some((c) => c.taskId === "ts")).toBe(true));
    act(() => task("ts").onProgress(0, "symbols", { extra: { pakunoda_stage: "symbols", elapsed_s: 4.26 } }));
    expect(screen.getByTestId("profile-progress-text")).toHaveTextContent("Stage: symbols · 4.3 s");
    const bar = screen.getByRole("progressbar", { name: "Extracting profile..." });
    expect(bar).toHaveAttribute("aria-busy", "true");
    expect(bar).not.toHaveAttribute("aria-valuenow");
  });

  it("cancels the profile job and shows the cancelled state", async () => {
    api.startProfileJob.mockResolvedValue({ task_id: "tc", status: "pending" });
    api.cancelImageJob.mockResolvedValue({ task_id: "tc", cancelled: true });
    render(<ImagePanel />);
    await screen.findByTestId("probe-format");
    fireEvent.click(screen.getByRole("button", { name: "Extract profile with pakunoda" }));
    await waitFor(() => expect(ws.calls.some((c) => c.taskId === "tc")).toBe(true));
    fireEvent.click(await screen.findByRole("button", { name: "Cancel" }));
    expect(screen.getByRole("button", { name: "Cancel" })).toBeDisabled();
    await waitFor(() => expect(api.cancelImageJob).toHaveBeenCalledWith("tc"));
    expect(await screen.findByTestId("profile-cancelled")).toHaveTextContent("Profile extraction cancelled");
    expect(screen.queryByTestId("image-error")).toBeNull();
    expect(screen.getByRole("button", { name: "Extract profile with pakunoda" })).toBeEnabled();
  });

  it("treats a terminal 'cancelled' error event as cancelled, not failed", async () => {
    api.startProfileJob.mockResolvedValue({ task_id: "te", status: "pending" });
    render(<ImagePanel />);
    await screen.findByTestId("probe-format");
    fireEvent.click(screen.getByRole("button", { name: "Extract profile with pakunoda" }));
    await waitFor(() => expect(ws.calls.some((c) => c.taskId === "te")).toBe(true));
    act(() => task("te").onError("cancelled", {}));
    expect(await screen.findByTestId("profile-cancelled")).toBeInTheDocument();
    expect(screen.queryByTestId("image-error")).toBeNull();
  });

  it("opens the kernel view in the workspace and lists processes, filter + sort", async () => {
    api.startOpenViewJob.mockResolvedValue({ task_id: "tk", status: "pending" });
    useImageStore.setState({ caseDir: "mycase" });
    render(<ImagePanel />);
    fireEvent.click(screen.getByText("Open kernel view"));
    await waitFor(() => expect(api.startOpenViewJob).toHaveBeenCalledWith(
      { image_path: "/img.lime", view: "kernel", pid: undefined, isf: undefined, case_dir: "mycase" }));
    await waitFor(() => expect(ws.calls.some((c) => c.taskId === "tk")).toBe(true));
    act(() => task("tk").onDone({ extra: { view_path: "/cases/k.mdview", capture_id: "c", descriptor: PROFILED } }));

    await waitFor(() => expect(useDumpStore.getState().dumps.map((d) => d.path)).toEqual(["/cases/k.mdview"]));
    expect(useDumpStore.getState().dumps[0].format).toBe("raw");
    await waitFor(() => expect(api.listImageProcesses).toHaveBeenCalledWith("/cases/k.mdview"));

    const pids = () => screen.getAllByTestId("process-row").map((r) => within(r).getAllByText(/./)[0].textContent);
    await waitFor(() => expect(pids()).toEqual(["1", "2", "30"]));
    fireEvent.click(screen.getByTestId("sort-comm"));
    expect(pids()).toEqual(["2", "30", "1"]); // kthreadd, sshd, systemd
    fireEvent.click(screen.getByTestId("sort-pid"));
    fireEvent.change(screen.getByLabelText("Filter by pid or name"), { target: { value: "ssh" } });
    expect(pids()).toEqual(["30"]);
  });

  it("switches process inventories and lets the user inspect and dismiss differences", async () => {
    useImageStore.setState({ kernelViewPath: "/cases/k.mdview" });
    api.listImageProcesses.mockImplementation(async (_view, _limit, source) => ({
      processes: source === "psscan" ? [row(1, "systemd"), row(46, "other")] : [row(1, "systemd")],
    }));
    render(<ImagePanel section="processes" />);
    await screen.findByTestId("process-row");
    fireEvent.change(screen.getByLabelText("Process source"), { target: { value: "psscan" } });
    await waitFor(() => expect(screen.getAllByTestId("process-row")).toHaveLength(2));
    expect(api.listImageProcesses).toHaveBeenCalledWith("/cases/k.mdview", undefined, "psscan");
    fireEvent.click(screen.getByText(/Cross-check with pslist/));
    expect(screen.getByText("Only in psscan")).toBeVisible();
    fireEvent.click(screen.getByRole("button", { name: "Dismiss" }));
    expect(screen.queryByText(/Cross-check with pslist/)).not.toBeInTheDocument();
  });

  it("compares all four inventories and distinguishes incomplete results from missing processes", async () => {
    useImageStore.setState({ kernelViewPath: "/cases/k.mdview" });
    api.listImageProcesses.mockImplementation(async (_view, _limit, source) => {
      if (source === "pidhashtable") throw new Error("unavailable");
      const processes = source === "psscan" ? [row(1, "systemd"), row(46, "scan-only")] : [row(1, "systemd")];
      return { processes, count: processes.length };
    });
    render(<ImagePanel section="processes" />);
    fireEvent.click(await screen.findByRole("button", { name: "Process cross-check" }));
    const dialog = within(screen.getByRole("dialog", { name: "Process cross-check" }));
    const discrepant = await dialog.findByRole("row", { name: /46 scan-only/ });
    expect(within(discrepant).getByText("Unknown")).toBeInTheDocument();
    expect(within(discrepant).getAllByText("Missing")).toHaveLength(2);
    expect(dialog.getByRole("row", { name: /1 systemd/ })).toBeInTheDocument();
    fireEvent.click(dialog.getByRole("button", { name: /Only disagreements/ }));
    expect(dialog.queryByRole("row", { name: /1 systemd/ })).not.toBeInTheDocument();
    expect(discrepant).toBeInTheDocument();
    const filter = dialog.getByRole("searchbox", { name: "Filter rows" });
    fireEvent.change(filter, { target: { value: "systemd" } });
    expect(dialog.queryByRole("row", { name: /46 scan-only/ })).not.toBeInTheDocument();
    expect(dialog.getByRole("button", { name: "Export" })).toBeDisabled();
    fireEvent.change(filter, { target: { value: "46" } });
    expect(dialog.getByRole("row", { name: /46 scan-only/ })).toBeInTheDocument();
    api.listImageProcesses.mockClear();
    fireEvent.click(dialog.getByRole("button", { name: "Re-run" }));
    expect(await dialog.findByRole("row", { name: /46 scan-only/ })).toBeInTheDocument();
    expect(api.listImageProcesses).toHaveBeenCalledTimes(4);
  });

  it("process row opens a process view and registers the descriptor", async () => {
    api.probeImage.mockResolvedValue({ ...PROBE, profile: { status: "found" } });
    useImageStore.setState({ kernelViewPath: "/cases/k.mdview" });
    api.startOpenViewJob.mockResolvedValue({ task_id: "tv", status: "pending" });
    render(<ImagePanel />);
    await screen.findAllByTestId("process-row");
    fireEvent.click(screen.getByLabelText("Open process view 30"));
    await waitFor(() => expect(api.startOpenViewJob).toHaveBeenCalledWith(
      expect.objectContaining({ view: "process", pid: 30 })));
    await waitFor(() => expect(ws.calls.some((c) => c.taskId === "tv")).toBe(true));
    act(() => task("tv").onDone({ extra: { view_path: "/cases/p30.mdview", capture_id: "c", descriptor: PROFILED } }));
    // Registered as an image sub-view synchronously, BEFORE the view opens in the workspace.
    expect(useImageStore.getState().imageSubViews["/cases/p30.mdview"]).toEqual(
      { pid: 30, comm: "sshd", sourceView: "/cases/k.mdview", origin: "processes", imagePath: "/img.lime" });
    await waitFor(() => expect(useDumpStore.getState().dumps[0]?.path).toBe("/cases/p30.mdview"));
    expect(useDumpStore.getState().activeDumpId).toBe(useDumpStore.getState().dumps[0].id);
  });

  it("in a process sub-view the process list keeps reading the kernel view and lists the open views", async () => {
    api.probeImage.mockResolvedValue({ ...PROBE, profile: { status: "found" } });
    useImageStore.setState({ kernelViewPath: "/cases/k.mdview" });
    useImageStore.getState().setViewHasProfile("/cases/k.mdview", true);
    useImageStore.getState().addImageSubView("/cases/p30.mdview",
      { pid: 30, comm: "sshd", sourceView: "/cases/k.mdview", origin: "processes" });
    const id = useDumpStore.getState().addDump({ path: "/cases/p30.mdview", name: "p30.mdview", size: 1, format: "raw" });
    useDumpStore.getState().setActiveDump(id);
    render(<ImagePanel section="processes" />);
    await screen.findAllByTestId("process-row");
    expect(api.listImageProcesses).toHaveBeenCalledWith("/cases/k.mdview");
    expect(api.listImageProcesses).not.toHaveBeenCalledWith("/cases/p30.mdview");
    expect(within(screen.getByTestId("open-process-views")).getByText("PID 30 sshd")).toBeInTheDocument();
  });

  it("on the physical view the process list reads the tools view (the profiled kernel view)", async () => {
    useImageStore.setState({ kernelViewPath: "/cases/k.mdview" });
    useImageStore.getState().setViewHasProfile("/cases/k.mdview", true);
    const id = useDumpStore.getState().addDump({ path: "/cases/phys.mdview", name: "phys.mdview", size: 1, format: "raw" });
    useDumpStore.getState().setActiveDump(id);
    render(<ImagePanel section="processes" toolsView="/cases/k.mdview" />);
    await screen.findAllByTestId("process-row");
    expect(api.listImageProcesses).toHaveBeenCalledWith("/cases/k.mdview");
    expect(api.listImageProcesses).not.toHaveBeenCalledWith("/cases/phys.mdview");
  });

  it("a Show-in-RAM-Map request opens the kernel view's RAM map and is consumed", async () => {
    useImageStore.setState({ kernelViewPath: "/cases/k.mdview" });
    useImageStore.getState().requestRamMap("/cases/k.mdview", "0x3a2b1000");
    render(<ImagePanel section="processes" />);
    expect(await screen.findByRole("region", { name: "RAM map" })).toBeInTheDocument();
    await waitFor(() => expect(useImageStore.getState().ramMapRequest).toBeNull());
  });

  it("an opened physical view is remembered for the breadcrumb, and is no sub-view", async () => {
    api.startOpenViewJob.mockResolvedValue({ task_id: "tp", status: "pending" });
    render(<ImagePanel section="image" />);
    fireEvent.click(await screen.findByRole("button", { name: "Open physical view" }));
    await waitFor(() => expect(ws.calls.some((c) => c.taskId === "tp")).toBe(true));
    act(() => task("tp").onDone({ extra: { view_path: "/cases/phys.mdview", capture_id: "c",
      descriptor: { image: "/img.lime", image_sha256: "c", view: "physical" } } }));
    expect(useImageStore.getState().physicalViewPath).toBe("/cases/phys.mdview");
    expect(useImageStore.getState().imageSubViews).toEqual({});
  });

  it("extract chains open-view into extract-process and shows the result", async () => {
    api.probeImage.mockResolvedValue({ ...PROBE, profile: { status: "found" } });
    useImageStore.setState({ kernelViewPath: "/cases/k.mdview" });
    api.startOpenViewJob.mockResolvedValue({ task_id: "tv", status: "pending" });
    api.startExtractProcessJob.mockResolvedValue({ task_id: "tx", status: "pending" });
    render(<ImagePanel />);
    await screen.findAllByTestId("process-row");
    fireEvent.click(screen.getByLabelText("Extract to .msl 30"));
    await waitFor(() => expect(ws.calls.some((c) => c.taskId === "tv")).toBe(true));
    act(() => task("tv").onDone({ extra: { view_path: "/cases/p30.mdview", capture_id: "c", descriptor: PROFILED } }));
    await waitFor(() => expect(api.startExtractProcessJob).toHaveBeenCalledWith("/cases/p30.mdview", "/cases/p30.msl"));
    await waitFor(() => expect(ws.calls.some((c) => c.taskId === "tx")).toBe(true));
    act(() => task("tx").onProgress(0.25, null, {}));
    expect(screen.getByTestId("extract-progress")).toHaveTextContent("25%");
    act(() => task("tx").onDone({ extra: { view_path: "/cases/p30.mdview", output_path: "/cases/p30.msl", pid: 30, regions_written: 12, captured_bytes: 1 } }));
    const result = await screen.findByTestId("extract-result");
    expect(result).toHaveTextContent("Extracted 12 regions to /cases/p30.msl");
    fireEvent.click(within(result).getByText("Open"));
    await waitFor(() => expect(useDumpStore.getState().dumps.at(-1)?.format).toBe("msl"));
    expect(useDumpStore.getState().dumps.some((d) => d.path === "/cases/p30.mdview")).toBe(false);
  });

  it.each([
    "Open process view 30",
    "Extract to .msl 30",
  ])("uses the active descriptor for %s despite another image in settings", async (action) => {
    const kernel = "/cases/b/kernel.mdview";
    useAppStore.setState({ inputPath: kernel, inputMode: "file" });
    useImageStore.setState({
      imagePath: "/a.lime",
      isfPath: "/a.isf.json",
      caseDir: "/cases/a",
      kernelViewPath: "/cases/a/kernel.mdview",
      viewHasProfile: { [kernel]: true },
    });
    api.startOpenViewJob.mockResolvedValue({ task_id: "tv", status: "pending" });

    render(<ImagePanel section="processes" sourcePath="/b.lime" />);
    await screen.findAllByTestId("process-row");
    expect(api.listImageProcesses).toHaveBeenCalledWith(kernel);
    fireEvent.click(screen.getByLabelText(action));
    expect(api.startOpenViewJob).toHaveBeenCalledWith({ view_path: kernel, view: "process", pid: 30 });
    useAppStore.setState({ inputPath: "", inputMode: "dataset" });
  });

  it("shows a failed job as a readable error", async () => {
    api.startOpenViewJob.mockRejectedValue(new Error(JSON.stringify({ error: "image not found: /img.lime" })));
    render(<ImagePanel />);
    await screen.findByTestId("probe-format");
    fireEvent.click(screen.getByText("Open physical view"));
    expect(await screen.findByTestId("image-error")).toHaveTextContent("image not found: /img.lime");
  });

  it("a profile-less view (descriptor WITHOUT a profile key, as the backend sends it) lists no processes", async () => {
    api.listImageProcesses.mockClear();
    api.startOpenViewJob.mockResolvedValue({ task_id: "tn", status: "pending" });
    useImageStore.setState({ caseDir: "mycase" });
    render(<ImagePanel />);
    fireEvent.click(screen.getByText("Open kernel view"));
    await waitFor(() => expect(ws.calls.some((c) => c.taskId === "tn")).toBe(true));
    act(() => task("tn").onDone({ extra: { view_path: "/cases/n.mdview", capture_id: "c", descriptor: PROFILE_LESS } }));
    await waitFor(() => expect(useDumpStore.getState().dumps.map((d) => d.path)).toEqual(["/cases/n.mdview"]));
    expect(await screen.findByTestId("processes-need-profile")).toBeInTheDocument();
    expect(api.listImageProcesses).not.toHaveBeenCalledWith("/cases/n.mdview");
  });

  it("probes a typed path only once it has rested, never per keystroke", async () => {
    render(<ImagePanel />);
    await screen.findByTestId("probe-format");
    api.probeImage.mockClear();
    const input = screen.getByTestId("image-path-input");
    fireEvent.change(input, { target: { value: "/b" } });
    fireEvent.change(input, { target: { value: "/b.lime" } });
    await waitFor(() => expect(api.probeImage).toHaveBeenCalledWith("/b.lime", false, undefined));
    expect(api.probeImage).toHaveBeenCalledTimes(1);
  });

  it("drops a late probe answer for an older request", async () => {
    let resolveOld: (v: unknown) => void = () => {};
    api.probeImage.mockImplementationOnce(() => new Promise((r) => { resolveOld = r; }));
    api.probeImage.mockRejectedValueOnce(new Error('{"error":"newer failure"}'));
    render(<ImagePanel />);
    act(() => { useImageStore.setState({ isfPath: "/x.isf.json" }); });
    expect(await screen.findByText("newer failure")).toBeInTheDocument();
    await act(async () => { resolveOld(PROBE); });
    expect(screen.queryByTestId("probe-format")).not.toBeInTheDocument();
    expect(screen.getByText("newer failure")).toBeInTheDocument();
  });
});

describe("ImagePanel profile adoption", () => {
  const FOUND = { status: "found", isf: "/cache/pakunoda.isf.json", origin: "pakunoda", image: "/img.lime", image_sha256: "s" };
  const factsOf = (hasProfile: boolean) => ({ view: {
    kind: "kernel", pid: null, capture_id: null, view_path: "", has_profile: hasProfile,
    profile: hasProfile ? { origin: "pakunoda", sha256: null, isf_name: "pakunoda.isf.json" } : null,
    paging: null, image_path: "/img.lime", image_sha256: "s" } });
  const runExtractStarted = async () => {
    api.startProfileJob.mockResolvedValue({ task_id: "tp", status: "pending" });
    fireEvent.click(await screen.findByRole("button", { name: "Extract profile with pakunoda" }));
    await waitFor(() => expect(ws.calls.some((c) => c.taskId === "tp")).toBe(true));
  };
  const runExtract = async () => {
    await runExtractStarted();
    act(() => task("tp").onDone({ extra: FOUND }));
  };
  const openKernelView = (view: string, hasProfile: boolean) => {
    previewImport.mockResolvedValue(factsOf(hasProfile));
    useAppStore.setState({ inputPath: view, inputMode: "file" });
    api.startOpenViewJob.mockResolvedValue({ task_id: "tv", status: "pending" });
  };
  afterEach(() => useAppStore.setState({ inputPath: "", inputMode: "dataset" }));

  it("stores the found profile, syncs the ISF input and reopens a profile-less kernel view with it", async () => {
    openKernelView("/cases/lacking.mdview", false);
    render(<ImagePanel />);
    await runExtract();
    await waitFor(() => expect(useImageStore.getState().isfPath).toBe(FOUND.isf));
    expect(screen.getByTestId("isf-input")).toHaveValue(FOUND.isf);
    await waitFor(() => expect(api.startOpenViewJob).toHaveBeenCalledWith(
      expect.objectContaining({ image_path: "/img.lime", view: "kernel", isf: FOUND.isf })));
  });

  it("does not reopen a kernel view that already has a profile", async () => {
    openKernelView("/cases/has.mdview", true);
    render(<ImagePanel />);
    await screen.findByTestId("profile-in-use");
    await runExtract();
    await waitFor(() => expect(useImageStore.getState().isfPath).toBe(FOUND.isf));
    expect(api.startOpenViewJob).not.toHaveBeenCalled();
  });

  it("ignores a profile result that belongs to an image the user has since left", async () => {
    openKernelView("/cases/switch.mdview", false);
    render(<ImagePanel />);
    await runExtractStarted();
    act(() => useImageStore.getState().setImagePath("/other.lime"));
    act(() => task("tp").onDone({ extra: FOUND }));
    expect(useImageStore.getState().isfPath).toBe("");
    expect(api.startOpenViewJob).not.toHaveBeenCalled();
  });

  it("an explicit Extract on a deliberate no-profile view opens a profiled kernel view and keeps the old one", async () => {
    openKernelView("/cases/walk.mdview", false);
    useImageStore.setState({ kernelViewPath: "/cases/walk.mdview" });
    useDumpStore.getState().addDump({ path: "/cases/walk.mdview", name: "walk", format: "mdview", size: 1 } as never);
    render(<ImagePanel />);
    await runExtract();
    await waitFor(() => expect(api.startOpenViewJob).toHaveBeenCalledWith(
      expect.objectContaining({ view: "kernel", isf: FOUND.isf, image_path: "/img.lime" })));
    await waitFor(() => expect(ws.calls.some((c) => c.taskId === "tv")).toBe(true));
    act(() => task("tv").onDone({ extra: { view_path: "/cases/profiled.mdview", capture_id: "c", descriptor: PROFILED } }));
    await waitFor(() => expect(useImageStore.getState().kernelViewPath).toBe("/cases/profiled.mdview"));
    expect(useDumpStore.getState().dumps.some((d) => d.path === "/cases/walk.mdview")).toBe(true);
  });

  it("does not reopen a view that belongs to a different image", async () => {
    openKernelView("/cases/foreign.mdview", false);
    previewImport.mockResolvedValue({ view: { ...factsOf(false).view, image_path: "/elsewhere.lime" } });
    render(<ImagePanel />);
    await runExtract();
    await waitFor(() => expect(useImageStore.getState().isfPath).toBe(FOUND.isf));
    expect(api.startOpenViewJob).not.toHaveBeenCalled();
  });

  it("keeps the user's explicit ISF when the job resolves another profile", async () => {
    openKernelView("/cases/explicit.mdview", false);
    useImageStore.setState({ isfPath: "/mine.isf.json" });
    render(<ImagePanel />);
    await runExtract();
    await waitFor(() => expect(api.probeImage).toHaveBeenCalledTimes(2));
    expect(useImageStore.getState().isfPath).toBe("/mine.isf.json");
    expect(screen.getByTestId("isf-input")).toHaveValue("/mine.isf.json");
  });

  it("says the cached profile was built with pakunoda", async () => {
    api.probeImage.mockResolvedValue({ ...PROBE, profile: {
      status: "found", origin: "cache", isf: "/c/p.json", details: { cached_origin: "pakunoda" } } });
    openKernelView("/cases/built.mdview", true);
    previewImport.mockResolvedValue({ view: { ...factsOf(true).view, profile: {
      origin: "cache", sha256: null, isf_name: "pakunoda.isf.json" } } });
    render(<ImagePanel />);
    expect(await screen.findByTestId("probe-profile")).toHaveTextContent("Found (cache, built with pakunoda)");
    expect(await screen.findByTestId("profile-in-use")).toHaveTextContent("(cache, built with pakunoda)");
  });

  it("shows the profile in use from the view's facts", async () => {
    openKernelView("/cases/facts-yes.mdview", true);
    render(<ImagePanel />);
    expect(await screen.findByTestId("profile-in-use")).toHaveTextContent("Profile in use: pakunoda.isf.json (pakunoda)");
  });

  it("says so when the view has no profile", async () => {
    openKernelView("/cases/facts-no.mdview", false);
    render(<ImagePanel />);
    expect(await screen.findByTestId("profile-in-use")).toHaveTextContent("No profile in this view");
  });
});

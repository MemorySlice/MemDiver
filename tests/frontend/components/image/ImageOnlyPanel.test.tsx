import { beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import "@/i18n";

import { useDiscoverJobStore } from "@/stores/discover-job-store";
import { useImageStore } from "@/stores/image-store";
import { useSelectionStore } from "@/stores/selection-store";
import { useSettingsStore } from "@/stores/settings-store";

const vol3Api = vi.hoisted(() => ({ execVol3OnView: vi.fn() }));
vi.mock("@/api/vol3", async (orig) => ({ ...(await orig<typeof import("@/api/vol3")>()), ...vol3Api }));
const client = vi.hoisted(() => ({ previewImport: vi.fn() }));
vi.mock("@/api/client", async (orig) => ({ ...(await orig<typeof import("@/api/client")>()), previewImport: client.previewImport }));
const discoverApi = vi.hoisted(() => ({ startDiscoverJob: vi.fn() }));
vi.mock("@/api/vol3-discover", async (orig) => ({ ...(await orig<typeof import("@/api/vol3-discover")>()), ...discoverApi }));
const imageApi = vi.hoisted(() => ({ cancelImageJob: vi.fn(async () => ({ cancelled: true })) }));
vi.mock("@/api/image", async (orig) => ({ ...(await orig<typeof import("@/api/image")>()), ...imageApi }));
const focusImageLocation = vi.hoisted(() => vi.fn(async () => true));
vi.mock("@/components/image/focus-image-location", () => ({ focusImageLocation, cancelPendingImageFocus: vi.fn() }));
type Cbs = Record<string, (...args: unknown[]) => void>;
const ws = vi.hoisted(() => ({ calls: [] as { taskId: string | null; cbs: Cbs }[] }));
vi.mock("@/hooks/useTaskProgress", () => ({
  useTaskProgress: (taskId: string | null, cbs: Cbs) => { ws.calls.push({ taskId, cbs }); },
}));

const { ImageOnlyPanel } = await import("@/components/image/ImageOnlyPanel");
const { ProcessInventoryProgress } = await import("@/components/image/ProcessInventoryProgress");
const { ProcessInventoryContext, useProcessInventoryController } = await import("@/components/image/useProcessInventory");
const { invalidateImageViewFacts } = await import("@/hooks/useImageViewFacts");

/** The import preview of the view: only its `view.os_family` matters here. */
const previewOf = (os_family: string | null | undefined) => ({ view: { os_family } });
const task = (id: string) => [...ws.calls].reverse().find((c) => c.taskId === id)!.cbs;

const VIEW = "/cases/win/views/win10_x64.image.isf-533a4b71.mdview";
const PSLIST = {
  ok: true, returncode: 0, plugin: "windows.pslist.PsList", image_path: "/w.raw", plugin_dirs: [], symbol_dirs: [],
  args: [], row_count: 4, truncated: false, stderr_tail: "", framework: null, vol_command: "vol ...",
  launcher: null, elapsed_s: 1.2, out_dir: null, output_files: [],
  rows: [
    { PID: 4, PPID: 0, ImageFileName: "System" },
    { PID: 9212, PPID: 1, ImageFileName: "ssh.exe" },
    { PID: 796, PPID: 1, ImageFileName: "ssh.exe" },
    { PID: 5996, PPID: 1, ImageFileName: "ssh.exe" },
  ],
  view: { view_path: VIEW, image_path: "/w.raw", isf: "/k.json.xz", os_family: "windows",
    symbol_source: "view_profile", pid: null, pid_flag: null },
};
const DISCOVERED = {
  differential: { mode: "image" }, sources: [], oracle: {}, key_slots: [], verdict: "recovered",
  verdict_reason: "ok", seconds: 101.8, proven_by: ["ks:chacha20-poly1305+packet-residue"],
  members: [796, 5996, 9212].map((pid) => ({ pid, path: `/s/${pid}.msl`, comm: "ssh.exe", process_pid: pid, proven: [], keys: 2 })),
  synthesis: { status: "done", held_out: 5996, learners: [796, 9212], plugin_path: "/cases/win/vol3/plugins/mine.py",
    result: { held_out_proven: true, recipe: { name: "mine", class_name: "MemDiverSynthMine" } } },
};

const mount = (onProcessPlugin = vi.fn()) => {
  render(<ImageOnlyPanel section="processes" imagePath="/w.raw" viewPath={VIEW}
    onProcessPlugin={onProcessPlugin} />);
  return onProcessPlugin;
};

beforeEach(() => {
  cleanup();
  vol3Api.execVol3OnView.mockReset().mockResolvedValue(PSLIST);
  invalidateImageViewFacts();
  client.previewImport.mockReset().mockResolvedValue(previewOf("windows"));
  discoverApi.startDiscoverJob.mockReset().mockResolvedValue({ task_id: "d1", status: "queued" });
  ws.calls.length = 0;
  useDiscoverJobStore.getState().reset();
  useSelectionStore.getState().setPid(null);
  useImageStore.getState().reset();
  useSettingsStore.getState().resetToDefaults();
  focusImageLocation.mockClear();
  // A stale ISF of another image: the panel must use the view's own (from the listing result).
  useImageStore.getState().setIsfPath("/other/stale.isf.json");
});

describe("ImageOnlyPanel", () => {
  it("lists processes with windows.pslist on the image view, as a job", async () => {
    mount();
    expect(await screen.findAllByTestId("image-only-process-row")).toHaveLength(4);
    expect(vol3Api.execVol3OnView).toHaveBeenCalledTimes(1);
    expect(vol3Api.execVol3OnView).toHaveBeenCalledWith(expect.objectContaining({
      plugin: "windows.pslist.PsList", view_path: VIEW, args: ["--physical"], async: true }));
    expect(screen.getByTestId("image-panel")).toHaveAttribute("data-view-kind", "image");
  });

  it("selects a pid and opens the vol3 picker from a row", async () => {
    const onProcessPlugin = mount();
    const row = (await screen.findAllByTestId("image-only-process-row")).find((r) => r.dataset.pid === "5996")!;
    fireEvent.click(within(row).getByTestId("image-only-run-on-pid"));
    expect(useSelectionStore.getState().pid).toBe(5996);
    expect(onProcessPlugin).toHaveBeenCalledWith("");
  });

  it("can wait for a manual listing and jump to a process record after selecting it", async () => {
    useSettingsStore.getState().updateAnalysis({ autoListImageProcesses: false });
    vol3Api.execVol3OnView.mockResolvedValue({
      ...PSLIST, rows: [{ PID: 4, PPID: 0, ImageFileName: "System", "Offset(P)": "0xe0f32" }],
    });
    const onProcessPlugin = mount();
    const list = screen.getByTestId("image-only-list-processes");
    await waitFor(() => expect(list).toBeEnabled());
    expect(vol3Api.execVol3OnView).not.toHaveBeenCalled();
    fireEvent.click(list);
    const row = await screen.findByTestId("image-only-process-row");
    fireEvent.click(within(row).getByRole("button", { name: /Select process/ }));
    expect(useSelectionStore.getState().pid).toBe(4);
    expect(focusImageLocation).toHaveBeenCalledWith(VIEW, {
      space: "physical", value: String(0xe0f32), capture_id: null,
    });
    fireEvent.contextMenu(row);
    expect(onProcessPlugin).toHaveBeenCalledWith("");
  });

  it("waits for the first process visit and keeps loading after the progress dialog closes", async () => {
    let finish!: (result: typeof PSLIST) => void;
    vol3Api.execVol3OnView.mockReturnValue(new Promise((resolve) => { finish = resolve; }));
    function Preview({ section }: { section: "image" | "processes" }) {
      const inventory = useProcessInventoryController({ viewPath: VIEW, imageOnly: true });
      return <ProcessInventoryContext.Provider value={inventory}>
        <ImageOnlyPanel section={section} imagePath="/w.raw" viewPath={VIEW} />
        <ProcessInventoryProgress />
      </ProcessInventoryContext.Provider>;
    }

    const preview = render(<Preview section="image" />);
    await waitFor(() => expect(client.previewImport).toHaveBeenCalledWith(VIEW));
    expect(vol3Api.execVol3OnView).not.toHaveBeenCalled();
    preview.rerender(<Preview section="processes" />);
    const dialog = await screen.findByRole("dialog", { name: "Loading processes" });
    fireEvent.click(within(dialog).getByRole("button", { name: "Continue in background" }));
    expect(dialog).not.toBeInTheDocument();
    expect(screen.getByTestId("image-only-processes-progress")).toBeVisible();
    await act(async () => finish(PSLIST));
    expect(await screen.findAllByTestId("image-only-process-row")).toHaveLength(4);
    preview.rerender(<Preview section="image" />);
    preview.rerender(<Preview section="processes" />);
    expect(vol3Api.execVol3OnView).toHaveBeenCalledTimes(1);
  });

  it("finds the same-name group and discovers + synthesizes into the view's case", async () => {
    const onProcessPlugin = mount();
    fireEvent.click(await screen.findByTestId("image-only-find-siblings"));
    const group = screen.getByTestId("image-only-group");
    expect(group).toHaveAttribute("data-name", "ssh.exe");
    expect(within(group).getByTestId("image-only-group-pids")).toHaveTextContent("796, 5996, 9212");
    fireEvent.change(within(group).getByTestId("image-only-hold-out"), { target: { value: "5996" } });
    await act(async () => { fireEvent.click(within(group).getByTestId("image-only-discover")); });
    expect(discoverApi.startDiscoverJob).toHaveBeenCalledWith({
      image_path: "/w.raw", isf: "/k.json.xz", comm: "ssh.exe", pids: [796, 5996, 9212], case_dir: "/cases/win",
      synthesize: true, synth_name: "memdiver_discovered", hold_out: 5996, synth_options: { case_dir: "/cases/win" },
    });
    act(() => task("d1").onDone({ extra: DISCOVERED }));
    expect(screen.getByTestId("image-only-discover-verdict")).toHaveAttribute("data-verdict", "recovered");
    expect(screen.getAllByTestId("image-only-discover-member").map((m) => m.dataset.keys)).toEqual(["2", "2", "2"]);
    const synthesis = screen.getByTestId("image-only-synthesis");
    expect(synthesis).toHaveAttribute("data-held-out-proven", "true");
    expect(synthesis).toHaveTextContent("mine.MemDiverSynthMine");
    fireEvent.click(screen.getByTestId("image-only-run-held-out"));
    expect(useSelectionStore.getState().pid).toBe(5996);
    expect(onProcessPlugin).toHaveBeenCalledWith("mine.MemDiverSynthMine");
  });

  it("lists a macOS image with mac.pslist and offers no sibling discovery", async () => {
    client.previewImport.mockResolvedValue(previewOf("mac"));
    vol3Api.execVol3OnView.mockResolvedValue({ ...PSLIST, rows: [{ PID: 1, PPID: 0, COMM: "launchd" }, { PID: 2, PPID: 1, COMM: "launchd" }] });
    mount();
    expect(await screen.findAllByTestId("image-only-process-row")).toHaveLength(2);
    expect(vol3Api.execVol3OnView).toHaveBeenCalledWith(expect.objectContaining({ plugin: "mac.pslist.PsList" }));
    expect(screen.getByTestId("image-only-process-table")).toHaveTextContent("launchd");
    expect(screen.queryByTestId("image-only-find-siblings")).toBeNull();
    expect(screen.getByTestId("image-only-no-discovery")).toHaveTextContent("mac");
  });

  it("does not list processes when the ISF names no known OS", async () => {
    client.previewImport.mockResolvedValue(previewOf(null));
    mount();
    expect(await screen.findByTestId("image-only-no-listing")).toBeInTheDocument();
    expect(vol3Api.execVol3OnView).not.toHaveBeenCalled();
    expect(screen.getByTestId("image-only-list-processes")).toBeDisabled();
  });

  it("reports a failed listing without rows", async () => {
    vol3Api.execVol3OnView.mockResolvedValue({ ...PSLIST, ok: false, rows: [], stderr_tail: "no symbols" });
    mount();
    await waitFor(() => expect(screen.getByTestId("image-only-processes-failed")).toHaveTextContent("no symbols"));
    expect(screen.queryByTestId("image-only-find-siblings")).toBeNull();
  });
});

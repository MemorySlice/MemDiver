import { beforeEach, describe, expect, it, vi } from "vitest";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import "@/i18n";

import { ApiError } from "@/api/client";
import type { Vol3ExecViewResult } from "@/api/vol3";
import { invalidateImageViewFacts } from "@/hooks/useImageViewFacts";
import { useAppStore } from "@/stores/app-store";
import { useDumpStore } from "@/stores/dump-store";
import { useImageStore } from "@/stores/image-store";
import { useSelectionStore } from "@/stores/selection-store";

const api = vi.hoisted(() => ({
  listVol3Plugins: vi.fn(), describeVol3Plugin: vi.fn(), runVol3Plugin: vi.fn(),
  execVol3OnView: vi.fn(), cancelVol3Job: vi.fn(),
}));
vi.mock("@/api/vol3", async (orig) => ({ ...(await orig<typeof import("@/api/vol3")>()), ...api }));
const client = vi.hoisted(() => ({ previewImport: vi.fn(), getPageStates: vi.fn() }));
vi.mock("@/api/client", async (orig) => ({ ...(await orig<typeof import("@/api/client")>()), ...client }));
const ws = vi.hoisted(() => ({ cbs: {} as Record<string, (...a: unknown[]) => void> }));
vi.mock("@/hooks/useTaskProgress", () => ({
  useTaskProgress: (_id: string | null, cbs: Record<string, (...a: unknown[]) => void>) => { ws.cbs = cbs; },
}));
const { Vol3Panel } = await import("@/components/vol3/Vol3Panel");

const KERNEL = "/case/kernel.mdview";
const PROCESS = "/case/pid9945.mdview";
const PSLIST = "linux.pslist.PsList";
const DMCRYPT = "linux.dmcrypt";
const SSH = "memdiver.ssh";

const PLUGINS = [
  { name: PSLIST, description: "Lists the processes", version: "1", pid_argument: "pid", runner: "inprocess", source: "volatility3" },
  { name: DMCRYPT, description: "dm-crypt keys", version: "1", pid_argument: null, runner: "subprocess", source: "memdiver" },
  { name: SSH, description: "ssh keys", version: "1", pid_argument: "pid", runner: "subprocess", source: "memdiver" },
  { name: "case.mine", description: "a case plugin", version: "1", pid_argument: null, runner: "subprocess", source: "case" },
];

const execResult = (over: Partial<Vol3ExecViewResult> = {}): Vol3ExecViewResult => ({
  ok: true, returncode: 0, plugin: DMCRYPT, image_path: "/img.lime", plugin_dirs: [], symbol_dirs: [], args: [],
  rows: [{ Name: "gt_luks1", Proven: "True" }, { Name: "gt_luks2", Proven: "True" }, { Name: "gt_veracrypt", Proven: "True" }],
  row_count: 3, truncated: false, stderr_tail: "", framework: null, vol_command: "vol -r json -s /sym linux.dmcrypt",
  launcher: null, elapsed_s: 24.6, out_dir: null, output_files: [],
  view: { view_path: KERNEL, image_path: "/img.lime", isf: "/img.isf.json", os_family: "linux",
    symbol_source: "view_profile", pid: null, pid_flag: null },
  ...over,
});

function activate(path: string, kind: "kernel" | "process") {
  useAppStore.setState({ inputMode: "file" });
  const id = useDumpStore.getState().addDump({ path, name: path.split("/").pop()!, size: 10, format: "raw" });
  useDumpStore.getState().setActiveDump(id);
  client.previewImport.mockResolvedValue({ view_kind: kind });
}

async function pick(name: string) {
  const option = (await screen.findAllByTestId("plugin-option")).find((b) => b.textContent?.includes(name))!;
  fireEvent.click(option);
}

beforeEach(() => {
  [...Object.values(api), ...Object.values(client)].forEach((m) => m.mockReset());
  ws.cbs = {};
  api.cancelVol3Job.mockResolvedValue({ cancelled: true });
  invalidateImageViewFacts();
  useDumpStore.getState().clearAll();
  useImageStore.getState().reset();
  useSelectionStore.getState().setPid(null);
  api.listVol3Plugins.mockResolvedValue({ os_family: "linux", target: "image", count: PLUGINS.length, plugins: PLUGINS });
  api.describeVol3Plugin.mockResolvedValue({ name: PSLIST, description: "", version: "1", satisfied_by_context: [],
    requirements: [{ name: "pid", type: "array", items: { type: "integer" }, requirement: "ListRequirement", description: "", optional: true, default: null }] });
});

describe("Vol3Panel plugin picker groups", () => {
  it("groups Stock, MemDiver and Case with a runner badge each", async () => {
    activate(KERNEL, "kernel");
    render(<Vol3Panel />);
    await screen.findAllByTestId("plugin-option");
    expect(api.listVol3Plugins).toHaveBeenCalledWith("linux", { viewPath: KERNEL, caseDir: "" }, expect.any(AbortSignal));
    const stock = screen.getByTestId("plugin-group-volatility3");
    const memdiver = screen.getByTestId("plugin-group-memdiver");
    const caseGroup = screen.getByTestId("plugin-group-case");
    expect(within(stock).getAllByTestId("plugin-option")).toHaveLength(1);
    expect(within(memdiver).getAllByTestId("plugin-option")).toHaveLength(2);
    expect(within(caseGroup).getAllByTestId("plugin-option")).toHaveLength(1);
    expect(within(stock).getByTestId("plugin-runner-badge")).toHaveTextContent("in-process");
    expect(within(memdiver).getAllByTestId("plugin-runner-badge")[0]).toHaveTextContent("vol");
  });
});

describe("Vol3Panel routing", () => {
  it("runs an in-process plugin through /run, not exec-view", async () => {
    activate(KERNEL, "kernel");
    api.runVol3Plugin.mockReturnValue(new Promise(() => {}));
    render(<Vol3Panel />);
    await pick(PSLIST);
    await screen.findByTestId("args-form");
    await waitFor(() => expect(screen.getByTestId("vol3-run")).toBeEnabled());
    fireEvent.click(screen.getByTestId("vol3-run"));
    await waitFor(() => expect(api.runVol3Plugin).toHaveBeenCalled());
    expect(api.execVol3OnView).not.toHaveBeenCalled();
    expect(screen.queryByTestId("vol3-exec-view-form")).toBeNull();
  });

  it("sends a subprocess plugin to exec-view without describing it", async () => {
    activate(KERNEL, "kernel");
    api.execVol3OnView.mockReturnValue(new Promise(() => {}));
    render(<Vol3Panel />);
    await pick(DMCRYPT);
    await screen.findByTestId("vol3-exec-view-form");
    expect(api.describeVol3Plugin).not.toHaveBeenCalled();
    expect(screen.queryByTestId("args-form")).toBeNull();
    fireEvent.change(screen.getByTestId("vol3-exec-view-args"), { target: { value: "--x 1" } });
    fireEvent.click(screen.getByTestId("vol3-exec-view-run"));
    await waitFor(() => expect(api.execVol3OnView).toHaveBeenCalledWith({
      plugin: DMCRYPT, view_path: KERNEL, args: ["--x", "1"], symbol_dirs: [], timeout_s: 900, async: true }));
    expect(api.runVol3Plugin).not.toHaveBeenCalled();
  });

  it("keeps the symbol override collapsed and sends it when filled", async () => {
    activate(KERNEL, "kernel");
    api.execVol3OnView.mockReturnValue(new Promise(() => {}));
    render(<Vol3Panel />);
    await pick(DMCRYPT);
    const details = await screen.findByTestId("vol3-exec-view-symbols");
    expect(details).not.toHaveAttribute("open");
    fireEvent.change(screen.getByTestId("vol3-exec-view-symbol-dirs"), { target: { value: "/my/sym" } });
    fireEvent.click(screen.getByTestId("vol3-exec-view-run"));
    await waitFor(() => expect(api.execVol3OnView).toHaveBeenCalledWith(expect.objectContaining({ symbol_dirs: ["/my/sym"] })));
  });
});

describe("Vol3Panel process sub-view target", () => {
  beforeEach(() => {
    useImageStore.getState().setKernelViewPath(KERNEL);
    useImageStore.getState().addImageSubView(PROCESS, { pid: 9945, comm: "gocryptfs", sourceView: KERNEL, origin: "processes" });
    activate(PROCESS, "process");
    api.execVol3OnView.mockReturnValue(new Promise(() => {}));
  });

  it("runs a plugin with a pid argument on the PROCESS view so --pid is added", async () => {
    render(<Vol3Panel />);
    await pick(SSH);
    expect(await screen.findByTestId("vol3-exec-view-pid-note")).toBeInTheDocument();
    expect(screen.getByTestId("vol3-exec-view-target")).toHaveTextContent(PROCESS);
    fireEvent.click(screen.getByTestId("vol3-exec-view-run"));
    await waitFor(() => expect(api.execVol3OnView).toHaveBeenCalledWith(expect.objectContaining({ plugin: SSH, view_path: PROCESS })));
  });

  it("runs a plugin without a pid argument on the KERNEL view", async () => {
    render(<Vol3Panel />);
    await pick(DMCRYPT);
    expect(await screen.findByTestId("vol3-exec-view-target")).toHaveTextContent(KERNEL);
    expect(screen.queryByTestId("vol3-exec-view-pid-note")).toBeNull();
    fireEvent.click(screen.getByTestId("vol3-exec-view-run"));
    await waitFor(() => expect(api.execVol3OnView).toHaveBeenCalledWith(expect.objectContaining({ plugin: DMCRYPT, view_path: KERNEL })));
  });
});

describe("Vol3Panel exec-view results", () => {
  it("uses the kernel selection for a subprocess and publishes its rows in the workspace results pane", async () => {
    activate(KERNEL, "kernel");
    useSelectionStore.getState().setPid(10004);
    api.execVol3OnView.mockResolvedValue(execResult({
      plugin: SSH, rows: [{ PID: 10004, Name: "selected process" }], row_count: 1,
    }));
    const target = document.createElement("div");
    document.body.appendChild(target);
    const openRuns = vi.fn();
    const panel = render(<Vol3Panel resultsTarget={target} onRunStarted={openRuns} />);
    try {
      await pick(SSH);
      fireEvent.click(await screen.findByTestId("vol3-exec-view-run"));
      await waitFor(() => expect(api.execVol3OnView).toHaveBeenCalledWith(expect.objectContaining({
        args: ["--pid", "10004"], view_path: KERNEL,
      })));
      expect(openRuns).toHaveBeenCalled();
      expect(await within(target).findByText("selected process")).toBeInTheDocument();
      expect(within(panel.container).queryByText("selected process")).toBeNull();
    } finally {
      panel.unmount();
      target.remove();
    }
  });

  it("shows an inline result as rows with the command line and elapsed time", async () => {
    activate(KERNEL, "kernel");
    api.execVol3OnView.mockResolvedValue(execResult());
    render(<Vol3Panel />);
    await pick(DMCRYPT);
    fireEvent.click(await screen.findByTestId("vol3-exec-view-run"));
    expect(await screen.findAllByTestId("synth-exec-row")).toHaveLength(3);
    expect(screen.getByTestId("vol3-exec-view-command")).toHaveTextContent("vol -r json -s /sym linux.dmcrypt");
    expect(screen.getByTestId("vol3-exec-view-facts")).toHaveTextContent("24.6 s");
  });

  it("follows a job: progress, then the stored payload as rows", async () => {
    activate(KERNEL, "kernel");
    api.execVol3OnView.mockResolvedValue({ task_id: "t1", status: "pending" });
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue({
      ok: true, status: 200, // GET /api/tasks/{id}/result: the task record plus the parsed `vol3_exec_view_result` artifact.
      text: async () => JSON.stringify({
        task_id: "t1", status: "completed",
        result: { task_id: "t1", kind: "vol3_exec_view", status: "completed", artifacts: [{ name: "vol3_exec_view_result" }] },
        payload: execResult() }) }));
    render(<Vol3Panel />);
    await pick(DMCRYPT);
    fireEvent.click(await screen.findByTestId("vol3-exec-view-run"));
    await waitFor(() => expect(screen.getByTestId("vol3-exec-view-progress")).toBeInTheDocument());
    act(() => ws.cbs.onProgress(0.5, "vol linux.dmcrypt"));
    expect(screen.getByTestId("vol3-exec-view-progress")).toHaveTextContent("50%");
    act(() => ws.cbs.onDone({ extra: execResult() }));
    expect(await screen.findAllByTestId("synth-exec-row")).toHaveLength(3);
    vi.unstubAllGlobals();
  });
});

describe("Vol3Panel exec-view refusals", () => {
  const refusal = (status: number, code: string, message: string) =>
    new ApiError(status, JSON.stringify({ error: message, code, category: "PRECONDITION" }));

  it.each([
    [400, "vol3.exec_view.not_a_view", /not a MemDiver view/],
    [400, "vol3.exec_view.no_profile", /no kernel profile/],
    [404, "image_not_found", /image this view points to is missing/],
    [404, "isf_not_found", /symbol file \(ISF\) of this view is missing/],
    [403, "path.outside_sandbox", /outside the folders this server is allowed/],
    [404, "view_not_found", /view file \(\.mdview\) does not exist/],
    [400, "vol3.exec.global_option", /Symbol directory override field/],
    [400, "vol3.exec.compressed_capture", /compressed capture/],
    [503, "vol3.exec.no_launcher", /No Volatility 3 launcher/],
    [400, "vol3.exec.plugin_required", /Pick a plugin/],
    [400, "vol3.exec.timeout_range", /between 1 and 900/],
  ])("renders %i %s with its hint", async (status, code, hint) => {
    activate(KERNEL, "kernel");
    api.execVol3OnView.mockRejectedValue(refusal(status, code, "refused by server"));
    render(<Vol3Panel />);
    await pick(DMCRYPT);
    fireEvent.click(await screen.findByTestId("vol3-exec-view-run"));
    expect(await screen.findByTestId("vol3-exec-view-error")).toHaveTextContent(`${code}: refused by server`);
    expect(screen.getByTestId("api-error-hint")).toHaveTextContent(hint);
  });
});

const runningJob = async () => {
  api.execVol3OnView.mockResolvedValue({ task_id: "t9", status: "pending" });
  api.cancelVol3Job.mockResolvedValue({ task_id: "t9", cancelled: true });
  render(<Vol3Panel />);
  await pick(DMCRYPT);
  fireEvent.click(await screen.findByTestId("vol3-exec-view-run"));
  await waitFor(() => expect(screen.getByTestId("vol3-exec-view-cancel")).toBeInTheDocument());
};

describe("Vol3Panel exec-view job lifetime", () => {
  it("cancels the running job when another plugin is picked", async () => {
    activate(KERNEL, "kernel");
    await runningJob();
    await pick(SSH);
    await waitFor(() => expect(api.cancelVol3Job).toHaveBeenCalledWith("t9"));
  });

  it("cancels the running job when the panel unmounts", async () => {
    activate(KERNEL, "kernel");
    api.execVol3OnView.mockResolvedValue({ task_id: "t9", status: "pending" });
    api.cancelVol3Job.mockResolvedValue({});
    const view = render(<Vol3Panel />);
    await pick(DMCRYPT);
    fireEvent.click(await screen.findByTestId("vol3-exec-view-run"));
    await waitFor(() => expect(screen.getByTestId("vol3-exec-view-cancel")).toBeInTheDocument());
    view.unmount();
    expect(api.cancelVol3Job).toHaveBeenCalledWith("t9");
  });
});

describe("Vol3Panel duplicate plugin names", () => {
  it("selects the clicked group's plugin, not the first of that name", async () => {
    activate(KERNEL, "kernel");
    api.listVol3Plugins.mockResolvedValue({ os_family: "linux", count: 2, plugins: [
      { name: "linux.dup", description: "stock", version: "1", runner: "inprocess", source: "volatility3" },
      { name: "linux.dup", description: "mine", version: "1", runner: "subprocess", source: "case" },
    ] });
    render(<Vol3Panel />);
    await screen.findAllByTestId("plugin-option");
    fireEvent.click(within(screen.getByTestId("plugin-group-case")).getByTestId("plugin-option"));
    await screen.findByTestId("vol3-exec-view-form");
    const pressed = screen.getAllByTestId("plugin-option").filter((b) => b.getAttribute("aria-pressed") === "true");
    expect(pressed).toHaveLength(1);
    expect(within(screen.getByTestId("plugin-group-case")).getByTestId("plugin-option")).toHaveAttribute("aria-pressed", "true");
  });
});

describe("Vol3Panel view change", () => {
  it("clears the list and selection while the new view's listing loads, and a later success clears loadError", async () => {
    activate(KERNEL, "kernel");
    const view = render(<Vol3Panel />);
    await pick(DMCRYPT);
    await screen.findByTestId("vol3-exec-view-form");
    api.listVol3Plugins.mockReturnValue(new Promise(() => {}));
    act(() => { useDumpStore.getState().clearAll(); });
    activate("/case/other.mdview", "kernel");
    view.rerender(<Vol3Panel />);
    await waitFor(() => expect(screen.queryByTestId("vol3-exec-view-form")).toBeNull());
    expect(screen.queryAllByTestId("plugin-option")).toHaveLength(0);
  });

  it("drops a stale load error once a listing succeeds", async () => {
    activate(KERNEL, "kernel");
    api.listVol3Plugins.mockRejectedValueOnce(new Error("boom")).mockResolvedValue(
      { os_family: "linux", count: 1, plugins: PLUGINS.slice(0, 1) });
    render(<Vol3Panel />);
    await screen.findByTestId("vol3-load-error");
    fireEvent.change(screen.getByTestId("vol3-case-dir"), { target: { value: "mycase" } });
    await waitFor(() => expect(screen.queryByTestId("vol3-load-error")).toBeNull());
  });
});

describe("Vol3Panel exec-view timeout", () => {
  it("blocks Run on an invalid timeout and notes a clamp above 900", async () => {
    activate(KERNEL, "kernel");
    api.execVol3OnView.mockReturnValue(new Promise(() => {}));
    render(<Vol3Panel />);
    await pick(DMCRYPT);
    const input = await screen.findByTestId("vol3-exec-view-timeout");
    fireEvent.change(input, { target: { value: "0" } });
    expect(screen.getByTestId("vol3-exec-view-timeout-note")).toHaveTextContent(/whole number/);
    expect(screen.getByTestId("vol3-exec-view-run")).toBeDisabled();
    fireEvent.change(input, { target: { value: "5000" } });
    expect(screen.getByTestId("vol3-exec-view-timeout-note")).toHaveTextContent(/900 s will be used/);
    fireEvent.click(screen.getByTestId("vol3-exec-view-run"));
    await waitFor(() => expect(api.execVol3OnView).toHaveBeenCalledWith(expect.objectContaining({ timeout_s: 900 })));
  });
});

describe(".msl regression", () => {
  it("still shows the stock-vol form and does not fetch the detailed listing", async () => {
    activate("/case/capture.msl", "kernel");
    render(<Vol3Panel />);
    expect(await screen.findByTestId("vol3-exec-form")).toBeInTheDocument();
    expect(api.listVol3Plugins).not.toHaveBeenCalled();
    expect(screen.queryByTestId("vol3-exec-view-form")).toBeNull();
  });
});

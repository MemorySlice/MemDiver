import { beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import "@/i18n";

import type { SiblingGroup } from "@/api/image-siblings";
import { useAppStore } from "@/stores/app-store";
import { useDiscoverJobStore } from "@/stores/discover-job-store";
import { DISCOVERY } from "./discover-fixtures";

const discoverApi = vi.hoisted(() => ({ startDiscoverJob: vi.fn(), readKeyBytesAtVa: vi.fn(), vaSpanStartOf: vi.fn() }));
vi.mock("@/api/vol3-discover", async (orig) => ({ ...(await orig<typeof import("@/api/vol3-discover")>()), ...discoverApi }));
const imageApi = vi.hoisted(() => ({ cancelImageJob: vi.fn(async () => ({ cancelled: true })) }));
vi.mock("@/api/image", () => imageApi);
const vol3Api = vi.hoisted(() => ({
  synthesizeVol3Plugin: vi.fn(), listFormatOracles: vi.fn(), suggestFormatOracle: vi.fn(),
}));
vi.mock("@/api/vol3", async (orig) => ({ ...(await orig<typeof import("@/api/vol3")>()), ...vol3Api }));
type Cbs = Record<string, (...args: unknown[]) => void>;
const ws = vi.hoisted(() => ({ calls: [] as { taskId: string | null; cbs: Cbs }[] }));
vi.mock("@/hooks/useTaskProgress", () => ({
  useTaskProgress: (taskId: string | null, cbs: Cbs) => { ws.calls.push({ taskId, cbs }); },
}));

const { SiblingGroupCard } = await import("@/components/image/SiblingGroupCard");
const task = (id: string) => [...ws.calls].reverse().find((c) => c.taskId === id)!.cbs;

/** Fake per-member keys (not real key material): each member's own bytes. */
const KEY20 = "11".repeat(32);
const KEY21 = "22".repeat(32);

const member = (pid: number) => ({
  pid, ppid: 1, comm: "dropbear", exe_path: "/usr/sbin/dropbear", build_id: "abcdef0123456789",
  role: "child", analysed: true, view_path: `/case/p${pid}.mdview`, accounting: null,
});
const GROUP: SiblingGroup = {
  identity_kind: "build_id", identity: "abcdef0123456789", family_root: 1, shape: "forked",
  analysis_pids: [20, 21], members: [member(20), member(21)],
};

const mount = (caseDir = "") =>
  render(<SiblingGroupCard group={GROUP} index={0} imagePath="/img.lime" isf="/k.json" caseDir={caseDir} />);

async function startDiscovery(caseDir = "") {
  discoverApi.startDiscoverJob.mockResolvedValue({ task_id: "d1", status: "queued" });
  mount(caseDir);
  await act(async () => { fireEvent.click(screen.getByTestId("sibling-discover")); });
}

beforeEach(() => {
  Object.values(discoverApi).forEach((m) => m.mockReset());
  Object.values(vol3Api).forEach((m) => m.mockReset());
  imageApi.cancelImageJob.mockClear();
  vol3Api.listFormatOracles.mockRejectedValue(new Error("offline"));
  vol3Api.suggestFormatOracle.mockRejectedValue(new Error("offline"));
  ws.calls.length = 0;
  useDiscoverJobStore.getState().reset();
  useAppStore.getState().setMode("exploration");
});

describe("SiblingGroupCard: Find and prove keys", () => {
  it("starts the discover job for the group's members", async () => {
    await startDiscovery();
    expect(discoverApi.startDiscoverJob).toHaveBeenCalledWith({
      image_path: "/img.lime", pids: [20, 21], isf: "/k.json", case_dir: undefined,
    });
    expect(screen.getByTestId("sibling-discover")).toBeDisabled();
    expect(screen.getByTestId("sibling-discover-progress")).toBeInTheDocument();
  });

  it("leaves the intermediates (OpenSSH monitors) out of the discovery's members", async () => {
    discoverApi.startDiscoverJob.mockResolvedValue({ task_id: "d2", status: "queued" });
    const monitors: SiblingGroup = { ...GROUP, analysis_pids: [19, 20, 21],
      members: [{ ...member(19), role: "intermediate" }, member(20), member(21)] };
    render(<SiblingGroupCard group={monitors} index={0} imagePath="/img.lime" isf="/k.json" caseDir="" />);
    await act(async () => { fireEvent.click(screen.getByTestId("sibling-discover")); });
    expect(discoverApi.startDiscoverJob).toHaveBeenCalledWith(expect.objectContaining({ pids: [20, 21] }));
  });

  it("disables Find and prove keys and the differential with a hint when fewer than two sessions remain", () => {
    const monitors: SiblingGroup = { ...GROUP, analysis_pids: [19, 20, 21],
      members: [{ ...member(19), role: "intermediate" }, { ...member(20), role: "intermediate" }, member(21)] };
    render(<SiblingGroupCard group={monitors} index={0} imagePath="/img.lime" isf="/k.json" caseDir="" />);
    const discover = screen.getByTestId("sibling-discover");
    expect(discover).toBeDisabled();
    expect(discover).toHaveAttribute("title", expect.stringContaining("two session processes"));
    expect(screen.getByTestId("sibling-run-diff")).toBeDisabled();
  });

  it("shows progress and cancels the job", async () => {
    await startDiscovery();
    act(() => task("d1").onProgress(0.4, "member 1/2 (pid 20)", {}));
    expect(screen.getByTestId("sibling-discover-progress-text")).toHaveTextContent("member 1/2 (pid 20)");
    await act(async () => { fireEvent.click(screen.getByTestId("sibling-discover-progress-cancel")); });
    expect(imageApi.cancelImageJob).toHaveBeenCalledWith("d1");
    expect(screen.getByTestId("sibling-discover-cancelled")).toBeInTheDocument();
    expect(screen.getByTestId("sibling-discover")).toBeEnabled();
  });

  it("shows a refused submit as an error", async () => {
    discoverApi.startDiscoverJob.mockRejectedValue(new Error("discover.input_form: give exactly one"));
    mount();
    await act(async () => { fireEvent.click(screen.getByTestId("sibling-discover")); });
    expect(screen.getByRole("alert")).toHaveTextContent("discover.input_form");
  });

  it("renders the verdict and the proven keys without a differential run", async () => {
    await startDiscovery();
    act(() => task("d1").onDone({ extra: DISCOVERY }));
    expect(screen.getByTestId("sibling-discover-verdict")).toHaveAttribute("data-verdict", "recovered");
    expect(screen.getByTestId("sibling-discover-verdict")).toHaveTextContent("Keys proven.");
    const rows = screen.getAllByTestId("sibling-proven-row");
    expect(rows.map((r) => r.dataset.slot)).toEqual(["enc@r1+0/32", "mac@r9+0/32", "key:low21"]);
  });

  it("exports a proven key with ONE secret per dump, read back from each member", async () => {
    await startDiscovery();
    act(() => task("d1").onDone({ extra: DISCOVERY }));
    discoverApi.readKeyBytesAtVa.mockImplementation(async (path: string) => (path.includes("p20") ? KEY20 : KEY21));
    vol3Api.synthesizeVol3Plugin.mockReturnValue(new Promise(() => {}));
    const row = screen.getAllByTestId("sibling-proven-row")[0];
    await act(async () => { fireEvent.click(within(row).getByTestId("sibling-export-plugin")); });
    expect(discoverApi.readKeyBytesAtVa).toHaveBeenCalledWith("/case/p20.mdview", { va: 0x7000, length: 32, key_id: "k20" }, expect.any(Function));
    expect(discoverApi.readKeyBytesAtVa).toHaveBeenCalledWith("/case/p21.mdview", { va: 0x9001, length: 32, key_id: "k21" }, expect.any(Function));

    const dialog = await screen.findByTestId("synth-dialog");
    const secrets = within(dialog).getAllByTestId("synth-dump-secret") as HTMLInputElement[];
    expect(secrets.map((s) => [s.type, s.value])).toEqual([["password", KEY20], ["password", KEY21]]);
    expect(within(dialog).getByTestId("synth-per-dump-prefilled")).toBeInTheDocument();
    expect((within(dialog).getByTestId("synth-oracle") as HTMLSelectElement).value).toBe("derived-state");
    expect((within(dialog).getByTestId("synth-chain") as HTMLSelectElement).value).toBe("aes");
    expect((within(dialog).getByTestId("synth-name") as HTMLInputElement).value).toBe("memdiver_enc_r1");
    expect(document.body.textContent).not.toContain(KEY20);

    await act(async () => { fireEvent.click(within(dialog).getByTestId("synth-submit")); });
    await waitFor(() => expect(vol3Api.synthesizeVol3Plugin).toHaveBeenCalled());
    const body = vol3Api.synthesizeVol3Plugin.mock.calls[0][0];
    expect(body.dump_paths).toEqual(["/case/p20.mdview", "/case/p21.mdview"]);
    expect(body.secret_hex).toEqual([KEY20, KEY21]);
    expect(body.oracle_kind).toBe("derived-state");
    expect(body.oracle_params).toEqual({ chain: "aes" });
  });

  it("refuses to export when a member's key cannot be read back", async () => {
    await startDiscovery();
    act(() => task("d1").onDone({ extra: DISCOVERY }));
    discoverApi.readKeyBytesAtVa.mockImplementation(async (path: string) => (path.includes("p20") ? KEY20 : null));
    const row = screen.getAllByTestId("sibling-proven-row")[0];
    await act(async () => { fireEvent.click(within(row).getByTestId("sibling-export-plugin")); });
    expect(screen.getByTestId("sibling-export-error")).toBeInTheDocument();
    expect(screen.queryByTestId("synth-dialog")).toBeNull();
  });

  it("keeps a finished result across unmount and does not need a second discovery", async () => {
    await startDiscovery();
    act(() => task("d1").onDone({ extra: DISCOVERY }));
    cleanup();
    mount();
    expect(screen.getByTestId("sibling-discover-verdict")).toHaveAttribute("data-verdict", "recovered");
    expect(screen.getAllByTestId("sibling-proven-row")).toHaveLength(3);
    expect(discoverApi.startDiscoverJob).toHaveBeenCalledTimes(1);
  });

  it("re-attaches to a running job after unmount instead of starting another", async () => {
    await startDiscovery();
    cleanup();
    ws.calls.length = 0;
    mount();
    expect(screen.getByTestId("sibling-discover")).toBeDisabled();
    expect(screen.getByTestId("sibling-discover-progress")).toBeInTheDocument();
    act(() => task("d1").onDone({ extra: DISCOVERY }));
    expect(screen.getByTestId("sibling-discover-verdict")).toBeInTheDocument();
    expect(discoverApi.startDiscoverJob).toHaveBeenCalledTimes(1);
  });

  it("disables every export button while one export is being prepared", async () => {
    await startDiscovery();
    act(() => task("d1").onDone({ extra: DISCOVERY }));
    discoverApi.readKeyBytesAtVa.mockReturnValue(new Promise(() => {}));
    const buttons = () => screen.getAllByTestId("sibling-export-plugin") as HTMLButtonElement[];
    await act(async () => { fireEvent.click(buttons()[0]); });
    expect(buttons().filter((b) => b.disabled).length).toBe(buttons().length);
  });
});

describe("SiblingGroupCard: Export one plugin with all keys", () => {
  const SYNTHESIS = {
    status: "done" as const, held_out: 21, learners: [20], plugin_path: "/case/vol3/plugins/memdiver_dropbear_keys.py",
    labels: [{ label: "enc_1", slot: "enc@r1+0/32", oracle: null }, { label: "mac_1", slot: "mac@r9+0/32", oracle: null }],
    result: { recipe: { name: "memdiver_dropbear_keys", class_name: "MemdiverDropbearKeys" }, held_out_proven: true },
  };

  it("is offered only once a discovery proved keys", async () => {
    await startDiscovery();
    expect(screen.queryByTestId("sibling-export-all")).toBeNull();
    act(() => task("d1").onDone({ extra: DISCOVERY }));
    expect(screen.getByTestId("sibling-export-all")).toBeEnabled();
    expect((screen.getByTestId("sibling-synth-name") as HTMLInputElement).value).toBe("memdiver_dropbear_keys");
  });

  it("re-runs the discovery with synthesize, the name and the case, like the CLI's --synthesize --synth-case", async () => {
    await startDiscovery("/cases/c1");
    act(() => task("d1").onDone({ extra: DISCOVERY }));
    discoverApi.startDiscoverJob.mockResolvedValue({ task_id: "d2", status: "queued" });
    fireEvent.change(screen.getByTestId("sibling-synth-name"), { target: { value: "memdiver_all" } });
    await act(async () => { fireEvent.click(screen.getByTestId("sibling-export-all")); });
    expect(discoverApi.startDiscoverJob).toHaveBeenLastCalledWith({
      image_path: "/img.lime", pids: [20, 21], isf: "/k.json", case_dir: "/cases/c1",
      synthesize: true, synth_name: "memdiver_all", synth_options: { case_dir: "/cases/c1" },
    });
    expect(screen.getByTestId("sibling-discover")).toBeDisabled();
    expect(screen.getByTestId("sibling-discover-progress")).toBeInTheDocument();
    act(() => task("d2").onDone({ extra: { ...DISCOVERY, synthesis: SYNTHESIS } }));
    expect(screen.getByTestId("sibling-synthesis")).toHaveAttribute("data-status", "done");
  });

  it("refuses a plugin name the backend would reject", async () => {
    await startDiscovery();
    act(() => task("d1").onDone({ extra: DISCOVERY }));
    fireEvent.change(screen.getByTestId("sibling-synth-name"), { target: { value: "1bad-name" } });
    expect(screen.getByTestId("sibling-export-all")).toBeDisabled();
  });

  it("shows the one plugin, its labels and the held-out proof", async () => {
    await startDiscovery("/cases/c1");
    act(() => task("d1").onDone({ extra: { ...DISCOVERY, synthesis: SYNTHESIS } }));
    const summary = screen.getByTestId("sibling-synthesis");
    expect(summary).toHaveAttribute("data-status", "done");
    expect(summary).toHaveAttribute("data-plugin", "memdiver_dropbear_keys.MemdiverDropbearKeys");
    expect(summary).toHaveAttribute("data-held-out-proven", "true");
    expect(screen.getByTestId("sibling-synthesis-labels")).toHaveTextContent("2 learned labels: enc_1, mac_1.");
    expect(screen.getByTestId("sibling-synthesis-path")).toHaveTextContent("memdiver_dropbear_keys.py");
    expect(screen.getAllByTestId("sibling-proven-row")).toHaveLength(3);
  });

  it("shows a refused synthesis as an alert", async () => {
    await startDiscovery();
    act(() => task("d1").onDone({ extra: { ...DISCOVERY,
      synthesis: { status: "refused", code: "discover.too_few_learners", reason: "1 member(s) besides" } } }));
    expect(screen.getByTestId("sibling-synthesis")).toHaveAttribute("data-status", "refused");
    expect(screen.getByTestId("sibling-synthesis")).toHaveTextContent("1 member(s) besides");
  });
});

import { beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import "@/i18n";

import { useDiscoverJobStore } from "@/stores/discover-job-store";
import { DISCOVERY } from "../image/discover-fixtures";

const discoverApi = vi.hoisted(() => ({ startDiscoverJob: vi.fn() }));
vi.mock("@/api/vol3-discover", async (orig) => ({ ...(await orig<typeof import("@/api/vol3-discover")>()), ...discoverApi }));
const imageApi = vi.hoisted(() => ({ cancelImageJob: vi.fn(async () => ({ cancelled: true })) }));
vi.mock("@/api/image", () => imageApi);
type Cbs = Record<string, (...args: unknown[]) => void>;
const ws = vi.hoisted(() => ({ calls: [] as { taskId: string | null; cbs: Cbs }[] }));
vi.mock("@/hooks/useTaskProgress", () => ({
  useTaskProgress: (taskId: string | null, cbs: Cbs) => { ws.calls.push({ taskId, cbs }); },
}));

const { CandidateOracleCheck } = await import("@/components/charts/CandidateOracleCheck");
const task = (id: string) => [...ws.calls].reverse().find((c) => c.taskId === id)!.cbs;

beforeEach(() => {
  discoverApi.startDiscoverJob.mockReset();
  imageApi.cancelImageJob.mockClear();
  ws.calls.length = 0;
  useDiscoverJobStore.getState().reset();
});

describe("CandidateOracleCheck (Verify with oracle)", () => {
  it("needs two dumps", () => {
    render(<CandidateOracleCheck dumpPaths={["/a.msl"]} />);
    expect(screen.getByTestId("candidate-verify-oracle")).toBeDisabled();
  });

  it("runs the discover job over the selected dumps and lists the proven keys", async () => {
    discoverApi.startDiscoverJob.mockResolvedValue({ task_id: "v1", status: "queued" });
    render(<CandidateOracleCheck dumpPaths={["/d/a.msl", "/d/b.msl"]} />);
    await act(async () => { fireEvent.click(screen.getByTestId("candidate-verify-oracle")); });
    expect(discoverApi.startDiscoverJob).toHaveBeenCalledWith({ dump_paths: ["/d/a.msl", "/d/b.msl"] });
    expect(screen.getByTestId("candidate-oracle-progress")).toBeInTheDocument();
    act(() => task("v1").onDone({ extra: DISCOVERY }));
    expect(screen.getByTestId("candidate-oracle-verdict")).toHaveAttribute("data-verdict", "recovered");
    expect(screen.getAllByTestId("candidate-oracle-row")).toHaveLength(3);
  });

  it("tags each row with the key ids proven in its slot", async () => {
    discoverApi.startDiscoverJob.mockResolvedValue({ task_id: "v4", status: "queued" });
    render(<CandidateOracleCheck dumpPaths={["/d/a.msl", "/d/b.msl"]} />);
    await act(async () => { fireEvent.click(screen.getByTestId("candidate-verify-oracle")); });
    act(() => task("v4").onDone({ extra: DISCOVERY }));
    const ids = screen.getAllByTestId("candidate-oracle-row").map((r) => r.getAttribute("data-key-ids"));
    expect(ids).toEqual(["k20,k21", "m20", "low21"]);
  });

  it("sends only the options the user set", async () => {
    discoverApi.startDiscoverJob.mockResolvedValue({ task_id: "v5", status: "queued" });
    render(<CandidateOracleCheck dumpPaths={["/d/a.msl", "/d/b.msl", "/d/c.msl"]} />);
    fireEvent.click(screen.getByTestId("candidate-oracle-residue"));
    fireEvent.change(screen.getByTestId("candidate-oracle-kind"), { target: { value: "packet-residue" } });
    fireEvent.change(screen.getByTestId("candidate-oracle-protocol"), { target: { value: "wireguard" } });
    fireEvent.change(screen.getByTestId("candidate-oracle-length"), { target: { value: "32" } });
    fireEvent.change(screen.getByTestId("candidate-oracle-top"), { target: { value: "100000" } });
    fireEvent.click(screen.getByTestId("candidate-oracle-synthesize"));
    fireEvent.change(screen.getByTestId("candidate-oracle-synth-name"), { target: { value: "wg_keys" } });
    const holdOut = screen.getByTestId("candidate-oracle-hold-out");
    expect([...holdOut.querySelectorAll("option")].map((o) => o.textContent)).toContain("b.msl");
    fireEvent.change(holdOut, { target: { value: "1" } });
    await act(async () => { fireEvent.click(screen.getByTestId("candidate-verify-oracle")); });
    expect(discoverApi.startDiscoverJob).toHaveBeenCalledWith({
      dump_paths: ["/d/a.msl", "/d/b.msl", "/d/c.msl"], residue: true, oracle_kind: "packet-residue",
      oracle_params: { protocol: "wireguard" }, lengths: [32], top: 100000,
      synthesize: true, synth_name: "wg_keys", hold_out: 1,
    });
  });

  it("shows the synthesized plugin and its held-out verdict", async () => {
    discoverApi.startDiscoverJob.mockResolvedValue({ task_id: "v6", status: "queued" });
    render(<CandidateOracleCheck dumpPaths={["/d/a.msl", "/d/b.msl", "/d/c.msl"]} />);
    await act(async () => { fireEvent.click(screen.getByTestId("candidate-verify-oracle")); });
    const synthesis = {
      status: "done", held_out: 2, plugin_path: "/tmp/memdiver_vol3_synth_x/wg_keys.py",
      learners: [0, 1], left_out: [], pairing: "rank",
      labels: [{ label: "enc_1", slot: "enc@r1+0/32", oracle: null }],
      result: { held_out_proven: true, plugin_dir: "/tmp/memdiver_vol3_synth_x",
        recipe: { name: "wg_keys", class_name: "WgKeys" } },
    };
    act(() => task("v6").onDone({ extra: { ...DISCOVERY, synthesis } }));
    const box = screen.getByTestId("candidate-oracle-synthesis");
    expect(box).toHaveAttribute("data-status", "done");
    expect(box).toHaveAttribute("data-held-out-proven", "true");
    expect(box).toHaveTextContent("c.msl");
    expect(box).toHaveTextContent("a.msl, b.msl");
    expect(box).toHaveTextContent("enc_1");
    expect(screen.getByTestId("candidate-oracle-plugin-path")).toHaveTextContent("/tmp/memdiver_vol3_synth_x/wg_keys.py");
    expect(screen.getByTestId("candidate-oracle-plugin-dir")).toHaveTextContent("/tmp/memdiver_vol3_synth_x");
    expect(screen.getByTestId("candidate-oracle-plugin-name")).toHaveTextContent("wg_keys.WgKeys");
  });

  it("shows only the reason of a refused synthesis", async () => {
    discoverApi.startDiscoverJob.mockResolvedValue({ task_id: "v7", status: "queued" });
    render(<CandidateOracleCheck dumpPaths={["/d/a.msl", "/d/b.msl"]} />);
    await act(async () => { fireEvent.click(screen.getByTestId("candidate-verify-oracle")); });
    const synthesis = { status: "refused", code: "discover.too_few_learners", reason: "too few", held_out: 1, learners: [0] };
    act(() => task("v7").onDone({ extra: { ...DISCOVERY, synthesis } }));
    const box = screen.getByTestId("candidate-oracle-synthesis");
    expect(box).toHaveAttribute("data-status", "refused");
    expect(box).toHaveAttribute("data-held-out-proven", "false");
    expect(screen.getByTestId("candidate-oracle-synthesis-reason")).toHaveTextContent("too few");
    expect(box).not.toHaveTextContent("Proven on held-out dump");
    expect(box).not.toHaveTextContent("Learned from");
    expect(screen.queryByTestId("candidate-oracle-plugin-path")).toBeNull();
  });

  it("names the refusal code when the server gave no reason", async () => {
    discoverApi.startDiscoverJob.mockResolvedValue({ task_id: "v8", status: "queued" });
    render(<CandidateOracleCheck dumpPaths={["/d/a.msl", "/d/b.msl"]} />);
    await act(async () => { fireEvent.click(screen.getByTestId("candidate-verify-oracle")); });
    act(() => task("v8").onDone({ extra: { ...DISCOVERY, synthesis: { status: "refused", code: "discover.no_slots" } } }));
    expect(screen.getByTestId("candidate-oracle-synthesis-reason")).toHaveTextContent("discover.no_slots");
  });

  it("blocks the run while the plugin name is one the server refuses", () => {
    render(<CandidateOracleCheck dumpPaths={["/d/a.msl", "/d/b.msl"]} />);
    fireEvent.click(screen.getByTestId("candidate-oracle-synthesize"));
    fireEvent.change(screen.getByTestId("candidate-oracle-synth-name"), { target: { value: "bad-name" } });
    expect(screen.getByTestId("candidate-verify-oracle")).toBeDisabled();
    expect(screen.getByTestId("candidate-oracle-synth-name-error")).toBeInTheDocument();
    fireEvent.change(screen.getByTestId("candidate-oracle-synth-name"), { target: { value: "good_name" } });
    expect(screen.getByTestId("candidate-verify-oracle")).toBeEnabled();
    expect(screen.queryByTestId("candidate-oracle-synth-name-error")).toBeNull();
  });

  it("cancels a running verification", async () => {
    discoverApi.startDiscoverJob.mockResolvedValue({ task_id: "v2", status: "queued" });
    render(<CandidateOracleCheck dumpPaths={["/d/a.msl", "/d/b.msl"]} />);
    await act(async () => { fireEvent.click(screen.getByTestId("candidate-verify-oracle")); });
    await act(async () => { fireEvent.click(screen.getByTestId("candidate-oracle-progress-cancel")); });
    expect(imageApi.cancelImageJob).toHaveBeenCalledWith("v2");
    expect(screen.getByTestId("candidate-oracle-cancelled")).toBeInTheDocument();
  });

  it("re-attaches to its job after the tab is left and shows the finished result", async () => {
    discoverApi.startDiscoverJob.mockResolvedValue({ task_id: "v3", status: "queued" });
    const paths = ["/d/a.msl", "/d/b.msl"];
    render(<CandidateOracleCheck dumpPaths={paths} />);
    await act(async () => { fireEvent.click(screen.getByTestId("candidate-verify-oracle")); });
    cleanup();
    render(<CandidateOracleCheck dumpPaths={paths} />);
    expect(screen.getByTestId("candidate-verify-oracle")).toBeDisabled();
    act(() => task("v3").onDone({ extra: DISCOVERY }));
    expect(screen.getByTestId("candidate-oracle-verdict")).toBeInTheDocument();
    cleanup();
    render(<CandidateOracleCheck dumpPaths={paths} />);
    expect(screen.getByTestId("candidate-oracle-verdict")).toHaveAttribute("data-verdict", "recovered");
    expect(screen.getAllByTestId("candidate-oracle-row")).toHaveLength(3);
    expect(discoverApi.startDiscoverJob).toHaveBeenCalledTimes(1);
  });
});

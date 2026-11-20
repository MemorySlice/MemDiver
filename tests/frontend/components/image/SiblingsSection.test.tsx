import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import "@/i18n";

import type { SiblingDiffResult, SiblingGroup, SiblingsResult } from "@/api/image-siblings";
import { useAppStore } from "@/stores/app-store";
import { useDumpStore } from "@/stores/dump-store";
import { useImageStore } from "@/stores/image-store";

const api = vi.hoisted(() => ({ startSiblingsJob: vi.fn(), startSiblingDiffJob: vi.fn() }));
vi.mock("@/api/image-siblings", () => api);
vi.mock("@/api/client", () => ({
  getPathInfo: vi.fn(async () => ({ file_size: 1 })),
  readableFailure: (e: unknown) => (e instanceof Error ? e.message : String(e)),
}));
type Cbs = Record<string, (...args: unknown[]) => void>;
const ws = vi.hoisted(() => ({ calls: [] as { taskId: string | null; cbs: Cbs }[] }));
vi.mock("@/hooks/useTaskProgress", () => ({
  useTaskProgress: (taskId: string | null, cbs: Cbs) => { ws.calls.push({ taskId, cbs }); },
}));

const { SiblingsSection } = await import("@/components/image/SiblingsSection");
const task = (id: string) => [...ws.calls].reverse().find((c) => c.taskId === id)!.cbs;

const member = (pid: number, role: string, analysed: boolean, pct: number | null) => ({
  pid, ppid: 1, comm: "dropbear", exe_path: "/usr/sbin/dropbear", build_id: "abcdef0123456789",
  role, analysed, view_path: analysed ? `/case/p${pid}.mdview` : null,
  accounting: pct === null ? null : { rss: 100, private_dirty: 1, private_clean: 1, shared: 1, private_pct: pct },
});
const GROUP: SiblingGroup = {
  identity_kind: "build_id", identity: "abcdef0123456789", family_root: 1, shape: "forked",
  analysis_pids: [20, 21], members: [
    member(10, "listener", false, null), member(20, "child", true, 41.6), member(21, "child", true, 38),
  ],
};
const SIBLINGS: SiblingsResult = { image: "/img.lime", count: 1, groups: [GROUP] };
const cand = (rank: number, va20: number | null, taxonomy = "session_secret_candidate") => ({
  rank, length: 32, score: 0.5 + rank / 10, slab_offset: rank * 64, taxonomy,
  members: [
    { pid: 20, va: va20, va_hex: va20 === null ? null : `0x${va20.toString(16)}`, share_class: "private" },
    { pid: 21, va: 0x9000 + rank, va_hex: `0x${(0x9000 + rank).toString(16)}`, share_class: "private" },
  ],
  propagation: rank === 1 ? [{ path: "ctx->mac_key", depth: 1, state: "paired" }] : undefined,
});
const DIFF: SiblingDiffResult = {
  image: "/img.lime",
  members: [
    { pid: 20, comm: "dropbear", role: "child", view_path: "/case/p20.mdview" },
    { pid: 21, comm: "dropbear", role: "child", view_path: "/case/p21.mdview" },
  ],
  regime: { regime: "module_relative", reason: "default", explanation: "why", shape: "forked" },
  num_candidates: 2, candidates: [cand(1, 0x7000), cand(2, null)],
};

beforeEach(() => {
  Object.values(api).forEach((m) => m.mockReset());
  ws.calls.length = 0;
  useDumpStore.getState().clearAll();
  useAppStore.getState().setHexFocus(null);
  useAppStore.getState().setMode("exploration");
  useImageStore.getState().reset();
  useImageStore.setState({ imagePath: "/img.lime", caseDir: "" });
});

async function findSiblings() {
  api.startSiblingsJob.mockResolvedValue({ task_id: "s1", status: "pending" });
  render(<SiblingsSection />);
  fireEvent.click(screen.getByTestId("siblings-find"));
  await waitFor(() => expect(ws.calls.some((c) => c.taskId === "s1")).toBe(true));
  task("s1").onDone({ extra: SIBLINGS });
}

describe("SiblingsSection", () => {
  it("computes nothing until asked", () => {
    render(<SiblingsSection />);
    expect(api.startSiblingsJob).not.toHaveBeenCalled();
    expect(screen.queryByTestId("sibling-group")).toBeNull();
  });

  it("requests the siblings job with views and lists shape, members, private %, build-id", async () => {
    await findSiblings();
    expect(api.startSiblingsJob).toHaveBeenCalledWith(
      expect.objectContaining({ image_path: "/img.lime", open_views: true, min_members: 2 }));
    expect(await screen.findByTestId("sibling-shape")).toHaveTextContent("forked");
    expect(screen.getByTestId("sibling-build-id")).toHaveTextContent("abcdef01");
    expect(screen.getByTestId("sibling-build-id")).not.toHaveTextContent("abcdef0123");
    const rows = screen.getAllByTestId("sibling-member");
    expect(rows).toHaveLength(3);
    expect(within(rows[1]).getByText("42%")).toBeInTheDocument();
    expect(within(rows[1]).getByText("child")).toBeInTheDocument();
    expect(within(rows[0]).getByText("listener")).toBeInTheDocument();
  });

  it("requires confirmation before switching from Verification to compare", async () => {
    useAppStore.getState().setMode("verification");
    await findSiblings();
    fireEvent.click(await screen.findByTestId("sibling-open-group"));
    expect(useAppStore.getState().mode).toBe("verification");
    expect(useDumpStore.getState().selectedDumpIds).toHaveLength(0);
    fireEvent.click(screen.getByRole("button", { name: "Switch and compare" }));
    await waitFor(() => expect(useDumpStore.getState().selectedDumpIds).toHaveLength(2));
    expect(useAppStore.getState().mode).toBe("exploration");
  });

  it("opens the group's N views side by side", async () => {
    await findSiblings();
    fireEvent.click(await screen.findByTestId("sibling-open-group"));
    await waitFor(() => expect(useDumpStore.getState().selectedDumpIds).toHaveLength(2));
    const s = useDumpStore.getState();
    expect(s.dumps.map((d) => d.path)).toEqual(["/case/p20.mdview", "/case/p21.mdview"]);
    expect(s.mainView).toBe("sideBySide");
  });

  it("runs the differential and jumps a row to the member's VA", async () => {
    await findSiblings();
    api.startSiblingDiffJob.mockResolvedValue({ task_id: "d1", status: "pending" });
    fireEvent.click(await screen.findByTestId("sibling-run-diff"));
    await waitFor(() => expect(ws.calls.some((c) => c.taskId === "d1")).toBe(true));
    expect(api.startSiblingDiffJob).toHaveBeenCalledWith(
      expect.objectContaining({ image_path: "/img.lime", pids: [20, 21] }));
    task("d1").onDone({ extra: DIFF });
    expect(await screen.findByTestId("sibling-regime")).toHaveTextContent("module_relative");
    const rows = screen.getAllByTestId("sibling-candidate-row");
    expect(rows).toHaveLength(2);
    expect(within(rows[0]).getByText("0x7000")).toBeInTheDocument();
    expect(within(rows[0]).getByText("ctx->mac_key")).toBeInTheDocument();
    expect(within(rows[0]).getByText("session secret candidate")).toBeInTheDocument();
    fireEvent.click(rows[0]);
    await waitFor(() => expect(useAppStore.getState().hexFocus).toEqual({ offset: 0x7000, length: 32 }));
    expect(useDumpStore.getState().dumps.map((d) => d.path)).toContain("/case/p20.mdview");
  });

  it("switching member shows that member's VAs; an unmapped row is inert", async () => {
    await findSiblings();
    api.startSiblingDiffJob.mockResolvedValue({ task_id: "d1", status: "pending" });
    fireEvent.click(await screen.findByTestId("sibling-run-diff"));
    await waitFor(() => expect(ws.calls.some((c) => c.taskId === "d1")).toBe(true));
    task("d1").onDone({ extra: DIFF });
    const rows = await screen.findAllByTestId("sibling-candidate-row");
    fireEvent.click(rows[1]);
    expect(useAppStore.getState().hexFocus).toBeNull();
    fireEvent.change(screen.getByTestId("sibling-member-select"), { target: { value: "21" } });
    const after = screen.getAllByTestId("sibling-candidate-row");
    expect(after[1]).toHaveAttribute("data-va", String(0x9002));
    fireEvent.click(after[1]);
    await waitFor(() => expect(useAppStore.getState().hexFocus?.offset).toBe(0x9002));
  });

  it("disables the actions for a group with fewer than two analysed members", async () => {
    api.startSiblingsJob.mockResolvedValue({ task_id: "s1", status: "pending" });
    render(<SiblingsSection />);
    fireEvent.click(screen.getByTestId("siblings-find"));
    await waitFor(() => expect(ws.calls.some((c) => c.taskId === "s1")).toBe(true));
    task("s1").onDone({ extra: { ...SIBLINGS, groups: [{ ...GROUP, analysis_pids: [20], members: [GROUP.members[1]] }] } });
    expect(await screen.findByTestId("sibling-run-diff")).toBeDisabled();
    expect(screen.getByTestId("sibling-open-group")).toBeDisabled();
  });

  it("says so when no group exists", async () => {
    api.startSiblingsJob.mockResolvedValue({ task_id: "s1", status: "pending" });
    render(<SiblingsSection />);
    fireEvent.click(screen.getByTestId("siblings-find"));
    await waitFor(() => expect(ws.calls.some((c) => c.taskId === "s1")).toBe(true));
    task("s1").onDone({ extra: { ...SIBLINGS, count: 0, groups: [] } });
    expect(await screen.findByTestId("siblings-empty")).toBeInTheDocument();
  });
});

import { beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import "@/i18n";

import { useDiscoverJobStore } from "@/stores/discover-job-store";
import { DISCOVERY } from "../image/discover-fixtures";

const discoverApi = vi.hoisted(() => ({ startDiscoverJob: vi.fn() }));
vi.mock("@/api/vol3-discover", () => discoverApi);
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

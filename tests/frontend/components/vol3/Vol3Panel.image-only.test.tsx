import { beforeEach, describe, expect, it, vi } from "vitest";
import { act, fireEvent, render, screen } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import "@/i18n";

import { invalidateImageViewFacts } from "@/hooks/useImageViewFacts";
import { useAppStore } from "@/stores/app-store";
import { useDumpStore } from "@/stores/dump-store";
import { useImageStore } from "@/stores/image-store";
import { useSelectionStore } from "@/stores/selection-store";

const api = vi.hoisted(() => ({
  listVol3Plugins: vi.fn(), describeVol3Plugin: vi.fn(), runVol3Plugin: vi.fn(),
  execVol3OnView: vi.fn(), cancelVol3Job: vi.fn(), listVol3Sources: vi.fn(),
}));
vi.mock("@/api/vol3", async (orig) => ({ ...(await orig<typeof import("@/api/vol3")>()), ...api }));
const client = vi.hoisted(() => ({ previewImport: vi.fn(), getPageStates: vi.fn() }));
vi.mock("@/api/client", async (orig) => ({ ...(await orig<typeof import("@/api/client")>()), ...client }));
vi.mock("@/hooks/useTaskProgress", () => ({ useTaskProgress: () => {} }));
const { Vol3Panel } = await import("@/components/vol3/Vol3Panel");

const IMAGE_VIEW = "/cases/win/views/win10_x64.image.isf-1.mdview";
const PLUGINS = [
  { name: "windows.pslist.PsList", description: "processes", version: "3", pid_argument: "pid", runner: "inprocess", source: "volatility3" },
  { name: "memdiver.ssh.SSHKeys", description: "ssh keys", pid_argument: "pid", runner: "subprocess", source: "memdiver" },
  { name: "mine.MemDiverSynthMine", description: "synthesized", pid_argument: "pid", runner: "subprocess", source: "case" },
];

async function pick(name: string) {
  const option = (await screen.findAllByTestId("plugin-option")).find((b) => b.textContent?.includes(name))!;
  await act(async () => { fireEvent.click(option); });
}

beforeEach(() => {
  [...Object.values(api), ...Object.values(client)].forEach((m) => m.mockReset());
  invalidateImageViewFacts();
  useDumpStore.getState().clearAll();
  useImageStore.getState().reset();
  useSelectionStore.getState().setPid(null);
  api.listVol3Plugins.mockResolvedValue({ os_family: "windows", target: "image", count: PLUGINS.length, plugins: PLUGINS });
  api.listVol3Sources.mockResolvedValue({ sources: [] });
  useAppStore.setState({ inputMode: "file" });
  useImageStore.setState({ imagePath: "/w.raw", kernelViewPath: IMAGE_VIEW });
  const id = useDumpStore.getState().addDump({ path: IMAGE_VIEW, name: "win10_x64.image.isf-1.mdview", size: 10, format: "raw" });
  useDumpStore.getState().setActiveDump(id);
  client.previewImport.mockResolvedValue({ view_kind: "image", view: { kind: "image", has_profile: true, image_path: "/w.raw" } });
});

describe("Vol3Panel on an image view", () => {
  it("runs a stock plugin as a vol subprocess on the image view (never in-process)", async () => {
    render(<Vol3Panel />);
    await pick("windows.pslist.PsList");
    expect(await screen.findByTestId("vol3-exec-view-form")).toBeInTheDocument();
    expect(api.describeVol3Plugin).not.toHaveBeenCalled();
    expect(screen.getByTestId("vol3-exec-view-target")).toHaveTextContent(IMAGE_VIEW);
    expect(screen.queryByTestId("vol3-mode-processes")).not.toBeInTheDocument();
  });

  it("lists the view's case plugins and pre-fills --pid with the selected process", async () => {
    useSelectionStore.getState().setPid(5996);
    render(<Vol3Panel />);
    await pick("mine.MemDiverSynthMine");
    expect(api.listVol3Plugins).toHaveBeenCalledWith("linux", { viewPath: IMAGE_VIEW, caseDir: "/cases/win" }, expect.any(AbortSignal));
    expect(screen.getByTestId("vol3-exec-view-args")).toHaveValue("--pid 5996");
  });

  it("re-scopes the form when another process is selected (never a stale --pid)", async () => {
    useSelectionStore.getState().setPid(5996);
    render(<Vol3Panel />);
    await pick("memdiver.ssh.SSHKeys");
    expect(screen.getByTestId("vol3-exec-view-args")).toHaveValue("--pid 5996");
    act(() => useSelectionStore.getState().setPid(796));
    expect(screen.getByTestId("vol3-exec-view-args")).toHaveValue("--pid 796");
  });
});

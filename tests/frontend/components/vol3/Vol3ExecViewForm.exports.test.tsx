import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import "@/i18n";

import * as download from "@/utils/download";
import type { Vol3ExecViewResult, Vol3Plugin } from "@/api/vol3";

const api = vi.hoisted(() => ({ execVol3OnView: vi.fn(), cancelVol3Job: vi.fn() }));
vi.mock("@/api/vol3", async (orig) => ({ ...(await orig<typeof import("@/api/vol3")>()), ...api }));
vi.mock("@/hooks/useTaskProgress", () => ({ useTaskProgress: () => undefined }));
const { Vol3ExecViewForm } = await import("@/components/vol3/Vol3ExecViewForm");
const { ExecExportList } = await import("@/components/vol3/ExecExportList");

const PLUGIN = { name: "memdiver.ssh.SSHKeys", description: "", version: "1", pid_argument: null,
  runner: "subprocess", source: "memdiver" } as unknown as Vol3Plugin;

const result = (exports?: Vol3ExecViewResult["exports"]): Vol3ExecViewResult => ({
  ok: true, returncode: 0, plugin: PLUGIN.name, image_path: "/img.lime", plugin_dirs: [], symbol_dirs: [], args: [],
  rows: [{ Name: "k" }], row_count: 1, truncated: false, stderr_tail: "", framework: null,
  vol_command: "vol x", launcher: null, elapsed_s: 1, out_dir: "/h/exports/r", output_files: ["keys.log"],
  view: { view_path: "/v.mdview", image_path: "/img.lime", isf: "/i.json", os_family: "linux",
    symbol_source: "view_profile", pid: null, pid_flag: null },
  exports,
});

beforeEach(() => api.execVol3OnView.mockReset());

describe("ExecExportList", () => {
  it("renders nothing without exported files", () => {
    const { container } = render(<ExecExportList exports={[]} />);
    expect(container).toBeEmptyDOMElement();
    expect(render(<ExecExportList exports={undefined} />).container).toBeEmptyDOMElement();
  });

  it("lists each file with its size and a download button", () => {
    render(<ExecExportList exports={[
      { name: "keys.log", size: 1536, download_url: "/api/vol3/exports/abc/keys.log" },
      { name: "a b.json", size: 12, download_url: "/api/vol3/exports/abc/a%20b.json" },
    ]} />);
    const rows = screen.getAllByTestId("vol3-exec-view-export");
    expect(rows).toHaveLength(2);
    expect(within(rows[0]).getByTestId("vol3-exec-view-export-size")).toHaveTextContent("1.5 KiB");
    expect(within(rows[0]).getByTestId("vol3-exec-view-export-download")).toHaveAttribute("type", "button");
  });

  it("downloads through the API client (fetch), not a plain link", async () => {
    const fetchMock = vi.fn().mockResolvedValue(new Response("secret", { status: 200 }));
    vi.stubGlobal("fetch", fetchMock);
    const saved = vi.spyOn(download, "downloadBlobFile").mockImplementation(() => undefined);
    render(<ExecExportList exports={[{ name: "keys.log", size: 6, download_url: "/api/vol3/exports/abc/keys.log" }]} />);
    fireEvent.click(screen.getByTestId("vol3-exec-view-export-download"));
    await waitFor(() => expect(saved).toHaveBeenCalledTimes(1));
    expect(fetchMock).toHaveBeenCalledWith("/api/vol3/exports/abc/keys.log", undefined);
    expect(saved.mock.calls[0][1]).toBe("keys.log");
    vi.unstubAllGlobals();
    saved.mockRestore();
  });

  it("shows the refusal when the download is rejected (a token is required)", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(
      new Response('{"detail":"Missing or invalid API credentials"}', { status: 401 })));
    const saved = vi.spyOn(download, "downloadBlobFile").mockImplementation(() => undefined);
    render(<ExecExportList exports={[{ name: "keys.log", size: 6, download_url: "/api/vol3/exports/abc/keys.log" }]} />);
    fireEvent.click(screen.getByTestId("vol3-exec-view-export-download"));
    expect(await screen.findByTestId("vol3-exec-view-export-error")).toHaveTextContent("Missing or invalid API credentials");
    expect(saved).not.toHaveBeenCalled();
    vi.unstubAllGlobals();
    saved.mockRestore();
  });
});

describe("Vol3ExecViewForm exports", () => {
  it("shows the exported files of a finished run", async () => {
    api.execVol3OnView.mockResolvedValue(result([
      { name: "keys.log", size: 6, download_url: "/api/vol3/exports/abc/keys.log" }]));
    render(<Vol3ExecViewForm plugin={PLUGIN} viewPath="/v.mdview" pidScoped={false} />);
    fireEvent.click(screen.getByTestId("vol3-exec-view-async"));
    fireEvent.click(screen.getByTestId("vol3-exec-view-run"));
    expect(await screen.findByTestId("vol3-exec-view-exports")).toBeInTheDocument();
    await waitFor(() => expect(screen.getByTestId("vol3-exec-view-export-name")).toHaveTextContent("keys.log"));
  });

  it("shows no export block for a run that wrote nothing", async () => {
    api.execVol3OnView.mockResolvedValue(result([]));
    render(<Vol3ExecViewForm plugin={PLUGIN} viewPath="/v.mdview" pidScoped={false} />);
    fireEvent.click(screen.getByTestId("vol3-exec-view-async"));
    fireEvent.click(screen.getByTestId("vol3-exec-view-run"));
    await screen.findByTestId("vol3-exec-view-facts");
    expect(screen.queryByTestId("vol3-exec-view-exports")).toBeNull();
  });
});

import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import "@/i18n";

import type { EmittedPlugin } from "@/api/pipeline";

const getEmittedPlugin = vi.fn();
const execVol3Plugin = vi.fn();
vi.mock("@/api/pipeline", async (orig) => ({
  ...(await orig<typeof import("@/api/pipeline")>()),
  getEmittedPlugin: (...a: unknown[]) => getEmittedPlugin(...a),
}));
vi.mock("@/api/vol3", async (orig) => ({
  ...(await orig<typeof import("@/api/vol3")>()),
  execVol3Plugin: (...a: unknown[]) => execVol3Plugin(...a),
}));

const { EmittedPluginPanel } = await import("@/components/pipeline/results/EmittedPluginPanel");

const INFO: EmittedPlugin = {
  task_id: "t1", plugin_dir: "/tasks/t1/emit_plugin", plugin_file: "/tasks/t1/emit_plugin/p.py",
  plugin_name: "p.MemDiverSynthPlugin", proven: true, proven_hits: 4, oracle_kind: "gocryptfs-gcm",
  self_test: { rows: 2, proven: 2, error: null },
  dumps: [
    { index: 0, path: "/d/aes.msl", name: "aes.msl", proven: true, proven_hits: 2, args: [] },
    { index: 1, path: "/d/x.msl", name: "x.msl", proven: true, proven_hits: 2,
      args: ["--oracle-sample", "/s/x.oracle"] },
  ],
};

const RESULT = {
  ok: true, returncode: 0, plugin: INFO.plugin_name, image_path: "/d/x.msl", plugin_dirs: [], symbol_dirs: [],
  args: [], rows: [{ Proven: "oracle:gocryptfs-gcm", KeyHex: "ab" }], row_count: 1, truncated: false,
  stderr_tail: "", framework: "Volatility 3 Framework 2.27.0", vol_command: "vol ...", launcher: "vol",
  elapsed_s: 2.5, out_dir: null, output_files: [],
};

beforeEach(() => { getEmittedPlugin.mockReset(); execVol3Plugin.mockReset(); });

describe("EmittedPluginPanel", () => {
  it("shows the folder, the vol name and the proof", async () => {
    getEmittedPlugin.mockResolvedValue(INFO);
    render(<EmittedPluginPanel taskId="t1" />);
    expect(await screen.findByTestId("emitted-plugin-dir")).toHaveValue("/tasks/t1/emit_plugin");
    expect(getEmittedPlugin).toHaveBeenCalledWith("t1");
    expect(screen.getByTestId("emitted-plugin-proof")).toHaveTextContent("p.MemDiverSynthPlugin");
    expect(screen.getByTestId("emitted-plugin-proof")).toHaveTextContent("4 proven hit(s)");
    expect(screen.getByTestId("emitted-plugin-self-test")).toHaveTextContent("2 row(s), 2 proven");
  });

  it("runs the plugin by task id on the picked dump with that dump's proof arguments", async () => {
    getEmittedPlugin.mockResolvedValue(INFO);
    execVol3Plugin.mockResolvedValue(RESULT);
    render(<EmittedPluginPanel taskId="t1" />);
    fireEvent.change(await screen.findByTestId("emitted-plugin-dump"), { target: { value: "1" } });
    expect(screen.getByTestId("emitted-plugin-args")).toHaveTextContent("--oracle-sample /s/x.oracle");
    fireEvent.click(screen.getByTestId("emitted-plugin-run"));
    await waitFor(() => expect(screen.getByTestId("synth-exec-summary")).toHaveTextContent("1 row(s), 1 proven"));
    expect(execVol3Plugin).toHaveBeenCalledWith({
      plugin: "p.MemDiverSynthPlugin", image_path: "/d/x.msl", task_id: "t1",
      args: ["--oracle-sample", "/s/x.oracle"] });
    expect(execVol3Plugin.mock.calls[0][0]).not.toHaveProperty("plugin_dirs");
  });

  it("shows the server's refusal", async () => {
    getEmittedPlugin.mockResolvedValue(INFO);
    execVol3Plugin.mockRejectedValue(new Error("not a dump of this run"));
    render(<EmittedPluginPanel taskId="t1" />);
    fireEvent.click(await screen.findByTestId("emitted-plugin-run"));
    expect(await screen.findByTestId("emitted-plugin-error")).toHaveTextContent("not a dump of this run");
  });

  it("renders nothing for a run without an emitted plugin", async () => {
    getEmittedPlugin.mockRejectedValue(new Error("404"));
    const { container } = render(<EmittedPluginPanel taskId="t1" />);
    await waitFor(() => expect(getEmittedPlugin).toHaveBeenCalled());
    expect(container).toBeEmptyDOMElement();
  });
});

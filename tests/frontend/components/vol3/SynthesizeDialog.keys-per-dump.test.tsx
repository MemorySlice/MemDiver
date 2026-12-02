import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import "@/i18n";

import { useDumpStore } from "@/stores/dump-store";
import { KEY1, KEY2, RUN1, RUN2, SYNTH } from "./synth-fixtures";

const api = vi.hoisted(() => ({
  synthesizeVol3Plugin: vi.fn(), listFormatOracles: vi.fn(), suggestFormatOracle: vi.fn(),
  getVol3PluginDir: vi.fn(),
}));
vi.mock("@/api/vol3", async (orig) => ({ ...(await orig<typeof import("@/api/vol3")>()), ...api }));

const { SynthesizeDialog } = await import("@/components/vol3/SynthesizeDialog");

const pick = (id: string, value: string, index = 0) =>
  fireEvent.change(screen.getAllByTestId(id)[index], { target: { value } });
const sent = () => api.synthesizeVol3Plugin.mock.calls[0][0];

beforeEach(() => {
  Object.values(api).forEach((m) => m.mockReset());
  api.getVol3PluginDir.mockResolvedValue({ path: "/p" });
  api.listFormatOracles.mockRejectedValue(new Error("down"));
  api.suggestFormatOracle.mockResolvedValue({ dump_path: RUN1, suggestion: null, reason: "none" });
  api.synthesizeVol3Plugin.mockResolvedValue(SYNTH);
  useDumpStore.setState({ dumps: [] });
});

describe("SynthesizeDialog: a key set with one key per dump, proven on a held-out capture", () => {
  it("sends each label's per-dump keys and the held-out prove paths", () => {
    render(<SynthesizeDialog initialDumps={[RUN1, RUN2]} onClose={vi.fn()} />);
    pick("synth-keys-kind", "ssh");
    pick("synth-key-secret", `${KEY1}, ${KEY2}`);
    pick("synth-prove-paths", "/data/held_out.msl\n");
    fireEvent.click(screen.getByTestId("synth-submit"));
    expect(sent().keys).toEqual([{ label: "enc_c2s", key_hex: [KEY1, KEY2] }]);
    expect(sent().prove_paths).toEqual(["/data/held_out.msl"]);
  });

  it("refuses a key count that matches neither one nor the dumps", () => {
    render(<SynthesizeDialog initialDumps={[RUN1, RUN2]} onClose={vi.fn()} />);
    pick("synth-keys-kind", "ssh");
    pick("synth-key-secret", `${KEY1},${KEY2},${KEY1}`);
    fireEvent.click(screen.getByTestId("synth-submit"));
    expect(api.synthesizeVol3Plugin).not.toHaveBeenCalled();
    expect(screen.getByTestId("synth-validation")).toHaveTextContent(/one key per dump/);
  });
});

import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import "@/i18n";

import { useDumpStore } from "@/stores/dump-store";
import { KEY1, RUN1, SYNTH } from "./synth-fixtures";

const api = vi.hoisted(() => ({
  synthesizeVol3Plugin: vi.fn(), listFormatOracles: vi.fn(), suggestFormatOracle: vi.fn(),
  getVol3PluginDir: vi.fn(),
}));
vi.mock("@/api/vol3", async (orig) => ({ ...(await orig<typeof import("@/api/vol3")>()), ...api }));

const { SynthesizeDialog } = await import("@/components/vol3/SynthesizeDialog");

const mount = () => render(<SynthesizeDialog initialDumps={[RUN1]} initialSecretHex={KEY1} onClose={vi.fn()} />);
const pick = (id: string, value: string) =>
  fireEvent.change(screen.getByTestId(id), { target: { value } });
const sent = () => api.synthesizeVol3Plugin.mock.calls[0][0];

beforeEach(() => {
  Object.values(api).forEach((m) => m.mockReset());
  api.getVol3PluginDir.mockResolvedValue({ path: "/p" });
  api.listFormatOracles.mockRejectedValue(new Error("down"));
  api.suggestFormatOracle.mockResolvedValue({ dump_path: RUN1, suggestion: null, reason: "none" });
  api.synthesizeVol3Plugin.mockResolvedValue(SYNTH);
  useDumpStore.setState({ dumps: [] });
});

describe("SynthesizeDialog memory-only oracles", () => {
  it("shows the chain / protocol controls only for their kinds", () => {
    mount();
    expect(screen.queryByTestId("synth-chain")).toBeNull();
    expect(screen.queryByTestId("synth-protocol")).toBeNull();
    pick("synth-oracle", "derived-state");
    expect(screen.getByTestId("synth-chain")).toBeInTheDocument();
    expect(screen.getByTestId("synth-memory-only")).toBeInTheDocument();
    pick("synth-oracle", "packet-residue");
    expect(screen.queryByTestId("synth-chain")).toBeNull();
    expect(screen.getByTestId("synth-protocol")).toBeInTheDocument();
  });

  it("sends the chain as oracle_params for derived-state", () => {
    mount();
    pick("synth-oracle", "derived-state");
    pick("synth-chain", "chacha20-keystream");
    fireEvent.click(screen.getByTestId("synth-submit"));
    expect(sent().oracle_kind).toBe("derived-state");
    expect(sent().oracle_params).toEqual({ chain: "chacha20-keystream" });
  });

  it("sends the protocol as oracle_params for packet-residue", () => {
    mount();
    pick("synth-oracle", "packet-residue");
    pick("synth-protocol", "wireguard");
    fireEvent.click(screen.getByTestId("synth-submit"));
    expect(sent().oracle_params).toEqual({ protocol: "wireguard" });
  });

  it("sends no oracle_params for a kind without any", () => {
    mount();
    fireEvent.click(screen.getByTestId("synth-submit"));
    expect(sent().oracle_params).toBeUndefined();
    expect(sent().keys_kind).toBeUndefined();
  });
});

describe("SynthesizeDialog keys_kind", () => {
  it("sends labelled keys and keys_kind instead of secret_hex", () => {
    mount();
    pick("synth-keys-kind", "ssh");
    fireEvent.change(screen.getByTestId("synth-key-secret"), { target: { value: KEY1 } });
    fireEvent.click(screen.getByTestId("synth-submit"));
    expect(sent().keys_kind).toBe("ssh");
    expect(sent().keys).toEqual([{ label: "enc_c2s", key_hex: KEY1 }]);
    expect(sent().secret_hex).toBeUndefined();
  });

  it("refuses a key without a value", () => {
    mount();
    pick("synth-keys-kind", "ssh");
    fireEvent.click(screen.getByTestId("synth-submit"));
    expect(screen.getByTestId("synth-validation")).toHaveTextContent("label and a hex value");
    expect(api.synthesizeVol3Plugin).not.toHaveBeenCalled();
  });

  it("adds and removes key rows", () => {
    mount();
    pick("synth-keys-kind", "ssh");
    fireEvent.click(screen.getByTestId("synth-key-add"));
    expect(screen.getAllByTestId("synth-key")).toHaveLength(2);
    fireEvent.click(screen.getAllByTestId("synth-key-remove")[0]);
    expect(screen.getAllByTestId("synth-key")).toHaveLength(1);
  });
});

describe("SynthesizeDialog per-dump secret in multi-key mode", () => {
  it("hides the per-dump secret when keys_kind=ssh and shows it otherwise", () => {
    mount();
    expect(screen.getAllByTestId("synth-dump-secret").length).toBe(1);
    pick("synth-keys-kind", "ssh");
    expect(screen.queryByTestId("synth-dump-secret")).toBeNull();
    pick("synth-keys-kind", "");
    expect(screen.getAllByTestId("synth-dump-secret").length).toBe(1);
  });
});

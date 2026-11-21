import { beforeEach, describe, expect, it, vi } from "vitest";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import "@/i18n";

import { useDumpStore } from "@/stores/dump-store";
import { KEY1, KEY2, RUN1, RUN2 } from "./synth-fixtures";

const api = vi.hoisted(() => ({
  synthesizeVol3Plugin: vi.fn(), listFormatOracles: vi.fn(), suggestFormatOracle: vi.fn(),
}));
vi.mock("@/api/vol3", async (orig) => ({ ...(await orig<typeof import("@/api/vol3")>()), ...api }));

const { SynthesizeDialog } = await import("@/components/vol3/SynthesizeDialog");

beforeEach(() => {
  Object.values(api).forEach((m) => m.mockReset());
  api.listFormatOracles.mockRejectedValue(new Error("offline"));
  api.synthesizeVol3Plugin.mockReturnValue(new Promise(() => {}));
  useDumpStore.setState({ dumps: [] });
});

describe("SynthesizeDialog with one secret per dump", () => {
  it("prefills each dump with its own key and sends them as a list", async () => {
    api.suggestFormatOracle.mockRejectedValue(new Error("offline"));
    render(<SynthesizeDialog initialDumps={[RUN1, RUN2]} initialSecretsHex={[KEY1, KEY2]}
      initialOracle={{ kind: "packet-residue", protocol: "ssh" }} initialName="memdiver_mac_r6" onClose={vi.fn()} />);
    const secrets = screen.getAllByTestId("synth-dump-secret") as HTMLInputElement[];
    expect(secrets.map((s) => s.value)).toEqual([KEY1, KEY2]);
    expect(screen.getByTestId("synth-per-dump-prefilled")).toBeInTheDocument();
    expect((screen.getByTestId("synth-protocol") as HTMLSelectElement).value).toBe("ssh");
    await act(async () => { fireEvent.click(screen.getByTestId("synth-submit")); });
    await waitFor(() => expect(api.synthesizeVol3Plugin).toHaveBeenCalled());
    const body = api.synthesizeVol3Plugin.mock.calls[0][0];
    expect(body).toMatchObject({
      dump_paths: [RUN1, RUN2], secret_hex: [KEY1, KEY2], name: "memdiver_mac_r6",
      oracle_kind: "packet-residue", oracle_params: { protocol: "ssh" }, async: true,
    });
  });

  it("keeps the proving oracle over the server's suggestion", async () => {
    vi.useFakeTimers();
    try {
      api.suggestFormatOracle.mockResolvedValue({ dump_path: RUN1, reason: "", suggestion: {
        kind: "gocryptfs-gcm", sample_path: "/vault", params: {}, reason: "vault", confidence: "high",
        signal: "vault", sample_needed: null } });
      render(<SynthesizeDialog initialDumps={[RUN1, RUN2]} initialSecretsHex={[KEY1, KEY2]}
        initialOracle={{ kind: "derived-state", chain: "aes" }} onClose={vi.fn()} />);
      await act(async () => { await vi.advanceTimersByTimeAsync(500); });
      expect(api.suggestFormatOracle).toHaveBeenCalled();
      expect((screen.getByTestId("synth-oracle") as HTMLSelectElement).value).toBe("derived-state");
      expect((screen.getByTestId("synth-chain") as HTMLSelectElement).value).toBe("aes");
    } finally {
      vi.useRealTimers();
    }
  });

  it("without per-dump keys still prefills only the first dump", () => {
    api.suggestFormatOracle.mockRejectedValue(new Error("offline"));
    render(<SynthesizeDialog initialDumps={[RUN1, RUN2]} initialSecretHex={KEY1} onClose={vi.fn()} />);
    const rows = screen.getAllByTestId("synth-dump");
    expect((within(rows[0]).getByTestId("synth-dump-secret") as HTMLInputElement).value).toBe(KEY1);
    expect((within(rows[1]).getByTestId("synth-dump-secret") as HTMLInputElement).value).toBe("");
    expect(screen.queryByTestId("synth-per-dump-prefilled")).toBeNull();
  });
});

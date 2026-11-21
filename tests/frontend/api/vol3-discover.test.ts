import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const client = vi.hoisted(() => ({ getPageStates: vi.fn(), postJson: vi.fn() }));
vi.mock("@/api/client", async (orig) => ({ ...(await orig<typeof import("@/api/client")>()), ...client }));

const { keyIdOf, readKeyBytesAtVa, startDiscoverJob, vaSpanStartOf } = await import("@/api/vol3-discover");
const { useDumpStore } = await import("@/stores/dump-store");

/** A fake 4-byte "key" (not key material). */
const BYTES = new Uint8Array([1, 2, 3, 4]);
const b64 = btoa(String.fromCharCode(...BYTES));
const fetchMock = vi.fn();

beforeEach(() => {
  Object.values(client).forEach((m) => m.mockReset());
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
  client.getPageStates.mockResolvedValue({ regions: [{ base_addr: 0x5000 }, { base_addr: 0x1000 }] });
  fetchMock.mockResolvedValue({ ok: true, json: async () => ({ bytes: b64 }) });
});
afterEach(() => { vi.unstubAllGlobals(); });

describe("startDiscoverJob", () => {
  it("posts the compacted body to /api/vol3/discover", async () => {
    client.postJson.mockResolvedValue({ task_id: "t", status: "queued" });
    await startDiscoverJob({ dump_paths: ["/a.msl", "/b.msl"], case_dir: "" });
    expect(client.postJson).toHaveBeenCalledWith("/api/vol3/discover", { dump_paths: ["/a.msl", "/b.msl"] });
  });
});

describe("readKeyBytesAtVa", () => {
  it("reads the va view at va - span start and hands out the bytes when key_id matches", async () => {
    const keyId = await keyIdOf(BYTES);
    expect(keyId).toMatch(/^[0-9a-f]{16}$/);
    await expect(readKeyBytesAtVa("/p.mdview", { va: 0x1010, length: 4, key_id: keyId })).resolves.toBe("01020304");
    const url = new URL(fetchMock.mock.calls[0][0], "http://x");
    expect(url.pathname).toBe("/api/inspect/hex-raw");
    expect(Object.fromEntries(url.searchParams)).toEqual({
      dump_path: "/p.mdview", offset: String(0x10), length: "4", view: "va",
    });
  });

  it("returns null when the bytes are not the proven key", async () => {
    await expect(readKeyBytesAtVa("/p.mdview", { va: 0x1010, length: 4, key_id: "0000000000000000" })).resolves.toBeNull();
  });

  it("returns null on a short read or a failed request", async () => {
    const keyId = await keyIdOf(BYTES);
    await expect(readKeyBytesAtVa("/p.mdview", { va: 0x1010, length: 8, key_id: keyId })).resolves.toBeNull();
    fetchMock.mockResolvedValue({ ok: false, status: 500, json: async () => ({}) });
    await expect(readKeyBytesAtVa("/p.mdview", { va: 0x1010, length: 4, key_id: keyId })).resolves.toBeNull();
  });
});

describe("credentials of an encrypted dump", () => {
  const KEY = "ff".repeat(4);
  const withKeyMaterial = (path: string, keyMaterial: Record<string, string>) =>
    useDumpStore.setState({ dumps: [{ id: "d", path, keyMaterial }] as never });
  afterEach(() => { useDumpStore.setState({ dumps: [] }); });

  it("sends the dump's passphrase / key_hex / kem_key_hex on the read and the page-state lookup", async () => {
    withKeyMaterial("/enc.msl", { passphrase: "pw", key_hex: KEY, kem_key_hex: "ab" });
    const keyId = await keyIdOf(BYTES);
    await expect(readKeyBytesAtVa("/enc.msl", { va: 0x1010, length: 4, key_id: keyId })).resolves.toBe("01020304");
    const params = Object.fromEntries(new URL(fetchMock.mock.calls[0][0], "http://x").searchParams);
    expect(params).toMatchObject({ passphrase: "pw", key_hex: KEY, kem_key_hex: "ab" });
    expect(client.getPageStates).toHaveBeenCalledWith("/enc.msl", expect.objectContaining({ passphrase: "pw" }));
  });

  it("finds the lowest base of a large region list without spreading it", async () => {
    client.getPageStates.mockResolvedValue({ regions: Array.from({ length: 200_000 }, (_, i) => ({ base_addr: 9_000_000 - i })) });
    await expect(vaSpanStartOf("/big.msl")).resolves.toBe(9_000_000 - 199_999);
  });

  it("refuses a dump with no mapped regions", async () => {
    client.getPageStates.mockResolvedValue({ regions: [] });
    await expect(vaSpanStartOf("/none.msl")).rejects.toThrow(/no mapped regions/);
  });
});

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import {
  fetchChunkData,
  fetchHexRawJson,
  fetchHexRawPage,
  hexRawQuery,
} from "@/api/inspect";
import { useDumpStore } from "@/stores/dump-store";

function seedDump(path: string, keyMaterial?: Record<string, string>) {
  useDumpStore.setState({
    dumps: [{ id: "d1", path, keyMaterial } as never],
  });
}

function respond(body: unknown, status = 200) {
  const fetchMock = vi.fn(async () => new Response(JSON.stringify(body), { status }));
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}

const urlOf = (fetchMock: ReturnType<typeof vi.fn>): URL =>
  new URL(String(fetchMock.mock.calls[0][0]), "http://x");

beforeEach(() => seedDump("/d/a.msl"));
afterEach(() => vi.unstubAllGlobals());

describe("hexRawQuery", () => {
  it("carries every credential the dump has", () => {
    seedDump("/d/a.msl", { passphrase: "pw", key_hex: "aa", kem_key_hex: "bb" });
    const qs = hexRawQuery("/d/a.msl", 16, 32, "vas");
    expect(Object.fromEntries(qs)).toEqual({
      dump_path: "/d/a.msl",
      offset: "16",
      length: "32",
      view: "vas",
      passphrase: "pw",
      key_hex: "aa",
      kem_key_hex: "bb",
    });
  });

  it("sends no credential and no view when there are none", () => {
    expect(Object.fromEntries(hexRawQuery("/d/a.msl", 0, 1))).toEqual({
      dump_path: "/d/a.msl",
      offset: "0",
      length: "1",
    });
  });
});

describe("hex-raw reads", () => {
  it("fetchChunkData decodes the bytes and sends the credentials", async () => {
    seedDump("/d/a.msl", { passphrase: "pw" });
    const fetchMock = respond({ bytes: btoa("AB") });
    const bytes = await fetchChunkData("/d/a.msl", 0, 2, "raw");
    expect([...bytes]).toEqual([65, 66]);
    const url = urlOf(fetchMock);
    expect(url.pathname).toBe("/api/inspect/hex-raw");
    expect(url.searchParams.get("passphrase")).toBe("pw");
    expect(url.searchParams.get("view")).toBe("raw");
  });

  it("fetchChunkData throws on an error body and on a bad status", async () => {
    respond({ error: "boom" });
    await expect(fetchChunkData("/d/a.msl", 0, 2, "raw")).rejects.toThrow("boom");
    respond({}, 500);
    await expect(fetchChunkData("/d/a.msl", 0, 2, "raw")).rejects.toThrow();
  });

  it("fetchHexRawPage returns bytes and size, and an empty page on failure", async () => {
    respond({ bytes: btoa("A"), file_size: 9 });
    const page = await fetchHexRawPage("/d/a.msl", 0, 1);
    expect([...page.bytes]).toEqual([65]);
    expect(page.fileSize).toBe(9);
    respond({}, 400);
    expect(await fetchHexRawPage("/d/a.msl", 0, 1)).toEqual({ bytes: new Uint8Array(0), fileSize: 0 });
  });

  it("fetchHexRawJson returns the body whatever the status", async () => {
    respond({ file_size: 7 }, 400);
    expect(await fetchHexRawJson("/d/a.msl", 0, 1, "va")).toEqual({ file_size: 7 });
  });
});

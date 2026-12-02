import { describe, expect, it } from "vitest";

const { DEFAULT_DISCOVER_OPTIONS, badSynthName, discoverArgsOf } = await import("@/api/vol3-discover");

const DUMPS = ["/d/a.msl", "/d/b.msl"];
const args = (patch: Partial<typeof DEFAULT_DISCOVER_OPTIONS>) =>
  discoverArgsOf(DUMPS, { ...DEFAULT_DISCOVER_OPTIONS, ...patch });

describe("discoverArgsOf", () => {
  it("sends only the dumps when no option is set", () => {
    expect(args({})).toEqual({ dump_paths: DUMPS });
  });

  it("maps the residue flag, length and top", () => {
    expect(args({ residue: true, length: "32", top: "100000" }))
      .toEqual({ dump_paths: DUMPS, residue: true, lengths: [32], top: 100000 });
  });

  it("ignores blank, zero and non-integer numbers", () => {
    expect(args({ length: "0", top: "1.5" })).toEqual({ dump_paths: DUMPS });
    expect(args({ length: " ", top: "abc" })).toEqual({ dump_paths: DUMPS });
  });

  it("sends the protocol only with a packet-residue oracle", () => {
    expect(args({ oracleKind: "packet-residue", protocol: " wireguard " }))
      .toEqual({ dump_paths: DUMPS, oracle_kind: "packet-residue", oracle_params: { protocol: "wireguard" } });
    expect(args({ oracleKind: "packet-residue" })).toEqual({ dump_paths: DUMPS, oracle_kind: "packet-residue" });
    expect(args({ oracleKind: "", protocol: "wireguard" })).toEqual({ dump_paths: DUMPS });
  });

  it("sends synthesis fields only when synthesis is on", () => {
    expect(args({ synthName: "x", holdOut: "1" })).toEqual({ dump_paths: DUMPS });
    expect(args({ synthesize: true })).toEqual({ dump_paths: DUMPS, synthesize: true });
    expect(args({ synthesize: true, synthName: "wg", holdOut: "0" }))
      .toEqual({ dump_paths: DUMPS, synthesize: true, synth_name: "wg", hold_out: 0 });
  });

  it("copies the dump list", () => {
    expect(args({}).dump_paths).not.toBe(DUMPS);
  });
});

describe("badSynthName", () => {
  const on = { ...DEFAULT_DISCOVER_OPTIONS, synthesize: true };
  it("follows the backend NAME_PATTERN", () => {
    expect(badSynthName({ ...on, synthName: "memdiver_wggo_1" })).toBe(false);
    expect(badSynthName({ ...on, synthName: "_x" })).toBe(false);
    expect(badSynthName({ ...on, synthName: "1abc" })).toBe(true);
    expect(badSynthName({ ...on, synthName: "has-dash" })).toBe(true);
    expect(badSynthName({ ...on, synthName: "a".repeat(65) })).toBe(true);
  });
  it("lets a blank name (server default) and synthesis off through", () => {
    expect(badSynthName({ ...on, synthName: "  " })).toBe(false);
    expect(badSynthName({ ...DEFAULT_DISCOVER_OPTIONS, synthName: "bad-name" })).toBe(false);
  });
});

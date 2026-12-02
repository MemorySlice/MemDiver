import { describe, expect, it } from "vitest";

import { buildSynthRequest, labelKeyHexForm, validateDraft, type SynthDraft } from "@/components/vol3/synth-utils";
import { KEY1, KEY2, RUN1, RUN2 } from "./synth-fixtures";

/** A multi-key (ssh) draft over two dumps; *patch* replaces its keys or prove paths. */
const draft = (patch: Partial<SynthDraft> = {}): SynthDraft => ({
  dumps: [RUN1, RUN2].map((path) => ({ path, secretHex: "", samplePath: "" })),
  name: "win_ssh", oracleKind: "packet-residue", caseDir: "", context: "64",
  verifyOnMsl: true, allowHighEntropy: false, fullImage: "", pid: "", fullImageSample: "",
  fullImageSecretHex: "", symbolDirs: "", oracleChain: "aes", oracleProtocol: "ssh",
  keysKind: "ssh", keys: [{ label: "enc_c2s", secretHex: KEY1 }], provePaths: "", ...patch,
});

describe("labelKeyHexForm", () => {
  it("sends one key as a string (the same key for every dump)", () => {
    expect(labelKeyHexForm(` 0x${KEY1} `, 2)).toBe(KEY1);
  });

  it("sends comma-separated keys as one key per dump, in dump order", () => {
    expect(labelKeyHexForm(`${KEY1}, ${KEY2}`, 2)).toEqual([KEY1, KEY2]);
  });

  it("refuses a key count that is neither one nor the dump count", () => {
    expect(labelKeyHexForm(`${KEY1},${KEY2}`, 3)).toBeNull();
  });
});

describe("multi-key draft with one key per dump", () => {
  it("validates and builds key_hex lists per label", () => {
    const d = draft({ keys: [{ label: "enc_c2s", secretHex: `${KEY1},${KEY2}` },
      { label: "enc_s2c", secretHex: `${KEY2},${KEY1}` }] });
    expect(validateDraft(d)).toEqual([]);
    expect(buildSynthRequest(d).keys).toEqual([
      { label: "enc_c2s", key_hex: [KEY1, KEY2] }, { label: "enc_s2c", key_hex: [KEY2, KEY1] }]);
  });

  it("names the per-dump error when the key count does not match the dumps", () => {
    const d = draft({ keys: [{ label: "enc_c2s", secretHex: `${KEY1},${KEY2},${KEY1}` }] });
    expect(validateDraft(d)).toEqual(["synth.error.keysPerDump"]);
  });

  it("names the hex error when one of the keys is not hex", () => {
    expect(validateDraft(draft({ keys: [{ label: "enc_c2s", secretHex: `${KEY1},zz` }] })))
      .toEqual(["synth.error.secretHex"]);
  });
});

describe("prove paths", () => {
  it("sends the held-out captures, one per line, blank lines dropped", () => {
    expect(buildSynthRequest(draft({ provePaths: " /a/held.msl \n\n/b/held2.msl" })).prove_paths)
      .toEqual(["/a/held.msl", "/b/held2.msl"]);
  });

  it("omits prove_paths when none is given", () => {
    expect(buildSynthRequest(draft()).prove_paths).toBeUndefined();
  });
});

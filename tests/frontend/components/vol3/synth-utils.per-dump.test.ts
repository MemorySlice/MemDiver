import { describe, expect, it } from "vitest";

import { buildSynthRequest, initialDumpDrafts, validateDraft, type SynthDraft } from "@/components/vol3/synth-utils";
import { KEY1, KEY2, RUN1, RUN2 } from "./synth-fixtures";

const draft = (dumps: SynthDraft["dumps"]): SynthDraft => ({
  dumps, name: "memdiver_enc_r1", oracleKind: "derived-state", caseDir: "", context: "64",
  verifyOnMsl: true, allowHighEntropy: false, fullImage: "", pid: "", fullImageSample: "",
  fullImageSecretHex: "", symbolDirs: "", oracleChain: "aes", oracleProtocol: "ssh",
  keysKind: "", keys: [], provePaths: "",
});

describe("initialDumpDrafts", () => {
  it("gives each dump its own secret when one per dump is passed", () => {
    expect(initialDumpDrafts([RUN1, RUN2], [KEY1, KEY2]).map((d) => [d.path, d.secretHex])).toEqual([
      [RUN1, KEY1], [RUN2, KEY2],
    ]);
  });

  it("keeps the old shape: the first dump's key only, the rest blank", () => {
    expect(initialDumpDrafts([RUN1, RUN2], undefined, KEY1).map((d) => d.secretHex)).toEqual([KEY1, ""]);
  });

  it("gives one blank row for no dumps", () => {
    expect(initialDumpDrafts([], undefined, KEY1)).toEqual([{ path: "", secretHex: KEY1, samplePath: "" }]);
  });

  it("pads a short per-dump list with blanks", () => {
    expect(initialDumpDrafts([RUN1, RUN2], [KEY1]).map((d) => d.secretHex)).toEqual([KEY1, ""]);
  });
});

describe("buildSynthRequest with one secret per dump", () => {
  it("sends secret_hex as a list in dump order", () => {
    const d = draft(initialDumpDrafts([RUN1, RUN2], [KEY1, KEY2]));
    expect(validateDraft(d)).toEqual([]);
    const req = buildSynthRequest(d);
    expect(req.dump_paths).toEqual([RUN1, RUN2]);
    expect(req.secret_hex).toEqual([KEY1, KEY2]);
    expect(req.oracle_params).toEqual({ chain: "aes" });
  });

  it("still broadcasts a single first-dump key as one string", () => {
    const req = buildSynthRequest(draft(initialDumpDrafts([RUN1, RUN2], undefined, KEY1)));
    expect(req.secret_hex).toBe(KEY1);
  });
});

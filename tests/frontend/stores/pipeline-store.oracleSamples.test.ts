import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { usePipelineStore } from "@/stores/pipeline-store";

/** ``updateForm`` never leaves a stale oracle sample behind (see reconcileOracleSamples). */
const AES = "/s/gocryptfs_aes.msl";
const XCHACHA = "/s/gocryptfs_xchacha.msl";
const THIRD = "/s/third.msl";
const SAMPLE = "/s/gocryptfs_xchacha.oracle";

describe("pipeline store: oracleSamples reconciliation", () => {
  const PRISTINE = usePipelineStore.getState();
  const form = () => usePipelineStore.getState().form;
  const update = usePipelineStore.getState().updateForm;

  beforeEach(() => {
    usePipelineStore.setState((s) => ({
      form: { ...s.form, sourcePaths: [AES, XCHACHA, THIRD], oracleId: "format-1", oracleSamples: [null, SAMPLE, "/s/t.oracle"] },
    }));
  });

  afterEach(() => {
    usePipelineStore.setState(PRISTINE, true);
  });

  it("clears every sample when the oracle changes, keeps them when the same oracle is re-armed", () => {
    update({ oracleId: "format-1", oracleSha256: "b".repeat(64) });
    expect(form().oracleSamples).toEqual([null, SAMPLE, "/s/t.oracle"]);
    update({ oracleId: "uploaded-byo" });
    expect(form().oracleSamples).toBeNull();
  });

  it("drops the samples of removed dumps and follows each dump's path", () => {
    update({ sourcePaths: [XCHACHA, AES] });
    expect(form().oracleSamples).toEqual([SAMPLE, null]);
    update({ sourcePaths: [AES] });
    expect(form().oracleSamples).toBeNull();
  });
});

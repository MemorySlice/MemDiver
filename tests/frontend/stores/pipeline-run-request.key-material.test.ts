import { describe, expect, it } from "vitest";

import { runRequestFromForm } from "@/stores/pipeline-run-request";
import { EMPTY_KEY_INPUTS, usePipelineStore, type PipelineFormValues } from "@/stores/pipeline-store";

/** Key material for encrypted `.msl` dumps rides on the run request only when set. */

const FORM: PipelineFormValues = {
  ...usePipelineStore.getInitialState().form, sourcePaths: ["/a.msl", "/b.msl"], oracleId: "o1",
};

describe("runRequestFromForm: key material", () => {
  it("omits all three keys without key inputs or with empty ones", () => {
    for (const body of [runRequestFromForm(FORM), runRequestFromForm(FORM, { keyInputs: EMPTY_KEY_INPUTS })]) {
      expect(body).not.toHaveProperty("key_file");
      expect(body).not.toHaveProperty("passphrase");
      expect(body).not.toHaveProperty("kem_key_file");
    }
  });

  it("omits whitespace-only paths", () => {
    const body = runRequestFromForm(FORM, { keyInputs: { keyFile: "  ", passphrase: "", kemKeyFile: "\t" } });
    expect(body).not.toHaveProperty("key_file");
    expect(body).not.toHaveProperty("kem_key_file");
  });

  it("sends trimmed paths and the passphrase verbatim", () => {
    const body = runRequestFromForm(FORM, {
      keyInputs: { keyFile: " /keys/cek.bin ", passphrase: " pass phrase ", kemKeyFile: " /keys/x25519.key " },
    });
    expect(body).toMatchObject({
      key_file: "/keys/cek.bin", passphrase: " pass phrase ", kem_key_file: "/keys/x25519.key",
    });
  });

  it("sends only the one input that is set", () => {
    const body = runRequestFromForm(FORM, { keyInputs: { ...EMPTY_KEY_INPUTS, passphrase: "s3cret" } });
    expect(body.passphrase).toBe("s3cret");
    expect(body).not.toHaveProperty("key_file");
    expect(body).not.toHaveProperty("kem_key_file");
  });
});

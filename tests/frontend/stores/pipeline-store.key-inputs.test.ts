import { afterEach, describe, expect, it, vi } from "vitest";

import { usePipelineStore } from "@/stores/pipeline-store";

/**
 * The key inputs for encrypted `.msl` dumps live in memory only: neither the
 * ``partialize`` output nor the blob written to local storage may carry them.
 */

const { runPipelineMock } = vi.hoisted(() => ({ runPipelineMock: vi.fn() }));
vi.mock("@/api/pipeline", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/api/pipeline")>()),
  runPipeline: runPipelineMock,
}));

const PRISTINE = usePipelineStore.getState();
const SECRET = "correct horse battery staple";
const KEY_INPUTS = { keyFile: "/keys/cek.bin", passphrase: SECRET, kemKeyFile: "/keys/kem.key" };

afterEach(() => {
  usePipelineStore.setState(PRISTINE, true);
  localStorage.clear();
});

describe("pipeline-store keyInputs", () => {
  it("defaults to empty and merges patches", () => {
    expect(usePipelineStore.getState().keyInputs).toEqual({ keyFile: "", passphrase: "", kemKeyFile: "" });
    usePipelineStore.getState().updateKeyInputs({ passphrase: SECRET });
    usePipelineStore.getState().updateKeyInputs({ keyFile: "/k" });
    expect(usePipelineStore.getState().keyInputs).toEqual({ keyFile: "/k", passphrase: SECRET, kemKeyFile: "" });
  });

  it("is excluded from partialize", () => {
    usePipelineStore.getState().updateKeyInputs(KEY_INPUTS);
    const partialize = usePipelineStore.persist.getOptions().partialize!;
    const persisted = partialize(usePipelineStore.getState()) as Record<string, unknown>;
    expect(persisted).not.toHaveProperty("keyInputs");
    expect(JSON.stringify(persisted)).not.toContain(SECRET);
  });

  it("never reaches local storage, even after a run that carried it", async () => {
    runPipelineMock.mockResolvedValue({ task_id: "t-1", status: "pending" });
    usePipelineStore.getState().updateKeyInputs(KEY_INPUTS);
    const body = { source_paths: ["/a.msl"], oracle_id: "o1", passphrase: SECRET };
    await usePipelineStore.getState().startRun(body);
    usePipelineStore.getState().updateForm({ sourcePaths: ["/a.msl"] });

    // The forced re-run body is in memory only.
    expect(usePipelineStore.getState().lastRunRequest?.passphrase).toBe(SECRET);
    const name = usePipelineStore.persist.getOptions().name!;
    const blob = localStorage.getItem(name);
    expect(blob).toBeTruthy();
    expect(blob).not.toContain(SECRET);
    expect(blob).not.toContain("keyInputs");
    expect(blob).not.toContain("lastRunRequest");
  });
});

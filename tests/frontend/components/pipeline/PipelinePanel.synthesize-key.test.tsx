import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, render, screen } from "@testing-library/react";
// See ErrorBoundary.test.tsx: needed so `tsc -b` sees jest-dom's augmentation.
import "@testing-library/jest-dom/vitest";
import "@/i18n";

import { usePipelineStore, type HitRecord } from "@/stores/pipeline-store";
import { useOracleStore } from "@/stores/oracle-store";

/**
 * The plugin phase's SynthesizeDialog used to be keyed on the signature
 * threshold, so every slider tick remounted it (refetching its oracle list
 * and dropping the user's draft). It must stay mounted and still submit the
 * latest threshold.
 */
const { mounts, lastThreshold, lastSecrets, lastSamples, lastOracle } = vi.hoisted(() => ({
  mounts: vi.fn(), lastThreshold: { value: -1 }, lastSecrets: { value: undefined as readonly string[] | undefined },
  lastSamples: { value: undefined as readonly (string | null)[] | undefined },
  lastOracle: { value: undefined as { kind: string } | undefined },
}));

vi.mock("@/components/vol3/SynthesizeDialog", async () => {
  const { useEffect } = await import("react");
  return {
    SynthesizeDialog: ({ huntSignature, initialSecretsHex, initialSamples, initialOracle }: {
      huntSignature?: { threshold: number }; initialSecretsHex?: readonly string[];
      initialSamples?: readonly (string | null)[]; initialOracle?: { kind: string };
    }) => {
      useEffect(() => { mounts(); }, []);
      lastThreshold.value = huntSignature?.threshold ?? -1;
      lastSecrets.value = initialSecretsHex;
      lastSamples.value = initialSamples;
      lastOracle.value = initialOracle;
      return <div data-testid="synth-dialog-stub" />;
    },
  };
});
vi.mock("@/hooks/useTaskProgress", () => ({ useTaskProgress: vi.fn() }));
vi.mock("@/api/pipeline", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/api/pipeline")>()),
  // Never settles: the record replay would reset this seeded results state.
  getPipelineRun: vi.fn(() => new Promise(() => {})),
}));

const HIT: HitRecord = {
  offset: 64, size: 32, region_index: 0, key_hex: "ab".repeat(32),
  neighborhood_start: 0, neighborhood_variance: [], verified: true,
};

describe("PipelinePanel plugin phase", { timeout: 20_000 }, () => {
  const PRISTINE = usePipelineStore.getState();

  beforeEach(() => {
    mounts.mockClear();
    usePipelineStore.setState({
      ...PRISTINE, stage: "results", status: "succeeded", taskId: "task-9",
      hits: [HIT], selectedHit: 0, huntPhase: "plugin", signatureThreshold: 2000,
    });
  });

  afterEach(() => {
    usePipelineStore.setState(PRISTINE, true);
  });

  it("keeps SynthesizeDialog mounted across threshold changes and passes the latest threshold", async () => {
    const { default: PipelinePanel } = await import("@/components/pipeline/PipelinePanel");
    render(<PipelinePanel />);
    expect(await screen.findByTestId("synth-dialog-stub")).toBeInTheDocument();
    expect(mounts).toHaveBeenCalledTimes(1);

    act(() => { usePipelineStore.setState({ signatureThreshold: 3000 }); });
    act(() => { usePipelineStore.setState({ signatureThreshold: 4000 }); });

    expect(mounts).toHaveBeenCalledTimes(1);
    expect(lastThreshold.value).toBe(4000);
  });

  const XCHACHA_KEY = "cd".repeat(32);
  const emitKeys = (reference: string) => ({
    template: "proven", keys: [
      { index: 0, dump_path: "/d/aes.msl", proof: "brute_force", key_hex: reference },
      { index: 1, dump_path: "/d/xchacha.msl", proof: "format_oracle", key_hex: XCHACHA_KEY },
    ],
  });

  it("prefills every dump's own key from the live emit summary", async () => {
    usePipelineStore.setState((s) => ({
      form: { ...s.form, sourcePaths: ["/d/aes.msl", "/d/xchacha.msl"] }, emitOutcome: emitKeys(HIT.key_hex),
    }));
    const { default: PipelinePanel } = await import("@/components/pipeline/PipelinePanel");
    render(<PipelinePanel />);
    await screen.findByTestId("synth-dialog-stub");
    expect(lastSecrets.value).toEqual([HIT.key_hex, XCHACHA_KEY]);
  });

  it("carries the run's oracle samples and format oracle into the export form", async () => {
    const pristineOracles = useOracleStore.getState();
    useOracleStore.setState({ uploaded: [{
      id: "fmt", filename: "format:gocryptfs-gcm", sha256: "s", size: 1, shape: 2, head_lines: [],
      uploaded_at: 0, armed: true, description: null, format_kind: "gocryptfs-gcm",
      format_sample_path: "/s/aes.oracle" }] });
    usePipelineStore.setState((s) => ({
      form: { ...s.form, sourcePaths: ["/d/aes.msl", "/d/xchacha.msl"], oracleId: "fmt",
        oracleSamples: [null, "/s/xchacha.oracle"] },
    }));
    const { default: PipelinePanel } = await import("@/components/pipeline/PipelinePanel");
    render(<PipelinePanel />);
    await screen.findByTestId("synth-dialog-stub");
    expect(lastSamples.value).toEqual(["/s/aes.oracle", "/s/xchacha.oracle"]);
    expect(lastOracle.value).toEqual({ kind: "gocryptfs-gcm" });
    useOracleStore.setState(pristineOracles, true);
  });

  it("keeps the first-dump prefill when the emit keys belong to another hit", async () => {
    usePipelineStore.setState((s) => ({
      form: { ...s.form, sourcePaths: ["/d/aes.msl", "/d/xchacha.msl"] }, emitOutcome: emitKeys("ee".repeat(32)),
    }));
    const { default: PipelinePanel } = await import("@/components/pipeline/PipelinePanel");
    render(<PipelinePanel />);
    await screen.findByTestId("synth-dialog-stub");
    expect(lastSecrets.value).toBeUndefined();
  });
});

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, render, screen } from "@testing-library/react";
// See ErrorBoundary.test.tsx: needed so `tsc -b` sees jest-dom's augmentation.
import "@testing-library/jest-dom/vitest";
import "@/i18n";

import { usePipelineStore, type HitRecord } from "@/stores/pipeline-store";

/**
 * The plugin phase's SynthesizeDialog used to be keyed on the signature
 * threshold, so every slider tick remounted it (refetching its oracle list
 * and dropping the user's draft). It must stay mounted and still submit the
 * latest threshold.
 */
const { mounts, lastThreshold } = vi.hoisted(() => ({ mounts: vi.fn(), lastThreshold: { value: -1 } }));

vi.mock("@/components/vol3/SynthesizeDialog", async () => {
  const { useEffect } = await import("react");
  return {
    SynthesizeDialog: ({ huntSignature }: { huntSignature?: { threshold: number } }) => {
      useEffect(() => { mounts(); }, []);
      lastThreshold.value = huntSignature?.threshold ?? -1;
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
});

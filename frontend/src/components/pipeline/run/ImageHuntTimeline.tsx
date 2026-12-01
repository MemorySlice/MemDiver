/**
 * Image-hunt timeline: the per-stage step list, the window counters and
 * the "verifying" clock. It owns the 1 s clock so a tick re-renders only
 * this panel, never the whole run dashboard.
 */

import { useEffect, useState, type JSX, type ReactNode } from "react";
import { useTranslation } from "react-i18next";

import { selectRunHeapMethod, usePipelineStore, type PipelineState } from "@/stores/pipeline-store";

const STAGE_KEYS = ["consensus", "search_reduce", "brute_force", "nsweep"] as const;

type StepState = "complete" | "active" | "cancelled" | "failed" | "queued";

function stepState(index: number, activeIndex: number, status: PipelineState["status"], isRunning: boolean): StepState {
  if (status === "succeeded" || index < activeIndex) return "complete";
  if (index !== activeIndex) return "queued";
  if (isRunning) return "active";
  return status === "cancelled" ? "cancelled" : "failed";
}

/** Seconds since `startedAt`, ticking once a second while `active`. */
function useVerifyingSeconds(startedAt: number | undefined, active: boolean): number {
  const [clock, setClock] = useState(() => Date.now() / 1000);
  useEffect(() => {
    if (!active) return;
    const timer = window.setInterval(() => setClock(Date.now() / 1000), 1000);
    return () => window.clearInterval(timer);
  }, [active, startedAt]);
  return startedAt == null ? 0 : Math.max(0, Math.floor(clock - startedAt));
}

export function ImageHuntTimeline({ children }: { children?: ReactNode }): JSX.Element | null {
  const { t } = useTranslation("pipeline");
  const extraction = usePipelineStore((s) => s.imageExtraction);
  const status = usePipelineStore((s) => s.status);
  const activeStage = usePipelineStore((s) => s.activeStage);
  const heapMethodRun = usePipelineStore((s) => selectRunHeapMethod(s) !== null);
  const sweepEnabled = usePipelineStore((s) => s.sweepEnabled);
  const coverage = usePipelineStore((s) => s.coverage);
  const verifyProgress = usePipelineStore((s) => s.verifyProgress);
  const verifiedCount = usePipelineStore((s) => s.hits.filter((hit) => hit.verified).length);
  const verifyStarted = usePipelineStore((s) => s.timingStarts.brute_force_ms);
  const stage = activeStage?.split(":")[0] ?? "";
  const activeIndex = stage === "escalate" ? 2 : stage === "emit_plugin"
    ? STAGE_KEYS.length : (STAGE_KEYS as readonly string[]).indexOf(stage);
  const verifying = stage === "brute_force" && verifyStarted != null;
  const seconds = useVerifyingSeconds(verifyStarted, status === "running" && verifying);
  const isRunning = status === "running" || status === "pending";

  if (!extraction?.length) return null;
  const step = (stageKey: string, state: StepState) =>
    t("run.imageTimeline.step", { stage: t(`run.imageTimeline.stages.${stageKey}`), state: t(`run.imageTimeline.states.${state}`) });
  return <section aria-label={t("run.imageTimeline.label")} className="md-panel space-y-3 p-3">
    <ol className="grid gap-2 sm:grid-cols-5">
      <li className="rounded border p-2">{step("extract", "complete")}</li>
      {STAGE_KEYS.map((key, index) => (key !== "nsweep" || sweepEnabled) && (key !== "consensus" || !heapMethodRun) && <li
        key={key} className="rounded border p-2" aria-current={index === activeIndex && isRunning ? "step" : undefined}>
        {step(key, stepState(index, activeIndex, status, isRunning))}
      </li>)}
    </ol>
    {children}
    {coverage ? <p>{t("run.imageTimeline.windowsChecked", { tested: coverage.tested.toLocaleString(), total: coverage.possible.toLocaleString() })}</p>
      : verifyProgress && <p>{verifyProgress.total != null
        ? t("run.imageTimeline.windowsChecked", { tested: verifyProgress.tested.toLocaleString(), total: verifyProgress.total.toLocaleString() })
        : t("run.imageTimeline.windowsCheckedOpen", { tested: verifyProgress.tested.toLocaleString() })}</p>}
    {verifying && isRunning && <p>{t("run.imageTimeline.verifying", { seconds })}</p>}
    {verifiedCount > 0 && <p>{t("run.imageTimeline.confirmed", { count: verifiedCount })}</p>}
  </section>;
}

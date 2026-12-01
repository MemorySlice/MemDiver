/**
 * Show Key Hunt setup, live progress, and results.
 *
 * Read setup and task state from the pipeline store. On return to a running
 * task, use the saved task identifier and event sequence to reconnect.
 * Completed runs expose localization, signature, and plugin results.
 */

import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";

import { cancelPipelineRun, getPipelineRun, type EmitSummary } from "@/api/pipeline";
import { useFtueStore } from "@/ftue/store";
import { useTaskProgress } from "@/hooks/useTaskProgress";
import type { RegisteredVol3Target } from "@/api/vol3";
import { SynthesizeDialog } from "@/components/vol3/SynthesizeDialog";
import { oracleSamplesFor } from "@/components/vol3/synth-utils";
import { FunnelChart } from "@/components/pipeline/run/FunnelChart";
import { EmitRefusalNotice } from "@/components/pipeline/run/EmitRefusalNotice";
import { EmitOutcomeSummary } from "@/components/pipeline/run/EmitOutcomeSummary";
import { EscalationVerdict } from "@/components/pipeline/run/EscalationVerdict";
import { HeapPolicySummary } from "@/components/pipeline/run/HeapPolicySummary";
import { MethodSummary } from "@/components/pipeline/run/MethodSummary";
import { OracleRefusalNotice } from "@/components/pipeline/run/OracleRefusalNotice";
import { RunVerdictSummary } from "@/components/pipeline/run/RunVerdictSummary";
import { HitsList, ImageHuntContribution, PipelineRunDashboard, RunDiagnostics } from "@/components/pipeline/run/PipelineRunDashboard";
import { StageTimingTable } from "@/components/pipeline/run/StageTimingTable";
import { ArtifactsTabs } from "@/components/pipeline/results/ArtifactsTabs";
import { EmittedPluginPanel } from "@/components/pipeline/results/EmittedPluginPanel";
import { SignaturePreview } from "@/components/pipeline/results/SignaturePreview";
import { RefinePanel } from "@/components/pipeline/results/RefinePanel";
import { SurvivorCurve } from "@/components/pipeline/results/SurvivorCurve";
import { StageRecipe } from "@/components/pipeline/stages/StageRecipe";
import { StageDumps } from "@/components/pipeline/stages/StageDumps";
import { StageOracle } from "@/components/pipeline/stages/StageOracle";
import { StageThresholds } from "@/components/pipeline/stages/StageThresholds";
import type { TaskProgressEvent } from "@/api/websocket";
import type { WizardStage } from "@/stores/pipeline-store";
import { useAppStore } from "@/stores/app-store";
import { useOracleStore } from "@/stores/oracle-store";
import { useImageStore } from "@/stores/image-store";
import {
  DEFAULT_KEY_SIZES,
  heapMethodOf,
  pipelineMethodOf,
  usePipelineStore,
} from "@/stores/pipeline-store";
import { defaultFloorForN } from "@/utils/variance-floor";

// Wizard-stage order used by the stepper. Labels are resolved at
// render time via t("panel.steps.<id>").
const WIZARD_STEPS: Array<{ id: WizardStage }> = [
  { id: "recipe" },
  { id: "dumps" },
  { id: "oracle" },
  { id: "thresholds" },
  { id: "running" },
  { id: "results" },
];

const STATUS_BADGE_BG: Record<string, string> = {
  idle: "var(--md-text-muted)",
  pending: "var(--md-accent-blue)",
  running: "var(--md-accent-blue)",
  succeeded: "var(--md-accent-green)",
  failed: "var(--md-accent-red)",
  cancelled: "var(--md-accent-orange)",
};

function Stepper({
  stage,
  onJump,
  visited,
}: {
  stage: WizardStage;
  visited: ReadonlySet<WizardStage>;
  onJump: (next: WizardStage) => void;
}) {
  const { t } = useTranslation("pipeline");
  const activeIdx = WIZARD_STEPS.findIndex((s) => s.id === stage);
  return (
    <div className="flex flex-wrap items-center gap-1 px-3 py-2 border-b border-[var(--md-border)]">
      {WIZARD_STEPS.map((step, idx) => {
        const isActive = idx === activeIdx;
        const isSetup = step.id !== "running" && step.id !== "results";
        const isDone = isSetup && (stage === "running" || stage === "results" || visited.has(step.id));
        const canJump = isDone && !isActive;
        return (
          <div key={step.id} className="flex items-center gap-1">
            <button
              type="button"
              disabled={!canJump}
              aria-current={isActive ? "step" : undefined}
              onClick={() => onJump(step.id)}
              className={`flex items-center gap-1.5 px-2 py-0.5 rounded transition-colors text-xs ${
                isActive
                  ? "bg-[var(--md-accent-blue)] md-text-on-accent font-semibold"
                  : isDone
                    ? "md-text-secondary hover:bg-[var(--md-bg-hover)] cursor-pointer"
                    : "md-text-muted"
              }`}
            >
              <span aria-hidden="true"
                className={`inline-flex items-center justify-center w-4 h-4 rounded-full text-[10px] ${
                  isActive
                    ? "bg-white text-[var(--md-accent-blue)]"
                    : isDone
                      ? "bg-[var(--md-bg-hover)] md-text-secondary"
                      : "bg-[var(--md-bg-hover)] md-text-muted"
                }`}
              >
                {idx + 1}
              </span>
              {t(`panel.steps.${step.id}`)}
            </button>
            {idx < WIZARD_STEPS.length - 1 && (
              <span aria-hidden="true" className="md-text-muted text-xs">›</span>
            )}
          </div>
        );
      })}
    </div>
  );
}

function HeaderBar() {
  const { t } = useTranslation("pipeline");
  const status = usePipelineStore((s) => s.status);
  const taskId = usePipelineStore((s) => s.taskId);
  const stage = usePipelineStore((s) => s.stage);
  const resetRun = usePipelineStore((s) => s.resetRun);
  const [cancelling, setCancelling] = useState(false);

  const [prevTaskId, setPrevTaskId] = useState(taskId);

  // Reset the debounce whenever the run transitions to a fresh task
  // (adjusted during render rather than in an effect).
  if (prevTaskId !== taskId) {
    setPrevTaskId(taskId);
    setCancelling(false);
  }

  return (
    <div className="flex items-center gap-3 px-3 py-2 border-b border-[var(--md-border)] md-bg-secondary">
      <h2 className="text-sm font-semibold md-text-accent">{t("panel.title")}</h2>
      <span
        className="inline-block text-[10px] uppercase tracking-wide md-text-on-accent rounded px-2 py-0.5"
        style={{ background: STATUS_BADGE_BG[status] ?? "var(--md-text-muted)" }}
      >
        {status}
      </span>
      <span className="md-text-muted text-xs">{t("panel.stageLabel", { stage })}</span>
      {taskId && (
        <span className="md-text-muted text-[10px] font-mono truncate">
          {t("panel.taskLabel", { taskId: taskId.slice(0, 12) })}
        </span>
      )}
      <div className="flex-1" />
      {(status === "running" || status === "pending") && taskId && (
        <button
          type="button"
          data-testid="pipeline-cancel-btn"
          disabled={cancelling}
          onClick={() => {
            setCancelling(true);
            void cancelPipelineRun(taskId).catch(() => undefined);
          }}
          className="text-xs px-2 py-1 rounded bg-[var(--md-accent-orange)] text-[var(--md-text-bright)] hover:opacity-90 disabled:opacity-50"
          title={t("panel.cancelTitle")}
        >
          {cancelling ? t("panel.cancelling") : t("panel.cancelRun")}
        </button>
      )}
      {(status === "succeeded" || status === "failed" || status === "cancelled") && (
        <button
          type="button"
          onClick={resetRun}
          className="text-xs px-2 py-1 rounded bg-[var(--md-bg-hover)] md-text-secondary hover:bg-[var(--md-border)]"
          title={t("panel.newRunTitle")}
        >
          {t("panel.newRun")}
        </button>
      )}
    </div>
  );
}

function ResumingBanner() {
  const { t } = useTranslation("pipeline");
  const taskId = usePipelineStore((s) => s.taskId);
  const status = usePipelineStore((s) => s.status);
  const stage = usePipelineStore((s) => s.stage);
  if (!taskId) return null;
  if (status !== "pending" && status !== "running") return null;
  return (
    <div
      className="mx-3 mt-3 p-2 text-xs rounded border border-[var(--md-accent-blue)] bg-[var(--md-bg-hover)] md-text-accent"
      data-testid="pipeline-resuming-banner"
    >
      {t("panel.resuming")}{" "}
      <span className="font-mono">{taskId.slice(0, 12)}…</span>{" "}
      {t("panel.resumingTail", { stage })}
    </div>
  );
}

/**
 * One key per source dump, from the live emit summary (``emit.keys[].key_hex``), when
 * that summary was built from *hitKey* and proved at least two dumps' keys: each run
 * of a program holds its own session key, so the export dialog gets all of them
 * instead of the reference key alone. ``undefined`` otherwise (first-dump prefill).
 */
function emittedKeysFor(emit: EmitSummary | null, sourcePaths: readonly string[],
  hitKey: string): string[] | undefined {
  const keyAt = (index: number) => emit?.keys?.find((k) => k.index === index)?.key_hex ?? "";
  if (keyAt(0).toLowerCase() !== hitKey.toLowerCase()) return undefined;
  const keys = sourcePaths.map((_, i) => keyAt(i));
  return keys.filter(Boolean).length > 1 ? keys : undefined;
}

function ResultsView({ onOpenRegistered }: { onOpenRegistered?: (target: RegisteredVol3Target) => void }) {
  const { t } = useTranslation("pipeline");
  const heapMethodRan = usePipelineStore((s) => s.heapSummary !== null);
  const hasFunnel = usePipelineStore((s) => s.funnel.raw > 0);
  const hasSweep = usePipelineStore((s) => s.nsweepPoints.length > 0);
  const activePhase = usePipelineStore((s) => s.huntPhase);
  const [pluginOpened, setPluginOpened] = useState(activePhase === "plugin");
  if (activePhase === "plugin" && !pluginOpened) setPluginOpened(true);
  const selectedHit = usePipelineStore((s) => s.hits[s.selectedHit]);
  const taskId = usePipelineStore((s) => s.taskId);
  const threshold = usePipelineStore((s) => s.signatureThreshold);
  const sourcePaths = usePipelineStore((s) => s.form.sourcePaths);
  const emitOutcome = usePipelineStore((s) => s.emitOutcome);
  const perDumpKeys = selectedHit ? emittedKeysFor(emitOutcome, sourcePaths, selectedHit.key_hex) : undefined;
  const oracleSamples = usePipelineStore((s) => s.form.oracleSamples);
  const runOracleId = usePipelineStore((s) => s.form.oracleId);
  const runOracle = useOracleStore((s) => s.uploaded.find((o) => o.id === runOracleId));
  const samples = oracleSamplesFor(sourcePaths, runOracle?.format_sample_path, oracleSamples);
  const setPhase = usePipelineStore((s) => s.setHuntPhase);
  const isImage = useAppStore((s) => s.captureFolder?.kind === "memory-images");
  const caseDir = useImageStore((s) => s.caseDir);
  const label = (phase: typeof activePhase) =>
    t(phase === "plugin" && isImage ? "phases.volatilityPlugin" : `phases.${phase}`);
  return (
    <div className="@container p-4 space-y-4">
      <nav aria-label={t("phases.label")} className="grid gap-2 sm:grid-cols-3">
        {(["localize", "signature", "plugin"] as const).map((phase) => (
          <button type="button" key={phase} aria-pressed={phase === activePhase}
            aria-controls={`hunt-phase-${phase}`}
            className="md-panel rounded-lg px-3 py-2 text-left text-xs font-semibold hover:bg-[var(--md-bg-hover)]! aria-pressed:border-[var(--md-accent-blue)]!"
            onClick={() => setPhase(phase)}>
            {label(phase)}
          </button>
        ))}
      </nav>
      <section id="hunt-phase-localize" hidden={activePhase !== "localize"} aria-label={t("phases.localize")} className="space-y-4">
        <OracleRefusalNotice />
        <RunVerdictSummary />
        <MethodSummary />
        <HeapPolicySummary />
        <EscalationVerdict />
        {heapMethodRan && <FunnelChart />}
        <ImageHuntContribution />
        <HitsList />
        <div className={hasSweep ? "grid items-start gap-3 @min-[760px]:grid-cols-2" : "space-y-3"}>
          <div className="min-w-0 space-y-3">
            {!heapMethodRan && hasFunnel && <FunnelChart />}
            <RunDiagnostics />
            {/* Also on the run dashboard; here the run is over, so these are final durations. */}
            <StageTimingTable />
            <EmitRefusalNotice />
            <EmitOutcomeSummary />
          </div>
          <SurvivorCurve />
        </div>
      </section>
      <section id="hunt-phase-signature" hidden={activePhase !== "signature"} aria-labelledby="hunt-signature-title" className="@container">
        <h3 id="hunt-signature-title" className="mb-2 text-sm font-semibold">{t("phases.signature")}</h3>
        <div className="grid items-start gap-3 @[70rem]:grid-cols-[minmax(0,1fr)_minmax(17rem,23rem)]">
          <SignaturePreview enabled={activePhase === "signature"} />
          <RefinePanel />
        </div>
      </section>
      <section id="hunt-phase-plugin" hidden={activePhase !== "plugin"} aria-labelledby="hunt-plugin-title" className="@container">
        <h3 id="hunt-plugin-title" className="mb-2 text-sm font-semibold">{label("plugin")}</h3>
        {pluginOpened && taskId && !heapMethodRan && <EmittedPluginPanel taskId={taskId} />}
        {pluginOpened && taskId && selectedHit?.verified && selectedHit.key_hex && !heapMethodRan &&
          <SynthesizeDialog inline onOpenRegistered={onOpenRegistered} key={`${taskId}:${selectedHit.offset}:${selectedHit.size}:${perDumpKeys ? "all" : "first"}:${samples ? "samples" : ""}`}
            initialDumps={sourcePaths} initialSecretHex={selectedHit.key_hex} initialCaseDir={caseDir}
            initialSecretsHex={perDumpKeys} initialSamples={samples}
            initialOracle={runOracle?.format_kind ? { kind: runOracle.format_kind } : undefined}
            huntSignature={{ task_id: taskId, offset: selectedHit.offset,
              length: selectedHit.size, threshold }} />}
        <ArtifactsTabs />
      </section>
    </div>
  );
}

function HuntSetup({ onAdvance }: { onAdvance: (next: WizardStage) => void }) {
  const { t } = useTranslation("pipeline");
  const form = usePipelineStore((state) => state.form);
  const oracle = useOracleStore((state) => state.uploaded.find((entry) =>
    entry.id === form.oracleId && entry.armed && entry.sha256 === form.oracleSha256));
  const oracleReady = Boolean(oracle || form.pcapPath?.trim());
  const heapMethod = heapMethodOf(form);
  return <div className="@container p-3">
    <h2 className="mb-3 text-base font-semibold">{t("setup.title")}</h2>
    <div className="grid items-start gap-3 @min-[760px]:grid-cols-[minmax(0,1fr)_13rem]">
      <div className="min-w-0 space-y-3">
        <section tabIndex={-1} data-hunt-section="recipe" className="md-panel rounded-lg"><StageRecipe onAdvance={onAdvance} /></section>
        <section tabIndex={-1} data-hunt-section="dumps" className="md-panel rounded-lg"><StageDumps onAdvance={onAdvance} /></section>
        <section tabIndex={-1} data-hunt-section="oracle" className="md-panel rounded-lg"><StageOracle onAdvance={onAdvance} /></section>
        <section tabIndex={-1} data-hunt-section="thresholds" className="md-panel rounded-lg">
          <StageThresholds onAdvance={onAdvance} runBlocked={!oracleReady || !form.sourcePaths.length} />
        </section>
      </div>
      <aside className="md-panel order-first space-y-2 rounded-lg p-3 text-xs @min-[760px]:sticky @min-[760px]:top-0 @min-[760px]:order-none"
        aria-label={t("setup.preview")}>
        <h3 className="text-sm font-semibold">{t("setup.preview")}</h3>
        <dl className="space-y-2">
          <div><dt className="font-medium">{t("panel.steps.dumps")}</dt>
            <dd className="md-text-secondary">{t("setup.captures", { count: form.sourcePaths.length })}</dd></div>
          <div><dt className="font-medium">{t("panel.steps.oracle")}</dt>
            <dd className="break-all md-text-secondary">{form.pcapPath?.trim() ? t("setup.pcap") : oracle?.filename ?? t("setup.chooseOracle")}</dd></div>
          <div><dt className="font-medium">{t("panel.steps.thresholds")}</dt>
            <dd className="md-text-secondary">{t("setup.keySizes", { sizes: (form.bruteForce.key_sizes ?? DEFAULT_KEY_SIZES).join(", ") })}</dd>
            {!heapMethod && pipelineMethodOf(form) === "auto" &&
              <dd className="md-text-secondary" data-testid="setup-auto-method">{t("setup.autoMethod")}</dd>}
            <dd className="md-text-secondary">{heapMethod ? t(`setup.${heapMethod}Reduction`)
              : form.reduce.order === "variance" ? t("setup.varianceRanked")
                : form.reduce.min_variance == null
                  ? t("setup.varianceFloorAuto", { floor: defaultFloorForN(form.sourcePaths.length), count: form.sourcePaths.length })
                  : t("setup.varianceFloor", { floor: form.reduce.min_variance })}</dd>
            {form.expectedKeys != null && !heapMethod &&
              <dd className="md-text-secondary">{t("setup.expectedKeys", { count: form.expectedKeys })}</dd>}
            <dd className="md-text-secondary">{t("setup.stride", { stride: form.bruteForce.stride ?? 1 })}</dd>
          </div>
        </dl>
      </aside>
    </div>
  </div>;
}

export default function PipelinePanel({ onOpenRegistered }: { onOpenRegistered?: (target: RegisteredVol3Target) => void } = {}) {
  const stage = usePipelineStore((s) => s.stage);
  const status = usePipelineStore((s) => s.status);
  const taskId = usePipelineStore((s) => s.taskId);
  const lastSeq = usePipelineStore((s) => s.lastSeq);
  const setStage = usePipelineStore((s) => s.setStage);
  const ingestEvent = usePipelineStore((s) => s.ingestEvent);
  const [visited, setVisited] = useState<ReadonlySet<WizardStage>>(() => new Set(["recipe", stage]));
  const scrollTarget = useRef<WizardStage | null>(null);
  const scrollRef = useRef<HTMLDivElement>(null);

  const focusSection = (next: WizardStage) => {
    const section = scrollRef.current?.querySelector<HTMLElement>(`[data-hunt-section="${next}"]`);
    section?.focus({ preventScroll: true });
    section?.scrollIntoView?.({ block: "start" });
  };

  useEffect(() => {
    setVisited((previous) => previous.has(stage) ? previous : new Set([...previous, stage]));
    if (scrollTarget.current !== stage) return;
    scrollTarget.current = null;
    focusSection(stage);
  }, [stage]);

  const advance = (next: WizardStage) => {
    if (stage === next) {
      focusSection(next);
      return;
    }
    scrollTarget.current = next;
    setStage(next);
  };


  // Subscribe to the task progress stream whenever there's an active
  // taskId. The hook is a no-op when taskId is null.
  useTaskProgress(taskId, {
    onEvent: (event: TaskProgressEvent) => {
      ingestEvent(event);
      if (event.type === "error") void usePipelineStore.getState().offerForcedRerun(event);
    },
    since: lastSeq,
  });

  // TourProvider only re-evaluates triggers on appView change, so
  // clicking into this tab from inside "workspace" wouldn't otherwise
  // fire pipeline-101. Kick the check manually on first mount.
  useEffect(() => {
    const ftue = useFtueStore.getState();
    if (ftue.activeTourId !== null) return;
    if (!ftue.seenTours.some((t) => t.id === "pipeline-101")) {
      ftue.startTour("pipeline-101");
    }
  }, []);

  // When the pipeline finishes, advance the wizard to results. When
  // the pipeline is actively running but we haven't entered the run
  // stage yet (e.g. because a re-mount landed on the old stage after
  // a tab switch), push the user forward.
  useEffect(() => {
    if (status === "succeeded" || status === "failed" || status === "cancelled") {
      if (stage !== "results") setStage("results");
      return;
    }
    if ((status === "running" || status === "pending") && stage !== "running") {
      setStage("running");
    }
  }, [status, stage, setStage]);

  // When a persisted taskId rehydrates from localStorage but the user
  // has since gone and deleted the backend task (or restarted the
  // server), fetch the canonical record once to sync our local status.
  //
  // The record is folded in unconditionally, terminal or not. A reload
  // DURING a long run used to restore nothing at all — the old early-out
  // below skipped every non-terminal record, leaving status, artifacts and
  // the stage history blank while the run ground on. The WebSocket ring
  // cannot fill that in either (it holds 512 events; a stride-1 brute-force
  // run emits thousands), so this record is the only mechanism there is.
  //
  // When the task is already terminal on load (e.g. the user was away,
  // came back after completion), the WebSocket backfill won't fire — so
  // we manually replay the saved `record.stages` as synthetic
  // stage_start / stage_end events. Without this, the stepper jumps
  // straight to the terminal badge with an empty funnel; with it, the
  // full stage history repaints as if we'd watched it live.
  useEffect(() => {
    if (!taskId) return;
    let cancelled = false;
    void getPipelineRun(taskId)
      .then((record) => {
        if (cancelled) return;
        // Repaint from the canonical record first. Safe for a live run
        // because it never touches `lastSeq` — see hydrateFromRecord's note.
        usePipelineStore.getState().hydrateFromRecord(record);
        const isTerminal =
          record.status === "succeeded" ||
          record.status === "failed" ||
          record.status === "cancelled";
        if (!isTerminal) return;
        // A run that failed on the memory guard before the socket attached.
        if (record.status === "failed") void usePipelineStore.getState().offerForcedRerun(record);

        // Replay stage history. Use a local seq cursor advanced past
        // the *current* lastSeq (read at run time, not from the stale
        // closure value) so the reducer's "already seen" check never
        // drops a synthetic event and the base isn't numbered off a
        // pre-rehydration snapshot.
        let seq = usePipelineStore.getState().lastSeq;
        for (const stage of record.stages ?? []) {
          // A seeded stage that never started (an ``escalate`` stage skipped
          // because brute force already found enough keys) has no history to
          // replay; a synthetic stage_start would show it as the last stage.
          if (stage.status === "pending") continue;
          const startTs = stage.started_at ?? record.started_at ?? record.created_at;
          ingestEvent({
            task_id: taskId,
            type: "stage_start",
            stage: stage.name,
            seq: ++seq,
            ts: startTs ?? Date.now() / 1000,
            msg: stage.msg ?? null,
          });
          // If the stage itself finished, emit stage_end too. Stages
          // that were mid-flight when the task aborted stay at their
          // last-known pct/msg.
          if (
            stage.status === "succeeded" ||
            stage.status === "failed" ||
            stage.status === "cancelled"
          ) {
            const endTs = stage.ended_at ?? startTs;
            ingestEvent({
              task_id: taskId,
              type: "stage_end",
              stage: stage.name,
              seq: ++seq,
              ts: endTs ?? Date.now() / 1000,
              pct: 1,
              msg: stage.msg ?? null,
            });
          }
        }

        // Finally, emit the terminal event so `status` flips.
        ingestEvent({
          task_id: taskId,
          type: record.status === "succeeded" ? "done" : "error",
          seq: ++seq,
          ts: Date.now() / 1000,
          error: record.error ?? undefined,
        });
      })
      .catch(() => {
        // Backend forgot about this task; reset the store so the
        // stepper returns to the recipe stage.
        if (cancelled) return;
        usePipelineStore.getState().resetRun();
      });
    return () => {
      cancelled = true;
    };
    // Intentionally only re-runs on taskId change — re-running on
    // every lastSeq bump would hammer the endpoint.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [taskId]);

  return (
    <div className="h-full flex flex-col overflow-hidden">
      <HeaderBar />
      <Stepper stage={stage} visited={visited} onJump={advance} />
      <ResumingBanner />
      {/*
        scroll-pb-20 reserves the height of StageOracle's sticky footer
        (~45-64px) at the bottom of this scroll viewport. Without it, focus
        moves and scroll-into-view stop at the viewport edge, leaving the
        target hidden behind the footer (keyboard focus lost, clicks
        intercepted). Keep in sync with that footer's height.
      */}
      <div ref={scrollRef} data-testid="pipeline-scroll" className="flex-1 overflow-auto scroll-pb-20">
        {stage !== "running" && stage !== "results" && <HuntSetup onAdvance={advance} />}
        {stage === "running" && <PipelineRunDashboard />}
        {stage === "results" && <ResultsView onOpenRegistered={onOpenRegistered} />}
      </div>
    </div>
  );
}

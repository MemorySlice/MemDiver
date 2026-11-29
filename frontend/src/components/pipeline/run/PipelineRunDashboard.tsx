import { CopyFindingReference } from "@/components/finding-reference/FindingReferenceControls";
import { formatBytes } from "@/utils/format-bytes";
/**
 * Pipeline run dashboard — active-stage bar, reduction funnel, stage
 * timings, live oracle log, a hits list with "Open in hex" that
 * auto-loads the first consensus source on a cold pipeline tab, and the
 * run diagnostics (search coverage + backend warnings).
 */

import { useEffect, useState, type JSX } from "react";
import { useTranslation } from "react-i18next";

import { getPipelineRun, getHuntReferenceLocation, getHuntSignaturePreview, inferFields, type HuntReferenceLocation } from "@/api/pipeline";
import { openViewInWorkspace } from "@/components/image/open-view-in-workspace";
import { VerificationBadge } from "@/components/results/VerificationBadge";
import { useAppStore } from "@/stores/app-store";
import { useDumpStore } from "@/stores/dump-store";
import { useHexStore } from "@/stores/hex-store";
import {
  ESCALATED_HIT_SOURCE,
  HEAP_METHOD_WIRE,
  selectHeapReduceSummary,
  selectRunHeapMethod,
  usePipelineStore,
  type HitRecord,
  type Throughput,
} from "@/stores/pipeline-store";
import { isGoHeapSummary, isWindowsHeapSummary } from "@/api/progress-events";
import { splitDuration } from "@/utils/duration";
import { baseName, sameFilePath } from "@/utils/path";
import { notifyError } from "@/utils/errorNotifier";

import { FunnelChart } from "./FunnelChart";
import { MethodSummary } from "./MethodSummary";
import { LiveOracleLog } from "./LiveOracleLog";
import { ORACLE_UNHEALTHY_WARNING, OracleRefusalNotice } from "./OracleRefusalNotice";
import { StageTimingTable } from "./StageTimingTable";

const HEAP_DIAGNOSTIC_TEST_ID = {
  scudo: "pipeline-scudo-diagnostic",
  windowsHeap: "pipeline-windows-heap-diagnostic",
  goHeap: "pipeline-go-heap-diagnostic",
} as const;

async function openHitInHex(
  hit: HitRecord,
  fallbackDump: string | null,
  heapMethodRun: boolean,
) {
  const hex = useHexStore.getState();
  const dumps = useDumpStore.getState();
  const capture = dumps.dumps.find((dump) => dump.path === fallbackDump);
  if (capture) {
    dumps.setActiveDump(capture.id);
    dumps.setMainView("single");
    dumps.setViewMode("single");
  }
  useAppStore.getState().setHexFocus({ offset: hit.offset, length: hit.size || 32 });

  // Navigate immediately so the jump feels responsive; the overlay (which
  // needs a network round-trip for the inferred fields) lands afterwards.
  if (heapMethodRun && fallbackDump) {
    // A heap-method hit (Scudo, Windows heap) is an offset into the flat VAS view of dump 1 and means
    // nothing in any other dump or view, so both are selected here. "msl" and
    // not "raw": the viewer only probes a dump's views when told it is one.
    if (hex.dumpPath !== fallbackDump) hex.setDumpPath(fallbackDump, 0, "msl");
    useHexStore.getState().showView("vas");
    queueMicrotask(() => useHexStore.getState().scrollToOffset(hit.offset));
  } else if (fallbackDump && (!hex.dumpPath || (capture && hex.dumpPath !== fallbackDump))) {
    // setDumpPath seeds HexViewer with fileSize=0 and triggers a
    // metadata refetch; defer the scroll so it lands after HexViewer
    // remounts with the real size instead of flashing an empty view.
    hex.setDumpPath(fallbackDump, capture?.size ?? 0, capture?.format ?? "raw");
    queueMicrotask(() => useHexStore.getState().scrollToOffset(hit.offset));
  } else {
    hex.scrollToOffset(hit.offset);
  }

  // Wire up the neighborhood variance overlay when available. Fields are
  // inferred server-side (POST /api/pipeline/infer-fields); no client compute.
  if (hit.neighborhood_variance.length > 0) {
    const { fields } = await inferFields({
      neighborhood_variance: hit.neighborhood_variance,
      neighborhood_start: hit.neighborhood_start,
      offset: hit.offset,
      length: hit.size,
    });
    useHexStore.getState().setActiveNeighborhoodOverlay({
      hitOffset: hit.offset,
      hitSize: hit.size,
      neighborhoodStart: hit.neighborhood_start,
      variance: hit.neighborhood_variance,
      fields,
    });
  }
}

function SelectedFindingPreview({ taskId, hit }: { taskId: string; hit: HitRecord }) {
  const { t } = useTranslation("pipeline");
  const threshold = usePipelineStore((state) => state.signatureThreshold);
  const [result, setResult] = useState<{ threshold: number; bytes?: string }>();
  useEffect(() => {
    const request = new AbortController();
    void getHuntSignaturePreview(taskId, hit.offset, hit.size, threshold, request.signal).then((preview) => {
      if (request.signal.aborted) return;
      const start = Math.max(0, hit.offset - preview.start - 8);
      const end = hit.offset - preview.start + hit.size + 8;
      const bytes = preview.cells.slice(start, end).map((cell, index) => {
        const offset = preview.start + start + index - hit.offset;
        if (cell.type === "masked" || (offset >= 0 && offset < hit.size)) return "••";
        return cell.type === "anchor" ? cell.reference ?? "??" : "??";
      }).join(" ");
      setResult({ threshold, bytes });
    }).catch(() => {
      if (!request.signal.aborted) setResult({ threshold });
    });
    return () => request.abort();
  }, [taskId, hit.offset, hit.size, threshold]);

  const state = result?.threshold !== threshold ? "loading" : result.bytes ? "ready" : "unavailable";
  return <section className="rounded border border-[var(--md-border)] p-2 text-xs"
    data-testid="pipeline-finding-preview" data-state={state}>
    <h4 className="font-semibold">{t("run.dashboard.findingPreview")}</h4>
    {result?.threshold !== threshold ? <p role="status">{t("signature.loading")}</p>
      : result.bytes ? <p className="break-words font-mono">{result.bytes}</p>
        : <p className="md-text-secondary">{t("run.dashboard.findingPreviewUnavailable")}</p>}
  </section>;
}

export function HitsList(): JSX.Element | null {
  const { t } = useTranslation("pipeline");
  const hits = usePipelineStore((s) => s.hits);
  const sources = usePipelineStore((s) => s.form.sourcePaths);
  const selectedHit = usePipelineStore((s) => s.selectedHit);
  const taskId = usePipelineStore((s) => s.taskId);
  const status = usePipelineStore((s) => s.status);
  const folder = useAppStore((s) => s.captureFolder);
  const [reference, setReference] = useState<{ key: string; location: HuntReferenceLocation } | null>(null);
  const setSelectedHit = usePipelineStore((s) => s.setSelectedHit);
  const heapMethod = usePipelineStore(selectRunHeapMethod);
  const heapMethodRun = heapMethod !== null;
  // Index of the hit whose overlay is currently being fetched, so a
  // double-click can't race two concurrent infer-fields calls.
  const [pendingHit, setPendingHit] = useState<number | null>(null);
  const selected = hits[selectedHit];
  const locationKey = taskId && selected ? `${taskId}:${selected.offset}:${selected.size}` : null;
  useEffect(() => {
    if (!taskId || !selected || !locationKey || !folder || heapMethodRun) return;
    let current = true;
    void getHuntReferenceLocation(taskId, selected.offset, selected.size || 32)
      .then((location) => {
        if (current && location) setReference({ key: locationKey, location });
      }).catch(() => {});
    return () => { current = false; };
  }, [folder, locationKey, heapMethodRun, selected, taskId]);
  const cohortImages = folder?.kind === "memory-images"
    ? folder.captures.filter((capture) => capture.selected && !capture.excluded)
    : [];
  const firstProof = hits.find((hit) => hit.verified === true);
  const location = reference?.key === locationKey ? reference.location : null;
  const source = folder?.captures.find((capture) => location &&
    sameFilePath(location.capture_path, capture.extraction_path ?? capture.path));
  if (hits.length === 0) return null;
  const fallback = sources.length > 0 ? sources[0] : null;

  const resolveHit = async (hit: HitRecord) => {
    const length = hit.size || 32;
    const referenceLocation = taskId ? await getHuntReferenceLocation(taskId, hit.offset, length) : null;
    const capture = referenceLocation && folder?.captures.find((entry) =>
      sameFilePath(referenceLocation.capture_path, entry.extraction_path ?? entry.path));
    const original = capture?.extraction_path ? capture.view_path : null;
    const location = taskId && original
      ? await getHuntReferenceLocation(taskId, hit.offset, length, original) : referenceLocation;
    if (!location) throw new Error(t("run.dashboard.locationUnavailable"));
    return { location, original };
  };

  const handleOpen = async (hit: HitRecord, index: number) => {
    if (pendingHit !== null) return;
    setSelectedHit(index);
    setPendingHit(index);
    try {
      if (taskId && folder && !heapMethodRun) {
        const { location, original } = await resolveHit(hit);
        await openViewInWorkspace(location.view_path);
        const dumps = useDumpStore.getState();
        dumps.setMainView("single");
        dumps.setViewMode("single");
        useAppStore.getState().setHexFocus({
          offset: location.view_offset, length: hit.size || 32, view: "va", dumpPath: location.view_path,
          huntLocation: location,
          huntImage: original ? location : undefined,
        });
        return;
      }
      await openHitInHex(hit, fallback, heapMethodRun);
    } catch (err) {
      notifyError(
        t("run.dashboard.openFailed", {
          error: err instanceof Error ? err.message : String(err),
        }),
        "pipeline-open-hit",
      );
    } finally {
      setPendingHit(null);
    }
  };

  return (
    <div
      className="md-panel p-3 space-y-1"
      data-tour-id="pipeline-hits-list"
    >
      <div className="text-xs md-text-accent font-semibold mb-1">
        {t("run.dashboard.hitsTitle", { count: hits.length })}
      </div>
      {location && <p className="text-xs md-text-secondary">
        {baseName(source?.path ?? location.capture_path)} · {location.region} · {location.virtual_address}
        {location.file_block_offset !== null && ` · ${t("run.dashboard.fileBlockOffset", {
          offset: `0x${location.file_block_offset.toString(16)}`,
        })}`}
      </p>}
      {cohortImages.length > 0 && <div className="overflow-auto rounded border border-[var(--md-border)]">
        <table className="w-full text-left text-xs">
          <caption className="px-2 py-1 text-left font-semibold">{t("run.dashboard.cohortImages")}</caption>
          <thead className="md-bg-secondary"><tr>
            <th scope="col" className="px-2 py-1">{t("run.dashboard.cohortImage")}</th>
            <th scope="col" className="px-2 py-1">PID</th>
          </tr></thead>
          <tbody className="divide-y divide-[var(--md-border)]">
            {cohortImages.map((capture) => <tr key={capture.path} className={source === capture ? "md-bg-hover" : ""}>
              <th scope="row" className="px-2 py-1 font-normal" title={capture.path}>{baseName(capture.path)}</th>
              <td className="px-2 py-1 font-mono">{capture.pid ?? "—"}</td>
            </tr>)}
          </tbody>
        </table>
      </div>}
      <div className="overflow-x-auto">
        <table className="w-full text-left text-xs" aria-label={t("run.dashboard.hitsTitle", { count: hits.length })}>
          <thead className="border-y border-[var(--md-border)] md-bg-secondary">
            <tr>
              <th scope="col" className="px-2 py-1.5">{t("run.dashboard.findingOffset")}</th>
              <th scope="col" className="px-2 py-1.5">{t("run.dashboard.findingProof")}</th>
              <th scope="col" className="px-2 py-1.5 text-right">{t("run.dashboard.findingActions")}</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[var(--md-border)]">
            {hits.map((h, i) => (
              <tr
                key={`${h.offset}-${i}`}
                className={selectedHit === i ? "md-bg-secondary" : undefined}
                data-testid="pipeline-hit-row"
                data-hit-offset={h.offset}
              >
                <th scope="row" className="px-2 py-1.5 font-normal">
                  <button type="button" aria-pressed={selectedHit === i} onClick={() => setSelectedHit(i)}
                    className="whitespace-nowrap rounded px-1 font-mono md-text-secondary hover:bg-[var(--md-bg-hover)] aria-pressed:bg-[var(--md-bg-hover)]">
                    0x{h.offset.toString(16).padStart(8, "0")}
                    <span className="md-text-muted ml-1">{t("run.dashboard.hitSize", { size: h.size })}</span>
                  </button>
                </th>
                <td className="px-2 py-1.5">
                  <VerificationBadge verified={h.verified ?? null} confirmedBy={h.confirmedBy} />
                  {h.source === ESCALATED_HIT_SOURCE && (
                    <span className="ml-1 rounded px-1 md-bg-secondary md-text-secondary" data-testid="pipeline-hit-escalated"
                      title={t("run.dashboard.foundByEscalationTitle")}>
                      {t("run.dashboard.foundByEscalation")}
                    </span>
                  )}
                </td>
                <td className="px-2 py-1.5 text-right">
                  <button
                    type="button"
                    onClick={() => handleOpen(h, i)}
                    disabled={pendingHit !== null}
                    className="whitespace-nowrap text-xs px-2 py-0.5 rounded bg-[var(--md-accent-blue)] md-text-on-accent hover:opacity-90 disabled:opacity-50 disabled:cursor-not-allowed"
                    title={t("run.dashboard.openInHexTitle")}
                  >
                    {pendingHit === i ? t("run.dashboard.opening") : t("run.dashboard.openInHex")}
                  </button>
                  {taskId && <CopyFindingReference getLocation={async () => {
                    const length = h.size || 32;
                    if (heapMethod) {
                      const kind = HEAP_METHOD_WIRE[heapMethod];
                      const record = await getPipelineRun(taskId);
                      const paths = record.params.source_paths;
                      if (!record.params[kind] || !Array.isArray(paths) || typeof paths[0] !== "string") {
                        throw new Error(t("run.dashboard.locationUnavailable"));
                      }
                      return { path: paths[0], view: "vas", offset: h.offset, length,
                        hunt: { id: taskId, offset: h.offset, kind } };
                    }
                    const { location: resolved } = await resolveHit(h);
                    return { path: resolved.view_path, view: "va", offset: resolved.view_offset, length,
                      hunt: { id: taskId, offset: h.offset } };
                  }} />}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <div className="@container">
        <div className="grid gap-2 @min-[540px]:grid-cols-[minmax(0,1fr)_auto]">
          {status === "succeeded" && selected && taskId && !heapMethodRun &&
            <SelectedFindingPreview key={locationKey} taskId={taskId} hit={selected} />}
          {firstProof && <section className="rounded border border-[var(--md-border)] px-2 py-1 text-xs md-bg-success-subtle">
            <h4 className="font-semibold">{t("run.dashboard.firstProof")}</h4>
            <VerificationBadge verified confirmedBy={firstProof.confirmedBy} />
          </section>}
        </div>
      </div>
    </div>
  );
}

/**
 * Show verification coverage and warnings from the backend.
 *
 * The absolute stride grid tests only offsets divisible by the stride.
 * Even at stride one, other limits can narrow coverage. Show coverage
 * for successful and empty runs.
 */
export function RunDiagnostics(): JSX.Element | null {
  const { t } = useTranslation("pipeline");
  const coverage = usePipelineStore((s) => s.coverage);
  const allWarnings = usePipelineStore((s) => s.warnings);
  // The oracle refusal has its own localized notice (OracleRefusalNotice).
  const warnings = allWarnings.filter((w) => w.code !== ORACLE_UNHEALTHY_WARNING);
  const heapSummary = usePipelineStore(selectHeapReduceSummary);
  const heapDiagnostics = heapSummary?.diagnostics ?? [];
  // Title copy and test id per method; the diagnostic messages are the backend's.
  const heapMethod = heapSummary && isWindowsHeapSummary(heapSummary) ? "windowsHeap"
    : heapSummary && isGoHeapSummary(heapSummary) ? "goHeap" : "scudo";
  const heapDiagnosticTestId = HEAP_DIAGNOSTIC_TEST_ID[heapMethod];

  if (!coverage && warnings.length === 0 && heapDiagnostics.length === 0) return null;
  const isExhaustive = coverage !== null && coverage.fraction >= 1;

  return (
    <div className="space-y-2" data-testid="pipeline-diagnostics">
      {coverage && (
        <div
          className="md-panel p-3 space-y-1"
          data-testid="pipeline-coverage"
          data-coverage-fraction={coverage.fraction}
        >
          <div className="text-xs md-text-accent font-semibold">
            {t("run.diagnostics.coverageTitle")}
          </div>
          <div className="text-xs md-text-secondary">
            {t("run.diagnostics.coverageLine", {
              // Pinned to en-US rather than the ambient locale: the UI is
              // English-only, and these two counts also appear inside the
              // backend-composed warning sentence right below, which groups
              // with commas. A host locale of de-DE would otherwise print
              // "110.326" here and "110,326" there for the same number.
              tested: coverage.tested.toLocaleString("en-US"),
              possible: coverage.possible.toLocaleString("en-US"),
              percent: (coverage.fraction * 100).toFixed(1),
              stride: coverage.stride,
            })}
          </div>
          <div className="h-1.5 rounded bg-[var(--md-bg-hover)] overflow-hidden">
            <div
              className={`h-full ${
                isExhaustive
                  ? "bg-[var(--md-accent-green)]"
                  : "bg-[var(--md-accent-orange)]"
              }`}
              style={{
                width: `${Math.max(0, Math.min(1, coverage.fraction)) * 100}%`,
              }}
            />
          </div>
          <div className="text-xs md-text-muted">
            {isExhaustive
              ? t("run.diagnostics.coverageExhaustive")
              : t("run.diagnostics.coveragePartial", { stride: coverage.stride })}
          </div>
        </div>
      )}

      {warnings.map((w, i) => (
        <div
          key={`${w.code}-${i}`}
          role="status"
          className="md-panel p-3 space-y-1 border md-border-warning md-text-warning"
          data-testid="pipeline-warning"
          data-warning-code={w.code}
        >
          <div className="text-xs font-semibold">
            {t("run.diagnostics.warningTitle")}
          </div>
          {/*
           * `w.message` is a complete English sentence composed by the
           * backend (numbers, stride, and the remediation hint already
           * folded in). It is rendered verbatim -- only the heading above
           * is translated.
           */}
          <div className="text-xs">{w.message}</div>
        </div>
      ))}

      {heapDiagnostics.map((d, i) => {
        const isWarning = d.severity === "warning";
        return (
          <div
            key={`${d.code}-${i}`}
            role="status"
            className={`md-panel p-3 space-y-1 ${
              isWarning ? "border md-border-warning md-text-warning" : "md-text-secondary"
            }`}
            data-testid={heapDiagnosticTestId}
            data-diagnostic-code={d.code}
            data-severity={d.severity ?? ""}
          >
            <div className="text-xs font-semibold">
              {t(`run.diagnostics.${heapMethod}${isWarning ? "WarningTitle" : "NoteTitle"}`)}
            </div>
            <div className="text-xs">{d.message}</div>
          </div>
        );
      })}
    </div>
  );
}

/**
 * Live candidates/sec + ETA for the brute-force stage.
 *
 * A stride-1 run enumerates ~701k candidates where the old stride-8 default
 * enumerated ~110k, so the stage now runs ~6.4x longer and a bare percentage
 * bar leaves the user with no idea whether "12%" means one more minute or one
 * more hour. Both numbers are derived in the store from counters the engine
 * already emits; this row only formats them.
 *
 * Self-hides until a rate exists: the first progress sample has nothing to
 * divide by, and showing "0 candidates/sec" would read as a stalled run.
 */
function ThroughputRow({ throughput }: { throughput: Throughput }): JSX.Element {
  const { t } = useTranslation("pipeline");
  const { h, m, s } = splitDuration(throughput.etaSeconds ?? 0);

  // Pinned to en-US for the same reason the coverage counts are: the UI is
  // English-only and a host locale of de-DE would print "1.024" for 1024.
  const rate = t("run.dashboard.rate", {
    rate: Math.round(throughput.perSec).toLocaleString("en-US"),
  });

  let eta: string;
  if (throughput.etaSeconds === null) {
    eta = t("run.dashboard.etaUnknown");
  } else if (h > 0) {
    eta = t("run.dashboard.etaHours", { h, m });
  } else if (m > 0) {
    eta = t("run.dashboard.etaMinutes", { m, s });
  } else {
    eta = t("run.dashboard.etaSeconds", { s });
  }

  return (
    <div
      className="flex justify-between text-xs md-text-muted"
      data-testid="pipeline-throughput"
      data-eta-seconds={throughput.etaSeconds ?? ""}
    >
      <span>{rate}</span>
      <span>{eta}</span>
    </div>
  );
}

export function ImageHuntContribution() {
  const { t } = useTranslation("wizard");
  const extraction = usePipelineStore((s) => s.imageExtraction);
  if (!extraction?.length) return null;
  return <details open className="md-panel rounded-md p-2 text-xs">
    <summary className="cursor-pointer font-semibold">Image contributions</summary>
    <ul className="divide-y divide-[var(--md-border)]">
      {extraction.map((row) => <li key={row.image} className="space-y-1 py-1">
        <div className="flex flex-wrap justify-between gap-2">
          <span className="break-all" title={row.artifact ?? undefined}>{row.image}{row.pid != null && ` · PID ${row.pid}`}</span>
          <span>{row.excluded ? row.failed ? "Failed · excluded" : "Excluded" : row.reused ? "Reused" : "Extracted"}{row.captured_bytes != null && ` · ${formatBytes(row.captured_bytes)} captured`}</span>
        </div>
        {row.excluded && <p className="md-text-secondary">{row.contribution_issue
          ? t(`imageFolder.contribution.${row.contribution_issue.kind}`, { detail: row.contribution_issue.message ?? "" })
          : row.failed ? t("imageFolder.huntExtractFailed", { pid: row.pid }) : t("imageFolder.excludedReason")}</p>}
      </li>)}
    </ul>
  </details>;
}

export function PipelineRunDashboard(): JSX.Element {
  const { t } = useTranslation("pipeline");
  const status = usePipelineStore((s) => s.status);
  const error = usePipelineStore((s) => s.error);
  const activeStage = usePipelineStore((s) => s.activeStage);
  const activeStagePct = usePipelineStore((s) => s.activeStagePct);
  const activeStageMsg = usePipelineStore((s) => s.activeStageMsg);
  const throughput = usePipelineStore((s) => s.throughput);
  const hasHits = usePipelineStore((s) => s.hits.length > 0);

  const extraction = usePipelineStore((s) => s.imageExtraction);
  const heapMethodRun = usePipelineStore((s) => selectRunHeapMethod(s) !== null);
  const sweepEnabled = usePipelineStore((s) => s.sweepEnabled);
  const coverage = usePipelineStore((s) => s.coverage);
  const verifyProgress = usePipelineStore((s) => s.verifyProgress);
  const verifiedCount = usePipelineStore((s) => s.hits.filter((hit) => hit.verified).length);
  const stageKeys = ["consensus", "search_reduce", "brute_force", "nsweep"];
  const stageLabels = ["Consensus", "Reduce", "Verify", "N-sweep"];
  const stage = activeStage?.split(":")[0] ?? "";
  const activeIndex = stage === "escalate" ? 2 : stage === "emit_plugin" ? stageKeys.length : stageKeys.indexOf(stage);
  const verifyStarted = usePipelineStore((s) => s.timingStarts.brute_force_ms);
  const [clock, setClock] = useState(() => Date.now() / 1000);
  useEffect(() => {
    if (status !== "running" || stage !== "brute_force" || verifyStarted == null) return;
    const timer = window.setInterval(() => setClock(Date.now() / 1000), 1000);
    return () => window.clearInterval(timer);
  }, [status, stage, verifyStarted]);

  const isRunning = status === "running" || status === "pending";
  const pctClamped = Math.max(0, Math.min(1, activeStagePct));

  return (
    <div className="@container space-y-3 text-xs md-text-secondary">
      {status === "failed" && (
        <div className="md-panel p-3 border md-border-error md-text-error">
          <div className="font-semibold mb-0.5">{t("run.dashboard.failedTitle")}</div>
          <div className="font-mono">{error ?? t("run.dashboard.unknownError")}</div>
        </div>
      )}

      {status === "cancelled" && (
        <div className="md-panel p-3 border md-border-warning md-text-warning">
          {t("run.dashboard.cancelled")}
        </div>
      )}

      {status === "succeeded" && (
        <div className="md-text-muted italic">{t("run.dashboard.completed")}</div>
      )}

      <MethodSummary />

      {isRunning && activeStage && (
        <div className="md-panel p-3 space-y-1" aria-live="polite">
          <div className="flex justify-between text-xs">
            <span className="md-text-accent">{activeStage}</span>
            <span className="md-text-muted">
              {(pctClamped * 100).toFixed(0)}%
            </span>
          </div>
          <div className="h-1.5 rounded bg-[var(--md-bg-hover)] overflow-hidden">
            <div
              role="progressbar"
              aria-valuenow={pctClamped * 100}
              aria-valuemin={0}
              aria-valuemax={100}
              className="h-full bg-[var(--md-accent-blue)] transition-all duration-300"
              style={{ width: `${pctClamped * 100}%` }}
            />
          </div>
          {throughput && throughput.perSec > 0 && (
            <ThroughputRow throughput={throughput} />
          )}
          {activeStageMsg && (
            <div className="text-xs md-text-muted truncate">
              {activeStageMsg}
            </div>
          )}
        </div>
      )}

      {extraction?.length ? <section aria-label="Image hunt timeline" className="md-panel space-y-3 p-3">
        <ol className="grid gap-2 sm:grid-cols-5">
          <li className="rounded border p-2">Extract (Vol3) · Complete</li>
          {stageKeys.map((key, index) => (key !== "nsweep" || sweepEnabled) && (key !== "consensus" || !heapMethodRun) && <li
            key={key} className="rounded border p-2" aria-current={index === activeIndex && isRunning ? "step" : undefined}>
            {stageLabels[index]} · {status === "succeeded" || index < activeIndex ? "Complete"
              : index === activeIndex ? isRunning ? "Active" : status === "cancelled" ? "Cancelled" : "Failed"
                : "Queued"}
          </li>)}
        </ol>
        <ImageHuntContribution />
        {coverage ? <p>{coverage.tested.toLocaleString()} / {coverage.possible.toLocaleString()} windows checked</p>
          : verifyProgress && <p>{verifyProgress.tested.toLocaleString()}{verifyProgress.total != null && ` / ${verifyProgress.total.toLocaleString()}`} windows checked</p>}
        {stage === "brute_force" && isRunning && verifyStarted != null &&
          <p>{Math.max(0, Math.floor(clock - verifyStarted))} s verifying</p>}
        {verifiedCount > 0 && <p>{verifiedCount} confirmed</p>}
      </section> : null}
      <StageTimingTable />

      <div className={hasHits ? "grid items-start gap-3 @min-[790px]:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]" : ""}>
        <FunnelChart />
        <HitsList />
      </div>

      <OracleRefusalNotice />
      <RunDiagnostics />

      <details className="md-panel rounded-md p-3">
        <summary className="cursor-pointer font-semibold">{t("runLog")}</summary>
        <LiveOracleLog />
      </details>
    </div>
  );
}

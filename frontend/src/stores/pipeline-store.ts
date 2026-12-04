/**
 * Pipeline tab Zustand store.
 *
 * Owns the entire state machine for the "Pipeline" bottom tab: which
 * wizard stage the user is on, the form values they've filled in, the
 * in-flight task id, live-progress rollups (funnel stage counts,
 * n-sweep survivor curve, timings), verified hits, registered
 * artifacts, and terminal status.
 *
 * State that should survive a tab-switch re-mount (form values,
 * stage, taskId, lastSeq) is persisted to localStorage via Zustand's
 * ``persist`` middleware; live event state (funnel, timings, hits) is
 * not persisted and is recovered on reconnect by two complementary
 * mechanisms. The WebSocket ring buffer replays the last 512 events,
 * which covers a SHORT gap (a tab switch, a blip). It does not cover a
 * long one: a stride-1 brute-force run emits thousands of progress
 * events, so anything older has already been evicted. For that case the
 * canonical ``TaskRecord`` is the source of truth, folded in by
 * ``hydrateFromRecord``.
 *
 * The ``ingestEvent`` reducer translates backend TaskProgressEvents into
 * state deltas. The hook ``useTaskProgress`` wires events into this
 * reducer; ingestEvent itself is pure and trivially unit-testable.
 */

import { create } from "zustand";
import { persist } from "zustand/middleware";

import type {
  ArtifactSpec,
  BruteForceParams,
  EmitParams,
  EmitRefusal,
  EmitSummary,
  EscalationHit,
  EscalationVerdict,
  GoHeapParams,
  HeapPolicyOutcome,
  MethodOutcome,
  NSweepParams,
  OracleSelfTest,
  PcapPair,
  PcapSession,
  PipelineMethod,
  PipelineRunRequest,
  ReduceParams,
  RunFloor,
  RunSummary,
  RunVerdict,
  ScudoParams,
  StageRecord,
  WindowsHeapParams,
  TaskRecord,
  TaskStatus,
} from "@/api/pipeline";
import { isHeapMethodRequest } from "@/api/pipeline";
import {
  HEAP_METHODS,
  HEAP_METHOD_WIRE,
  heapMethodOfSummarySource,
  heapParamsBody,
  isHeapWireMethod,
  noHeapMethodPatch,
  selectedHeapMethod,
  type HeapMethodKey,
  type HeapWireMethod,
} from "@/api/heap-methods";
import {
  isBruteForceStageEnd,
  isConsensusStageEnd,
  isEmitPluginStageEnd,
} from "@/api/websocket";
import type {
  BruteForceHitPayload,
  OracleHitExtra,
  TaskProgressEvent,
} from "@/api/websocket";
// ``StageDiagnostic`` is only declared in the wire-schema module and is not
// part of the ``@/api/websocket`` re-export surface, so it is imported from
// its defining module rather than redeclared here.
import type { HeapReduceSummary, StageDiagnostic } from "@/api/progress-events";
import { runFloorFromStageEnd, runPipeline } from "@/api/pipeline";
import { readableFailure } from "@/api/client";
import {
  offerForcedResubmit,
  withForceMemory,
  withMemoryBudgetOverride,
  type TaskFailureSource,
} from "@/api/memory-budget";

// v1 -> v2: the brute-force stride default changed 8 -> 1 (full coverage).
// v2 -> v3: the brute-force jobs default changed 1 -> 0 (auto-parallel).
// v3 -> v4: reduce.order default "variance" -> "rank", reduce.min_variance
//           default 3000 -> null (derived from N), escalate default ON.
// The bump is REQUIRED for `migrate` to run at all -- zustand only invokes it
// when the stored version differs from this one, so a migration shipped under
// the previous version would never fire for the very blobs it needs to fix.
const PIPELINE_STORE_VERSION = 4;

/** The brute-force stride default that shipped with schema v1. */
const STALE_V1_STRIDE = 8;

/** The brute-force jobs default that shipped with schema v1 and v2. */
const STALE_V2_JOBS = 1;

/** The reduce defaults that shipped with schema v3 (and earlier). */
const STALE_V3_ORDER = "variance";
const STALE_V3_MIN_VARIANCE = 3000;

export type WizardStage =
  | "recipe"
  | "dumps"
  | "oracle"
  | "thresholds"
  | "running"
  | "results";

/** Narrow set of survivor counts we animate in the funnel viz. */
export interface FunnelCounts {
  raw: number;
  variance: number;
  aligned: number;
  high_entropy: number;
  candidates: number;
  verified: number;
}

export interface StageTimings {
  consensus_ms: number;
  reduce_ms: number;
  brute_force_ms: number;
}

/** A single convergence measurement after folding N dumps. */
export interface ConvergencePoint {
  n: number;
  staticCount: number;
  dynamicCount: number;
}

/** One (N, counts) sample from an n-sweep run, for the survivor curve. */
export interface NSweepPoint {
  n: number;
  stages: Record<string, number>;
  candidates: number;
  hits: number;
  hit_offset: number | null;
  timing_ms: Partial<StageTimings>;
}

/**
 * Coverage of eligible candidate offsets in the brute-force stage.
 *
 * The stride applies to absolute offsets. Stride one can reach every
 * eligible offset. Larger strides can skip unaligned candidates.
 * Use the reported coverage to interpret a run with zero matches.
 */
export interface BruteForceCoverage {
  /** Windows actually tested (same number the backend calls total_candidates). */
  tested: number;
  /** Windows a stride-1 grid would have tested. */
  possible: number;
  /** The offset step the grid used. */
  stride: number;
  /** ``tested / possible``; 1.0 when the search was exhaustive. */
  fraction: number;
}

/**
 * Live candidates/sec rate and remaining-time estimate for the brute-force
 * stage, derived entirely in the frontend from the `tried` / `total`
 * counters the engine already puts on every `brute_force:progress` event.
 *
 * Deliberately NOT computed server-side: no non-web surface consumes
 * progress events, so an engine-side ETA would be discarded on three of the
 * four surfaces, and a server-stamped ETA goes stale the moment it sits in
 * the replay ring waiting for a reconnect.
 *
 * ``lastTs`` / ``lastTried`` are the previous sample, kept so the next event
 * can form a delta. ``lastTs`` is the SERVER clock (``event.ts``), never
 * ``Date.now()``: a reconnect replays up to 512 ring events back-to-back, and
 * wall-clock deltas across that burst would report a fictitious rate.
 */
export interface Throughput {
  /** Smoothed candidates per second (EWMA); 0 until a second sample lands. */
  perSec: number;
  /** Seconds of work left, or ``null`` while it cannot yet be estimated. */
  etaSeconds: number | null;
  /** ``event.ts`` of the sample this was computed from (server seconds). */
  lastTs: number;
  /** ``extra.tried`` of that same sample. */
  lastTried: number;
}

export interface HitRecord {
  offset: number;
  size: number;
  region_index: number;
  key_hex: string;
  neighborhood_start: number;
  neighborhood_variance: number[];
  /** True when the backend proved this key (vs. merely scoring it). */
  verified?: boolean;
  /**
   * How the key was proven ("pcap" / "oracle" / "verifier" / ...), or
   * ``null`` when the emitter said nothing. Kept a plain ``string`` so an
   * unrecognised backend label degrades to a UI fallback rather than a
   * type error -- see the note on ``BruteForceHitPayload.confirmed_by``.
   */
  confirmedBy?: string | null;
  /**
   * Which stage found the key: ``"escalate"`` for a key only the floor-free
   * escalation sweep verified (merged into the hit set); absent otherwise.
   */
  source?: string | null;
}

/**
 * Shared input to hit normalization. Brute-force results use `length`
 * and oracle-hit events can use `size`.
 */
type WireHitPayload = BruteForceHitPayload & OracleHitExtra;

/**
 * Normalize one wire hit payload into a ``HitRecord``. Pure; shared by
 * the brute-force ``stage_end`` and ``oracle_hit`` branches of the
 * reducer so the two mappings cannot drift apart.
 */
export function toHitRecord(h: WireHitPayload): HitRecord {
  return {
    offset: Number(h.offset ?? 0),
    // The two emitters disagree on the size key: a brute-force stage_end
    // hit carries ``length`` while ``oracle_hit`` carries ``size``. Read
    // both, or one of the two paths silently normalizes every hit to 0.
    size: Number(h.length ?? h.size ?? 0),
    region_index: Number(h.region_index ?? 0),
    key_hex: String(h.key_hex ?? ""),
    neighborhood_start: Number(h.neighborhood_start ?? 0),
    neighborhood_variance: Array.isArray(h.neighborhood_variance) ? h.neighborhood_variance : [],
    verified: h.verified,
    confirmedBy: typeof h.confirmed_by === "string" ? h.confirmed_by : null,
    ...(typeof (h as { source?: unknown }).source === "string"
      ? { source: (h as { source: string }).source } : {}),
  };
}

/** Provenance stamped on a hit the escalation sweep added (``ESCALATED_HIT_SOURCE``). */
export const ESCALATED_HIT_SOURCE = "escalate";

/**
 * Append the escalation's NEW keys to the brute-force hit list, the same way
 * the backend's ``merge_escalated_hits`` builds ``escalate/hits.json``: a hit
 * at an already-listed place or with an already-listed key is a duplicate.
 */
export function mergeEscalatedHits(hits: HitRecord[], escalated: EscalationHit[]): HitRecord[] {
  const places = new Set(hits.map((h) => `${h.offset}:${h.size}`));
  const keys = new Set(hits.map((h) => h.key_hex).filter(Boolean));
  const added: HitRecord[] = [];
  for (const hit of escalated) {
    const place = `${hit.offset}:${hit.length}`;
    // A persisted (reloaded) row has no key bytes, so it dedupes by place only.
    if (places.has(place) || (hit.key_hex && keys.has(hit.key_hex))) continue;
    places.add(place);
    if (hit.key_hex) keys.add(hit.key_hex);
    added.push({
      offset: hit.offset, size: hit.length, region_index: -1, key_hex: hit.key_hex ?? "",
      // The backend gives escalated rows brute force's neighborhood slice.
      neighborhood_start: hit.neighborhood_start ?? hit.offset,
      neighborhood_variance: Array.isArray(hit.neighborhood_variance) ? hit.neighborhood_variance : [],
      verified: true, confirmedBy: "oracle", source: ESCALATED_HIT_SOURCE,
    });
  }
  return added.length === 0 ? hits : [...hits, ...added].sort((a, b) => a.offset - b.offset);
}

export interface InferredField {
  offset: number;
  length: number;
  type: "static" | "key_material" | "dynamic";
  label: string;
  mean_variance: number;
}

export interface PipelineFormValues {
  sourcePaths: string[];
  oracleId: string | null;
  oracleSha256: string | null;
  // One oracle sample path (or ``null``) per source path for a first-party
  // format oracle (``oracle_samples`` on the wire); absent / null / all-blank
  // sends nothing, so only the armed oracle's own sample is used. Optional so
  // a persisted form from before this field existed is still valid.
  oracleSamples?: (string | null)[] | null;
  // Alternative to a BYO oracle: a pcap/pcapng of the same TLS session, routed
  // through the first-party trusted pcap oracle. Mutually exclusive with
  // oracleId. tlsClientRandom (hex) optionally restricts matching to one session.
  pcapPath: string | null;
  tlsClientRandom: string | null;
  // The C3 alternative to the single ``pcapPath`` above: N explicit
  // ``(dump, capture)`` pairings, so each dump is searched for a field taken
  // from ITS OWN capture. ``null`` -- the default -- means "no explicit
  // pairing", which is today's behaviour unchanged: ``sourcePaths`` plus one
  // ``pcapPath``. It is deliberately additive rather than a replacement,
  // because a single capture remains the overwhelmingly common case and the
  // pipeline run itself still takes exactly one.
  pcapPairs: PcapPair[] | null;
  reduce: ReduceParams;
  bruteForce: BruteForceParams;
  nsweep: NSweepParams | null;
  emit: EmitParams | null;
  // Floor-free escalation fall-through. ON by default (server-side too), so an
  // unchecked box must be sent as an explicit ``false``. Optional so a
  // persisted form from before this field existed is still valid.
  escalate?: boolean;
  // "At least N keys" (>= 1), or ``null`` for unset: escalation then runs
  // only when brute force verified no key at all.
  expectedKeys?: number | null;
  // The server refuses ``nsweep`` and ``emit`` for the Scudo method, so
  // everything that selects it clears those two as well.
  scudo: ScudoParams | null;
  // The Windows heap method: the sibling of ``scudo`` with the same refusals.
  windowsHeap: WindowsHeapParams | null;
  // The Go heap method: the third sibling, same refusals. At most one of the
  // three is set; ``null`` on all three means ``autoMethod`` decides.
  goHeap: GoHeapParams | null;
  // With no heap method set: ``true`` (or absent, on a form persisted before
  // this field) lets the server pick the method (``method: "auto"``);
  // ``false`` is an explicit positional choice.
  autoMethod?: boolean;
}

/** Key material for encrypted ``.msl`` dumps (in-memory only, never persisted). */
export interface PipelineKeyInputs {
  keyFile: string;
  passphrase: string;
  kemKeyFile: string;
}

export const EMPTY_KEY_INPUTS: PipelineKeyInputs = { keyFile: "", passphrase: "", kemKeyFile: "" };

export type HuntPhase = "localize" | "signature" | "plugin";

export interface PipelineState {
  huntPhase: HuntPhase;
  selectedHit: number;
  signatureThreshold: number;
  setSignatureThreshold: (threshold: number) => void;
  setHuntPhase: (phase: HuntPhase) => void;
  setSelectedHit: (index: number) => void;
  // persisted
  stage: WizardStage;
  form: PipelineFormValues;
  taskId: string | null;
  lastSeq: number;
  // TLS sessions the server parsed out of the armed pcap (form.pcapPath).
  // Drives the Oracle-stage session picker and the key-log composer's
  // "prefill client_random from pcap" synergy. NOT persisted: it would
  // re-serialize on every WS progress tick (a hot path) and would go stale
  // after a server restart, so the list simply re-populates when the user
  // re-validates ``form.pcapPath`` (which is persisted) with the Oracle
  // stage's "Arm / re-validate" button (``data-testid="pcap-arm-btn"``).
  pcapSessions: PcapSession[];
  /**
   * The (unforced) body of the run this tab last submitted. NOT persisted and
   * NOT cleared by ``setTaskId``: it is what ``offerForcedRerun`` re-sends with
   * ``force_memory: true`` when the run fails on the server memory guard.
   */
  lastRunRequest: PipelineRunRequest | null;
  /**
   * Key material for encrypted ``.msl`` dumps. NOT persisted (kept out of
   * ``form`` and ``partialize`` on purpose): a passphrase must never reach
   * local storage. A reload simply asks for it again.
   */
  keyInputs: PipelineKeyInputs;
  imageExtraction: PipelineRunRequest["image_extraction"];
  sweepEnabled: boolean;
  verifyProgress: { tested: number; total?: number } | null;

  // ephemeral (rebuilt from the WS replay on reconnect)
  status: TaskStatus | "idle";
  funnel: FunnelCounts;
  nsweepPoints: NSweepPoint[];
  timings: StageTimings;
  timingStarts: Partial<Record<keyof StageTimings, number>>;
  /**
   * Elapsed ms of a timed stage that is still running, as of its latest
   * progress event (server timestamps only). ``timings`` holds a stage's final
   * duration once it ended; this is only read while that is still 0.
   */
  timingElapsed: Partial<Record<keyof StageTimings, number>>;
  hits: HitRecord[];
  /**
   * Search-space coverage reported by the brute_force stage, or ``null``
   * when the run has not reached that stage yet (or ran against an older
   * backend that does not report it).
   */
  coverage: BruteForceCoverage | null;
  /**
   * Live candidates/sec + ETA for the in-flight brute_force stage, or
   * ``null`` outside it. Deliberately NOT persisted: it updates on every
   * progress tick, and writing it through ``partialize`` would re-serialize
   * localStorage thousands of times per run.
   */
  throughput: Throughput | null;
  /**
   * Non-fatal notes the brute_force stage attached to its result, e.g.
   * ``brute_force.partial_coverage``. Each ``message`` is a complete English
   * sentence composed by the backend and is rendered verbatim.
   */
  warnings: StageDiagnostic[];
  /**
   * The heap-method verdict partition of the current run (search_reduce
   * ``stage_end``), whichever heap method produced it. Holds its own
   * diagnostics because the brute_force ``stage_end`` replaces ``warnings``.
   */
  heapSummary: HeapReduceSummary | null;
  /** The heap method (wire name) that produced ``heapSummary``; set together with it. */
  heapSummaryMethod: HeapWireMethod | null;
  /**
   * The method the run actually used, where it came from (explicit or auto)
   * and the backend's English reason; ``null`` until ``done`` / on an older
   * server.
   */
  methodOutcome: MethodOutcome | null;
  inferredFields: InferredField[];
  /** ``summary["escalation"]`` from the ``done`` event; ``null`` when the run did not escalate. */
  escalation: EscalationVerdict | null;
  /** The named refusal from ``summary["emit"]`` (``template="proven"`` only), else ``null``. */
  emitRefusal: EmitRefusal | null;
  /**
   * ``summary["emit"]`` as the live ``done`` event or the persisted task record
   * carries it (template, ``auto`` fallback, per-dump key proofs); ``null`` unless
   * it has a fallback or per-dump keys.
   */
  emitOutcome: EmitSummary | null;
  /** ``summary["run_verdict"]`` from the live ``done`` event or the persisted task record. */
  runVerdict: RunVerdict | null;
  /**
   * The heap policy the run's reduction ran under, where it came from, and
   * the floor-0 ``user_data`` fallback re-test; ``null`` when the summary
   * carried none (heap-block methods, older servers).
   */
  heapPolicyOutcome: HeapPolicyOutcome | null;
  /** The floor search-reduce applied, from its ``stage_end``; ``null`` until then / on a reload. */
  reduceFloor: RunFloor | null;
  /** ``summary["oracle_self_test"]``: set only when the oracle was refused before the sweep. */
  oracleSelfTest: OracleSelfTest | null;
  /**
   * Lifecycle of the optional ``escalate`` stage: ``requested`` once a run
   * that can escalate was submitted, ``started`` on its ``stage_start``, and
   * ``skipped`` when the run finished without it ever starting (brute force
   * already verified enough keys). ``null``: not part of this run.
   */
  escalateStage: "requested" | "started" | "skipped" | null;
  artifacts: ArtifactSpec[];
  activeStage: string | null;
  activeStagePct: number;
  activeStageMsg: string;
  error: string | null;

  // refine workflow (Phase C)
  convergenceHistory: ConvergencePoint[];
  refineLoading: boolean;
  consensusNumDumps: number;

  // actions
  setStage: (stage: WizardStage) => void;
  updateForm: (patch: Partial<PipelineFormValues>) => void;
  setPcapSessions: (sessions: PcapSession[]) => void;
  updateKeyInputs: (patch: Partial<PipelineKeyInputs>) => void;
  /**
   * Start tracking a run. ``method`` is the reduction method the submit
   * response announced, so the dashboard lays out the right stages (a heap
   * method has no consensus row) before the first event arrives.
   */
  setTaskId: (taskId: string | null, method?: MethodOutcome | null) => void;
  ingestEvent: (event: TaskProgressEvent) => void;
  hydrateFromRecord: (record: TaskRecord) => void;
  resetRun: () => void;
  setLastRunRequest: (body: PipelineRunRequest | null) => void;
  /**
   * Submit *body* (offering the memory-guard "Run anyway" dialog), then track
   * the task, keep *body* for a forced re-run, and switch to ``running``.
   * Rejects, leaving the store untouched, when the submit fails.
   */
  startRun: (body: PipelineRunRequest) => Promise<void>;
  /**
   * If the current run failed on the memory guard (terminal ``error`` event or
   * task record), offer the "Run anyway" dialog and re-submit the last body
   * with ``force_memory: true``. A no-op for any other failure.
   */
  offerForcedRerun: (source: TaskFailureSource) => Promise<void>;
  addConvergencePoint: (point: ConvergencePoint) => void;
  setRefineLoading: (loading: boolean) => void;
}

/**
 * Only the Scudo method has a key-size control, so leaving it restores this.
 * A leftover 48 would otherwise apply to a positional run with no field showing it.
 */
export const DEFAULT_KEY_SIZES: number[] = [32];

const DEFAULT_FORM: PipelineFormValues = {
  sourcePaths: [],
  oracleId: null,
  oracleSha256: null,
  pcapPath: null,
  tlsClientRandom: null,
  pcapPairs: null,
  reduce: {
    alignment: 8,
    block_size: 32,
    density_threshold: 0.5,
    // null = derived from the dump count N on the server (auto_n).
    min_variance: null,
    order: "rank",
    entropy_window: 32,
    entropy_threshold: 4.5,
    min_region: 16,
  },
  bruteForce: {
    key_sizes: DEFAULT_KEY_SIZES,
    stride: 1,
    // 0 = auto: the backend (engine.brute_force.resolve_jobs) stays serial for
    // a small or first-hit sweep and uses a small worker pool for a large
    // exhaustive one. Any explicit value the user picks is used verbatim.
    jobs: 0,
    exhaustive: true,
    top_k: 10,
  },
  nsweep: null,
  emit: null,
  escalate: true,
  expectedKeys: null,
  scudo: null,
  windowsHeap: null,
  goHeap: null,
  autoMethod: true,
};

/**
 * The run options both request builders (threshold form, wizard quick start)
 * derive from the form. Escalation is ON server-side by default, so only an
 * explicit opt-out is sent (and nothing for Scudo, which refuses the key);
 * ``expected_keys`` is sent only when set.
 */
export function runOptionsFromForm(
  form: Pick<PipelineFormValues, "escalate" | "expectedKeys"> & HeapMethodForm,
): Pick<PipelineRunRequest, "escalate" | "expected_keys"> {
  return {
    ...(form.escalate === false && !usesHeapMethod(form) ? { escalate: false } : {}),
    ...(form.expectedKeys != null && form.expectedKeys >= 1 ? { expected_keys: form.expectedKeys } : {}),
  };
}

/**
 * Whether a submitted body will seed an ``escalate`` stage (api/routers/pipeline.py).
 * An ``auto`` body may still resolve to a heap method; the task record fetched
 * right after submit (``hydrateFromRecord``) then corrects this first guess.
 */
function escalatesFor(body: PipelineRunRequest | null): boolean {
  return Boolean(body && body.escalate !== false && !isHeapMethodRequest(body) &&
    body.oracle_id && !body.pcap_path);
}

export const DEFAULT_SCUDO: ScudoParams = HEAP_METHODS.scudo.defaultParams;
export const DEFAULT_WINDOWS_HEAP: WindowsHeapParams = HEAP_METHODS.windows_heap.defaultParams;
export const DEFAULT_GO_HEAP: GoHeapParams = HEAP_METHODS.go_heap.defaultParams;

/** The method fields of a form; any of them may be absent on an older shape. */
type HeapMethodForm = Partial<Pick<PipelineFormValues, "scudo" | "windowsHeap" | "goHeap" | "autoMethod">>;

/**
 * True for a heap method (Android Scudo, Windows heap, Go heap). They compare
 * whole heap chunks/blocks/slots across dumps instead of byte positions, so
 * they share every refusal: no plugin export, N-sweep, explicit escalation,
 * region filter or reduce knobs.
 */
export function usesHeapMethod(form: HeapMethodForm): boolean {
  return heapMethodOf(form) !== null;
}

export type { HeapMethodKey } from "@/api/heap-methods";
export { HEAP_METHOD_WIRE } from "@/api/heap-methods";

/** Which heap method the form selects (its form key), ``null`` for auto / positional. */
export function heapMethodOf(form: HeapMethodForm): HeapMethodKey | null {
  return selectedHeapMethod(form)?.formKey ?? null;
}

/** The heap method key of a wire method name, ``null`` for auto / positional / unknown. */
export function heapMethodKeyOf(method: string | null | undefined): HeapMethodKey | null {
  return isHeapWireMethod(method) ? HEAP_METHODS[method].formKey : null;
}

/** The method the form selects, as the request's ``method`` names it. */
export function pipelineMethodOf(form: HeapMethodForm): PipelineMethod {
  const heap = heapMethodOf(form);
  if (heap) return HEAP_METHOD_WIRE[heap];
  return form.autoMethod === false ? "positional" : "auto";
}

/** True when the form's heap method writes its own Volatility 3 plugin (Scudo). */
export function heapMethodEmitsPlugin(form: HeapMethodForm): boolean {
  return selectedHeapMethod(form)?.emitsPlugin ?? false;
}

/**
 * The form patch that selects *method*. A heap method clears the sweep, which
 * it refuses, and the plugin unless it writes its own (Scudo keeps the request,
 * on its only template ``auto``); leaving the heap methods restores the default
 * key sizes (only the heap panel has a key-size control).
 */
export function methodSelectionPatch(
  method: PipelineMethod,
  form: Pick<PipelineFormValues, "bruteForce"> & Partial<Pick<PipelineFormValues, "emit">> & HeapMethodForm,
): Partial<PipelineFormValues> {
  const none = noHeapMethodPatch();
  if (isHeapWireMethod(method)) {
    const { formKey, defaultParams, emitsPlugin } = HEAP_METHODS[method];
    const emit = emitsPlugin && form.emit ? { ...form.emit, template: "auto" as const } : null;
    return { ...none, emit, nsweep: null, [formKey]: form[formKey] ?? defaultParams };
  }
  return { ...none, autoMethod: method === "auto",
    bruteForce: { ...form.bruteForce, key_sizes: DEFAULT_KEY_SIZES } };
}

/** True when ``reduce`` differs from the defaults (a key set or removed counts). */
export function reduceChangedFromDefaults(reduce: ReduceParams): boolean {
  const defaults = DEFAULT_FORM.reduce as Record<string, unknown>;
  const current = reduce as Record<string, unknown>;
  const keys = new Set([...Object.keys(defaults), ...Object.keys(current)]);
  return [...keys].some((key) => (current[key] ?? null) !== (defaults[key] ?? null));
}

/** Option names the server reports in ``method_reason`` (``_positional_only_options``). */
export type PositionalOnlyOption = "plugin" | "nsweep" | "reduce" | "region_filter";

/**
 * The form's options that make an ``auto`` run resolve to ``positional``
 * (``app.pipeline_method``). The session region filter lives in another store,
 * so a caller that knows it passes it as *regionFilter*. A plugin request alone,
 * on template ``auto``, keeps a *detected* heap method that writes its own
 * plugin (Scudo), as the server does: then nothing forces ``positional``.
 */
export function autoPositionalOptions(
  form: Pick<PipelineFormValues, "emit" | "nsweep" | "reduce">,
  { regionFilter = false, detected = null }: { regionFilter?: boolean; detected?: string | null } = {},
): PositionalOnlyOption[] {
  const options: PositionalOnlyOption[] = [
    ...(form.emit ? ["plugin" as const] : []),
    ...(form.nsweep ? ["nsweep" as const] : []),
    ...(reduceChangedFromDefaults(form.reduce) ? ["reduce" as const] : []),
    ...(regionFilter ? ["region_filter" as const] : []),
  ];
  const pluginAlone = options.length === 1 && options[0] === "plugin";
  const keepsHeapPlugin = isHeapWireMethod(detected) && HEAP_METHODS[detected].emitsPlugin
    && (form.emit?.template ?? "auto") === "auto";
  return pluginAlone && keepsHeapPlugin ? [] : options;
}

/**
 * The request's reduction method. A heap method sends only its params object;
 * an explicit positional choice sends ``method: "positional"`` and ``reduce``;
 * ``auto`` sends ``method: "auto"`` and ``reduce`` only when the user changed
 * it, because any ``reduce`` field makes the server pick ``positional``.
 */
export function reductionMethodBody(
  form: HeapMethodForm & Pick<PipelineFormValues, "reduce">,
): Pick<PipelineRunRequest, "scudo" | "windows_heap" | "go_heap" | "reduce" | "method"> {
  const heapBody = heapParamsBody(form);
  if (heapBody) return heapBody;
  if (form.autoMethod === false) return { method: "positional", reduce: form.reduce };
  return { method: "auto", ...(reduceChangedFromDefaults(form.reduce) ? { reduce: form.reduce } : {}) };
}

/**
 * The heap method the CURRENT RUN used, ``null`` for a positional run. An
 * ``auto`` form says nothing about that, so the run's own record wins: the
 * summary's ``method_effective``, then the heap summary search-reduce sent,
 * and only then the form (an explicit heap method, or a run still in flight).
 */
export function selectRunHeapMethod(
  s: Pick<PipelineState, "form" | "methodOutcome" | "heapSummaryMethod">,
): HeapMethodKey | null {
  const effective = s.methodOutcome?.method_effective;
  if (typeof effective === "string") return heapMethodKeyOf(effective);
  return s.heapSummaryMethod ? HEAP_METHODS[s.heapSummaryMethod].formKey : heapMethodOf(s.form);
}

const DEFAULT_FUNNEL: FunnelCounts = {
  raw: 0,
  variance: 0,
  aligned: 0,
  high_entropy: 0,
  candidates: 0,
  verified: 0,
};

const DEFAULT_TIMINGS: StageTimings = {
  consensus_ms: 0,
  reduce_ms: 0,
  brute_force_ms: 0,
};

function baseRunState(): Pick<
  PipelineState,
  | "status"
  | "huntPhase"
  | "selectedHit"
  | "signatureThreshold"
  | "funnel"
  | "nsweepPoints"
  | "timings"
  | "timingStarts"
  | "timingElapsed"
  | "hits"
  | "coverage"
  | "throughput"
  | "warnings"
  | "heapSummary"
  | "heapSummaryMethod"
  | "methodOutcome"
  | "inferredFields"
  | "escalation"
  | "emitRefusal"
  | "emitOutcome"
  | "runVerdict"
  | "heapPolicyOutcome"
  | "reduceFloor"
  | "oracleSelfTest"
  | "escalateStage"
  | "artifacts"
  | "imageExtraction"
  | "sweepEnabled"
  | "verifyProgress"
  | "activeStage"
  | "activeStagePct"
  | "activeStageMsg"
  | "error"
  | "convergenceHistory"
  | "refineLoading"
  | "consensusNumDumps"
> {
  return {
    status: "idle",
    huntPhase: "localize",
    selectedHit: 0,
    signatureThreshold: 2000,
    funnel: { ...DEFAULT_FUNNEL },
    nsweepPoints: [],
    timings: { ...DEFAULT_TIMINGS },
    timingStarts: {},
    timingElapsed: {},
    hits: [],
    coverage: null,
    throughput: null,
    warnings: [],
    heapSummary: null,
    heapSummaryMethod: null,
    methodOutcome: null,
    inferredFields: [],
    escalation: null,
    emitRefusal: null,
    emitOutcome: null,
    runVerdict: null,
    heapPolicyOutcome: null,
    reduceFloor: null,
    oracleSelfTest: null,
    escalateStage: null,
    artifacts: [],
    imageExtraction: undefined,
    sweepEnabled: false,
    verifyProgress: null,
    activeStage: null,
    activeStagePct: 0,
    activeStageMsg: "",
    error: null,
    convergenceHistory: [],
    refineLoading: false,
    consensusNumDumps: 0,
  };
}

/**
 * Maps a ``TaskRecord`` stage name onto its ``StageTimings`` slot. Only the
 * three stages the timing table renders are listed; ``escalate`` / ``nsweep``
 * / ``emit_plugin`` have no row of their own and are skipped.
 */
const RECORD_STAGE_TO_TIMING: Record<string, keyof StageTimings> = {
  consensus: "consensus_ms",
  search_reduce: "reduce_ms",
  brute_force: "brute_force_ms",
};

/** The timing slot of a stage, or of one of its ``stage:sub`` progress names. */
export function timingSlotOf(stage: string | null | undefined): keyof StageTimings | undefined {
  if (!stage) return undefined;
  return RECORD_STAGE_TO_TIMING[stage.split(":", 1)[0]];
}

/**
 * Wall-clock stage durations, rebuilt from the record's per-stage
 * ``started_at`` / ``ended_at`` timestamps (server seconds -> ms).
 *
 * A stage that is still mid-flight has no ``ended_at`` and contributes
 * nothing: a half-finished duration would understate the run and then jump.
 */
function deriveTimings(stages: StageRecord[]): StageTimings {
  const timings: StageTimings = { ...DEFAULT_TIMINGS };
  for (const stage of stages) {
    const slot = RECORD_STAGE_TO_TIMING[stage.name];
    if (!slot) continue;
    if (stage.started_at == null || stage.ended_at == null) continue;
    timings[slot] = Math.max(0, (stage.ended_at - stage.started_at) * 1000);
  }
  return timings;
}

/**
 * The stage whose progress bar the run dashboard should show: the one still
 * running, or -- when the record was fetched between stages -- the last one
 * that finished, so the panel never blanks out mid-run.
 */
function pickActiveStage(stages: StageRecord[]): StageRecord | null {
  const running = [...stages].reverse().find((s) => s.status === "running");
  if (running) return running;
  const succeeded = [...stages].reverse().find((s) => s.status === "succeeded");
  return succeeded ?? null;
}

/**
 * The ``escalation`` / ``emitRefusal`` patch a run summary yields: the live
 * ``done.extra`` and the persisted ``TaskRecord.run_summary`` share one shape,
 * so the live reducer and the reload hydration read it the same way. A field
 * that is missing or malformed contributes nothing (never a reset).
 */
type RunSummaryFields =
  | "escalation" | "emitRefusal" | "emitOutcome" | "runVerdict" | "oracleSelfTest" | "heapPolicyOutcome" | "methodOutcome";

/**
 * The method fields of a run summary, a submit response or a task record's
 * params, or ``null`` when it carried none (older servers).
 */
export function methodOutcome(summary: MethodOutcome | Record<string, unknown> | null | undefined): MethodOutcome | null {
  const effective = summary?.method_effective;
  if (typeof effective !== "string" || !effective) return null;
  const source = summary?.method_source;
  const reason = summary?.method_reason;
  const code = summary?.method_reason_code;
  const params = summary?.method_reason_params;
  return {
    method_effective: effective,
    method_source: typeof source === "string" ? source : null,
    method_reason: typeof reason === "string" ? reason : null,
    method_reason_code: typeof code === "string" ? code : null,
    method_reason_params: params && typeof params === "object" && !Array.isArray(params)
      ? (params as Record<string, unknown>) : null,
  };
}

/** The heap-policy fields of a run summary, or ``null`` when it carried none. */
function heapPolicyOutcome(summary: RunSummary | null | undefined): HeapPolicyOutcome | null {
  const effective = summary?.heap_policy_effective;
  const source = summary?.heap_policy_source;
  const fallback = summary?.heap_fallback;
  if (typeof effective !== "string" && typeof source !== "string" && !fallback) return null;
  return {
    heap_policy_effective: typeof effective === "string" ? effective : null,
    heap_policy_source: typeof source === "string" ? source : null,
    heap_fallback: fallback && typeof fallback === "object" ? fallback : null,
  };
}

/**
 * The one rule that keeps ``form.oracleSamples`` from going stale: a sample belongs
 * to one dump UNDER one oracle. A different oracle drops every sample (they were
 * that oracle's evidence; a non-format oracle refuses them with a 400); a changed
 * dump list keeps each sample with its own path and drops those of removed dumps.
 */
export function reconcileOracleSamples(prev: PipelineFormValues, next: PipelineFormValues): PipelineFormValues {
  if (!next.oracleSamples) return next;
  if (next.oracleId !== prev.oracleId) return { ...next, oracleSamples: null };
  if (next.sourcePaths === prev.sourcePaths) return next;
  const byPath = new Map(prev.sourcePaths.map((path, i) => [path, prev.oracleSamples?.[i] ?? null]));
  const samples = next.sourcePaths.map((path) => byPath.get(path) ?? null);
  return { ...next, oracleSamples: samples.some(Boolean) ? samples : null };
}

export function runSummaryPatch(
  summary: RunSummary | null | undefined,
): Partial<Pick<PipelineState, RunSummaryFields>> {
  const patch: Partial<Pick<PipelineState, RunSummaryFields>> = {};
  const escalation: EscalationVerdict | null | undefined = summary?.escalation;
  if (escalation && typeof escalation.verdict === "string") {
    patch.escalation = escalation;
  }
  const refusal: EmitRefusal | null | undefined = summary?.emit?.refusal;
  if (refusal && typeof refusal.code === "string") {
    patch.emitRefusal = refusal;
  }
  // Passed through as is when it has something ``EmitOutcomeSummary`` shows.
  const emit = summary?.emit;
  if (emit?.fallback || emit?.keys?.length || emit?.test || emit?.sites?.length) {
    patch.emitOutcome = emit;
  }
  const runVerdict = summary?.run_verdict;
  if (runVerdict && typeof runVerdict === "object" && "verdict" in runVerdict) {
    patch.runVerdict = runVerdict;
  }
  const gate = summary?.oracle_self_test;
  if (gate && typeof gate.code === "string") {
    patch.oracleSelfTest = gate;
  }
  const heapOutcome = heapPolicyOutcome(summary);
  if (heapOutcome) {
    patch.heapPolicyOutcome = heapOutcome;
  }
  const method = methodOutcome(summary);
  if (method) {
    patch.methodOutcome = method;
  }
  return patch;
}

/**
 * The ``escalate`` stage's lifecycle as the task record tells it. The server
 * seeds the stage as ``pending`` and it stays so when brute force already
 * verified enough keys; on a finished run that means "skipped".
 */
function escalateStageFromRecord(record: TaskRecord): PipelineState["escalateStage"] {
  const stage = (record.stages ?? []).find((s) => s.name === "escalate");
  if (!stage) return null;
  if (stage.status !== "pending") return "started";
  return record.status === "succeeded" ? "skipped" : "requested";
}

/**
 * The method the server resolved at submit, from the task record's params
 * (the router records ``method_effective`` there before the job runs). Empty
 * for an older record, which leaves the current value alone.
 */
function recordMethodPatch(record: TaskRecord): Partial<Pick<PipelineState, "methodOutcome">> {
  const method = methodOutcome(record.params);
  return method ? { methodOutcome: method } : {};
}

/** Weight given to the newest instantaneous rate by the EWMA smoother. */
const THROUGHPUT_SMOOTHING = 0.2;

/**
 * Update the throughput estimate from one server progress sample.
 *
 * The first sample establishes the baseline and reports a zero rate.
 * A later sample needs a positive time delta and a greater candidate
 * count. If either value fails that check, retain the prior estimate.
 */
function nextThroughput(
  prev: Throughput | null,
  tried: number,
  total: number | undefined,
  ts: number,
): Throughput | null {
  if (prev === null) {
    return { perSec: 0, etaSeconds: null, lastTs: ts, lastTried: tried };
  }
  const dt = ts - prev.lastTs;
  const dTried = tried - prev.lastTried;
  if (dt <= 0 || dTried <= 0) {
    return null;
  }
  const inst = dTried / dt;
  const perSec =
    prev.perSec > 0
      ? THROUGHPUT_SMOOTHING * inst + (1 - THROUGHPUT_SMOOTHING) * prev.perSec
      : inst;
  const etaSeconds =
    perSec > 0 && total != null && total > tried ? (total - tried) / perSec : null;
  return { perSec, etaSeconds, lastTs: ts, lastTried: tried };
}

/**
 * Apply one TaskProgressEvent to the current state. Pure function; no
 * Zustand ``set`` call inside. Exported so unit tests can verify
 * each event type in isolation without mounting a store.
 */
export function reducePipelineEvent(
  state: PipelineState,
  event: TaskProgressEvent,
): Partial<PipelineState> {
  // Already-seen events (e.g. replayed from the ring on reconnect) never
  // produce a state change — dropping them here avoids re-rendering
  // every subscriber for a no-op update.
  if (event.seq > 0 && event.seq <= state.lastSeq) {
    return {};
  }
  const patch: Partial<PipelineState> = {};
  if (event.seq > state.lastSeq) {
    patch.lastSeq = event.seq;
  }

  switch (event.type) {
    case "stage_start": {
      if (state.status === "idle") {
        patch.status = "running";
      }
      if (event.stage) {
        patch.activeStage = event.stage;
        patch.activeStagePct = 0;
        const slot = RECORD_STAGE_TO_TIMING[event.stage];
        if (slot) patch.timingStarts = { ...state.timingStarts, [slot]: event.ts };
        patch.activeStageMsg = event.msg ?? "";
        if (event.stage === "escalate") patch.escalateStage = "started";
      }
      break;
    }
    case "progress": {
      if (event.stage) {
        patch.activeStage = event.stage;
      }
      if (typeof event.pct === "number" && event.pct >= 0) {
        patch.activeStagePct = event.pct;
      }
      if (event.msg) {
        patch.activeStageMsg = event.msg;
      }
      // The running stage's elapsed time so far, by the server clock. Only
      // until the stage ended: escalation re-runs the brute force and streams
      // ``brute_force:progress`` again after ``brute_force`` closed.
      const timingSlot = timingSlotOf(event.stage);
      const timingStart = timingSlot ? state.timingStarts[timingSlot] : undefined;
      if (timingSlot && timingStart !== undefined && state.timings[timingSlot] === 0) {
        const elapsed = (event.ts - timingStart) * 1000;
        if (elapsed > (state.timingElapsed[timingSlot] ?? 0)) {
          patch.timingElapsed = { ...state.timingElapsed, [timingSlot]: elapsed };
        }
      }
      // Engine search_reduce sub-stages carry funnel counts via extra.
      const extra = event.extra;
      if (extra && typeof extra.survivor_bytes === "number") {
        const survivor = extra.survivor_bytes;
        const input = extra.input_bytes;
        const next: FunnelCounts = { ...state.funnel };
        if (event.stage === "search_reduce:variance") {
          next.variance = survivor;
          if (typeof input === "number") next.raw = input;
        } else if (event.stage === "search_reduce:aligned") {
          next.aligned = survivor;
        } else if (event.stage === "search_reduce:entropy") {
          next.high_entropy = survivor;
          next.candidates = survivor;
        }
        patch.funnel = next;
      }
      // The brute_force sub-stage carries candidate counters instead, which
      // is everything needed to derive a live rate + ETA client-side.
      if (
        event.stage?.startsWith("brute_force") &&
        extra &&
        typeof extra.tried === "number"
      ) {
        patch.verifyProgress = {
          tested: extra.tried,
          ...(typeof extra.total === "number" ? { total: extra.total } : {}),
        };
        const throughput = nextThroughput(
          state.throughput,
          extra.tried,
          extra.total,
          event.ts,
        );
        // ``null`` means the sample had no usable delta (replayed burst, or
        // a non-advancing counter); leave the previous estimate standing.
        if (throughput !== null) {
          patch.throughput = throughput;
        }
      }
      break;
    }
    case "stage_end": {
      if (event.stage) {
        patch.activeStage = event.stage;
        patch.activeStagePct = 1;
        const slot = RECORD_STAGE_TO_TIMING[event.stage];
        const started = slot ? state.timingStarts[slot] : undefined;
        if (slot && started !== undefined && event.ts >= started) {
          patch.timings = { ...state.timings, [slot]: (event.ts - started) * 1000 };
        }
        patch.activeStageMsg = event.msg ?? "";
      }
      // The summary's ``source`` names its heap method (see heapMethodOfSummarySource).
      const heapSummaryMethod = event.stage === "search_reduce"
        ? heapMethodOfSummarySource(event.extra?.source) : null;
      if (heapSummaryMethod) {
        patch.heapSummary = event.extra as HeapReduceSummary;
        patch.heapSummaryMethod = heapSummaryMethod;
      }
      if (event.stage === "search_reduce") {
        const floor = runFloorFromStageEnd(event.extra as Record<string, unknown> | null | undefined);
        if (floor) patch.reduceFloor = floor;
      }
      // brute_force stage_end carries the verified count + hits.
      if (isBruteForceStageEnd(event)) {
        // The stage is over, so the rate/ETA readout has nothing left to
        // describe. Cleared here rather than left frozen on its last sample,
        // which would keep claiming work remained.
        patch.throughput = null;
      }
      if (isBruteForceStageEnd(event) && event.extra) {
        const extra = event.extra;
        if (typeof extra.verified_count === "number") {
          patch.funnel = {
            ...state.funnel,
            verified: extra.verified_count,
          };
        }
        if (Array.isArray(extra.hits)) {
          const mappedHits = extra.hits.map(toHitRecord);
          patch.hits = mappedHits;
          // Seed the initial convergence point from the first hit's neighborhood
          if (mappedHits.length > 0 && mappedHits[0].neighborhood_variance.length > 0) {
            const nbv = mappedHits[0].neighborhood_variance;
            // Prefer the backend-emitted threshold; fall back to the default
            // (2000) only for pre-upgrade backends that omit the field.
            const vt = typeof extra.variance_threshold === "number" ? extra.variance_threshold : 2000;
            const sc = nbv.filter((v) => v <= vt).length;
            const numDumps = state.consensusNumDumps || 0;
            patch.convergenceHistory = [{ n: numDumps, staticCount: sc, dynamicCount: nbv.length - sc }];
          }
        }
        // How much of the offset grid the search actually examined. Both
        // counters are required before ``coverage`` is written at all: a
        // pre-upgrade backend omits every field here, and inventing a
        // 0-of-0 search would put a false "0% covered" claim on screen.
        if (
          typeof extra.candidates_tested === "number" &&
          typeof extra.candidates_possible === "number"
        ) {
          const tested = extra.candidates_tested;
          const possible = extra.candidates_possible;
          patch.coverage = {
            tested,
            possible,
            // A missing stride means the grid was walked byte-by-byte.
            stride: typeof extra.stride === "number" ? extra.stride : 1,
            // Prefer the backend's own ratio; recompute only when it is
            // absent, and never divide by an empty search space.
            fraction:
              typeof extra.coverage_fraction === "number"
                ? extra.coverage_fraction
                : possible > 0
                  ? tested / possible
                  : 0,
          };
        }
        if (Array.isArray(extra.warnings)) {
          patch.warnings = extra.warnings;
        }
      }
      // consensus stage_end carries total_bytes so we can seed the funnel's
      // ``raw`` bar before the variance filter has a chance to run.
      if (isConsensusStageEnd(event) && event.extra) {
        const extra = event.extra;
        if (typeof extra.total_bytes === "number") {
          patch.funnel = {
            ...state.funnel,
            raw: extra.total_bytes,
          };
        }
        if (typeof extra.num_dumps === "number") {
          patch.consensusNumDumps = extra.num_dumps;
        }
      }
      // emit_plugin stage_end carries inferred structure fields.
      if (isEmitPluginStageEnd(event) && event.extra) {
        const extra = event.extra;
        if (extra.fields && Array.isArray(extra.fields)) {
          patch.inferredFields = extra.fields;
        }
      }
      break;
    }
    case "funnel": {
      // intentionally ignored (no store effect)
      break;
    }
    case "nsweep_point": {
      if (event.extra) {
        const extra = event.extra;
        if (typeof extra.n === "number") {
          const point: NSweepPoint = {
            n: extra.n,
            stages: extra.stages ?? {},
            candidates: extra.candidates_tried ?? 0,
            hits: extra.hits ?? 0,
            hit_offset: extra.hit_offset ?? null,
            timing_ms: extra.timing_ms ?? {},
          };
          patch.nsweepPoints = [...state.nsweepPoints, point];
        }
      }
      break;
    }
    case "oracle_tick": {
      // intentionally ignored (no store effect)
      break;
    }
    case "oracle_hit": {
      if (event.extra) {
        const extra = event.extra;
        if (typeof extra.offset === "number") {
          patch.hits = [...state.hits, toHitRecord(extra)];
        }
      }
      break;
    }
    case "artifact": {
      if (event.artifact?.name) {
        const artifact: ArtifactSpec = {
          name: event.artifact.name,
          relpath: event.artifact.relpath ?? event.artifact.path ?? "",
          media_type: event.artifact.media_type ?? "application/octet-stream",
          size: event.artifact.size ?? 0,
          sha256: event.artifact.sha256 ?? null,
          registered_at: event.ts,
        };
        patch.artifacts = [...state.artifacts, artifact];
      }
      break;
    }
    case "done": {
      // The run summary rides on ``done.extra``.
      const summaryPatch = runSummaryPatch(event.extra as RunSummary | null);
      Object.assign(patch, summaryPatch);
      // Keys only the escalation verified join the hit list, marked as such.
      const escalatedHits = summaryPatch.escalation?.hits;
      if (Array.isArray(escalatedHits) && escalatedHits.length > 0) {
        patch.hits = mergeEscalatedHits(state.hits, escalatedHits);
      }
      // An ``auto`` run that resolved to a heap method never had the stage.
      const effective = summaryPatch.methodOutcome?.method_effective;
      const heapRun = isHeapWireMethod(effective);
      if (state.escalateStage === "requested") patch.escalateStage = heapRun ? null : "skipped";
      patch.status = "succeeded";
      patch.activeStagePct = 1;
      patch.throughput = null;
      break;
    }
    case "error": {
      // ``cancelled`` uses the error event with that specific payload
      // per TaskManager.cancel(); discriminate so the UI can show a
      // neutral "cancelled" status instead of a red error banner.
      if (event.error === "cancelled") {
        patch.status = "cancelled";
      } else {
        patch.status = "failed";
        patch.error = event.error ?? "unknown error";
      }
      patch.throughput = null;
      break;
    }
  }
  return patch;
}

/** The persisted slice -- exactly the shape ``partialize`` writes. */
export type PersistedPipelineState = Pick<
  PipelineState,
  "stage" | "form" | "taskId" | "lastSeq"
>;

/**
 * v1 -> v2: reset a stale brute-force stride, keep everything else.
 *
 * Schema v1 shipped ``bruteForce.stride: 8``, which enumerates only 8-aligned
 * offsets. On a real corpus dump that is 15.7% coverage: a TLS traffic secret
 * at offset 585148 (585148 % 8 === 4) is never handed to the oracle and the
 * run still reports "succeeded, 0 hits" -- indistinguishable from "the key is
 * not in this dump". A browser that had already persisted the form would
 * replay that forever, because ``DEFAULT_FORM`` only applies to a profile with
 * no stored blob. So the one stale value is rewritten in place.
 *
 * Only the exact old default is touched. A hand-picked 2/4/16 was typed
 * deliberately and survives, as does every other saved field: selected dumps,
 * armed oracle/pcap, reduce thresholds, wizard stage, in-flight task id.
 *
 * The spreads over ``DEFAULT_FORM`` also backfill fields added to
 * ``PipelineFormValues`` after a blob was written -- ``partialize`` stores
 * ``form`` wholesale and zustand's default merge is shallow, so without this
 * a newly added nested field rehydrates as ``undefined``.
 */
export function migratePipelineState(
  persisted: unknown,
  version: number,
): PersistedPipelineState {
  const state = (persisted ?? {}) as Partial<PersistedPipelineState>;
  const form = (state.form ?? {}) as Partial<PipelineFormValues>;
  const bruteForce = { ...DEFAULT_FORM.bruteForce, ...(form.bruteForce ?? {}) };

  if (version < 2 && bruteForce.stride === STALE_V1_STRIDE) {
    bruteForce.stride = DEFAULT_FORM.bruteForce.stride;
  }

  // Same failure mode as the stride reset above: a browser that has ever run
  // the pipeline holds jobs=1 in local storage, so without this every existing
  // client would stay pinned to the single-threaded sweep forever and never
  // see the auto-parallel default. Only the exact stale default is rewritten;
  // a user who deliberately picked another worker count keeps it.
  if (version < 3 && bruteForce.jobs === STALE_V2_JOBS) {
    bruteForce.jobs = DEFAULT_FORM.bruteForce.jobs;
  }

  // An unset order is the new default ("rank"); an explicit "offset" survives.
  const reduce: ReduceParams = { ...DEFAULT_FORM.reduce, ...(form.reduce ?? {}) };
  if (version < 4) {
    // The stale v3 defaults would otherwise pin every existing browser to a
    // floor-free variance order and a fixed 3000 floor that missed proven keys
    // below N~50. Only the exact old default values are rewritten.
    if (reduce.order === STALE_V3_ORDER) reduce.order = DEFAULT_FORM.reduce.order;
    if (reduce.min_variance === STALE_V3_MIN_VARIANCE) reduce.min_variance = null;
  }

  return {
    stage: state.stage ?? "recipe",
    taskId: state.taskId ?? null,
    lastSeq: state.lastSeq ?? 0,
    form: {
      ...DEFAULT_FORM,
      ...form,
      reduce,
      bruteForce,
    },
  };
}

export const usePipelineStore = create<PipelineState>()(
  persist(
    (set, get) => ({
      stage: "recipe",
      form: { ...DEFAULT_FORM },
      taskId: null,
      lastSeq: 0,
      pcapSessions: [],
      lastRunRequest: null,
      keyInputs: { ...EMPTY_KEY_INPUTS },
      ...baseRunState(),

      setStage: (stage) => set({ stage }),
      setHuntPhase: (huntPhase) => set({ huntPhase }),
      setSelectedHit: (selectedHit) => set({ selectedHit }),
      setSignatureThreshold: (signatureThreshold) => set({ signatureThreshold }),
      updateForm: (patch) =>
        set((prev) => ({ form: reconcileOracleSamples(prev.form, { ...prev.form, ...patch }) })),
      setPcapSessions: (sessions) => set({ pcapSessions: sessions }),
      updateKeyInputs: (patch) =>
        set((prev) => ({ keyInputs: { ...prev.keyInputs, ...patch } })),
      setTaskId: (taskId, method) =>
        set({
          taskId,
          lastSeq: 0,
          ...baseRunState(),
          ...(method ? { methodOutcome: methodOutcome(method) } : {}),
          status: taskId ? "pending" : "idle",
        }),
      ingestEvent: (event) => {
        // Skip the set() entirely when the reducer short-circuits; an
        // empty patch would still allocate a fresh state object and
        // notify every subscriber on the hot path.
        const patch = reducePipelineEvent(get(), event);
        if (Object.keys(patch).length > 0) {
          set(patch);
        }
      },
      /**
       * Restore what a mid-run reload cannot recover from the event stream.
       *
       * The WebSocket ring holds only the last 512 events; a stride-1
       * brute-force run emits roughly 2,740 progress events on its own, so by
       * the time the user reloads the funnel/stage history has long fallen out
       * of the ring. The persisted ``TaskRecord`` is the only surviving record
       * of what already happened, so it -- not the replay -- repaints status,
       * artifacts, the active stage and the stage timings.
       *
       * DELIBERATELY DOES NOT READ OR WRITE ``lastSeq``. That cursor belongs
       * to the progress bus: ``reducePipelineEvent`` drops any event whose
       * ``seq <= lastSeq``, so advancing it here (the record carries no seq
       * numbers to advance it *to*) would silently swallow every real event
       * that arrives afterwards. Hydration is also kept out of ``ingestEvent``
       * for the same reason -- the reducer stays pure and seq-driven.
       */
      hydrateFromRecord: (record) => {
        const stages = record.stages ?? [];
        const active = pickActiveStage(stages);
        const timingStarts = { ...get().timingStarts };
        for (const stage of stages) {
          const slot = RECORD_STAGE_TO_TIMING[stage.name];
          if (slot && stage.started_at != null) timingStarts[slot] ??= stage.started_at;
        }
        set({
          timingStarts,
          imageExtraction: Array.isArray(record.params?.image_extraction)
            ? record.params.image_extraction as PipelineRunRequest["image_extraction"] : undefined,
          sweepEnabled: stages.some((stage) => stage.name === "nsweep"),
          status: record.status,
          error: record.error ?? null,
          artifacts: record.artifacts ?? [],
          activeStage: active?.name ?? null,
          activeStagePct: active?.pct ?? 0,
          activeStageMsg: active?.msg ?? "",
          timings: deriveTimings(stages),
          escalateStage: escalateStageFromRecord(record),
          // A run still in flight has no summary yet, but its params already
          // record the method the server resolved at submit.
          ...recordMethodPatch(record),
          // The verdict / refusal the ``done`` event carried; a record
          // without ``run_summary`` leaves the current values alone.
          ...runSummaryPatch(record.run_summary),
        });
      },
      resetRun: () =>
        set({
          taskId: null,
          lastSeq: 0,
          stage: "recipe",
          ...baseRunState(),
        }),
      addConvergencePoint: (point) =>
        set((s) => ({
          convergenceHistory: [...s.convergenceHistory, point],
        })),
      setRefineLoading: (loading) => set({ refineLoading: loading }),
      setLastRunRequest: (body) => set({ lastRunRequest: body, imageExtraction: body?.image_extraction, sweepEnabled: !!body?.nsweep,
        escalateStage: escalatesFor(body) ? "requested" : null }),
      startRun: async (body) => {
        const resp = await withMemoryBudgetOverride((force) => runPipeline(withForceMemory(body, force)));
        get().setTaskId(resp.task_id, methodOutcome(resp));
        get().setLastRunRequest(body);
        set({ stage: "running" });
      },
      offerForcedRerun: async (source) => {
        const { taskId, lastRunRequest } = get();
        if (!taskId || !lastRunRequest) return;
        try {
          await offerForcedResubmit(taskId, source, async () => {
            const resp = await runPipeline(withForceMemory(lastRunRequest, true));
            get().setTaskId(resp.task_id, methodOutcome(resp));
            set({ stage: "running" });
          });
        } catch (err) {
          set({ error: readableFailure(err) });
        }
      },
    }),
    {
      name: "memdiver-pipeline",
      version: PIPELINE_STORE_VERSION,
      partialize: (state) => ({
        stage: state.stage,
        huntPhase: state.huntPhase,
        selectedHit: state.selectedHit,
        signatureThreshold: state.signatureThreshold,
        form: state.form,
        taskId: state.taskId,
        lastSeq: state.lastSeq,
      }),
      migrate: migratePipelineState,
      // A persisted taskId means a run was in flight when this tab was
      // closed/reloaded. ``partialize`` does not persist ``status``, so the
      // initializer's ``baseRunState()`` would leave it at "idle" -- and the
      // only idle -> running transition is a ``stage_start`` event, which does
      // not arrive for MINUTES during a deep brute-force stage. For that whole
      // window the Cancel button and the "resuming" banner (both gated on
      // pending/running) would be invisible and the run would look dead.
      // "pending" is the honest state here: we know a task exists, we have not
      // heard from it yet. If the backend has actually forgotten the task, the
      // record fetch in PipelinePanel fails and its ``.catch`` calls
      // ``resetRun()``, which puts the status back to "idle".
      onRehydrateStorage: () => (state) => {
        if (state?.taskId) {
          state.status = "pending";
        }
      },
      // Deep-merge persisted form sections over the defaults. ``migrate`` only
      // runs when the stored version differs, so blobs already at v2 need the
      // same backfill for fields added later -- the same reason
      // settings-store.ts carries a custom merge.
      //
      // This is ALSO why a purely additive key needs no PIPELINE_STORE_VERSION
      // bump: ``current.form`` is DEFAULT_FORM, the persisted form spreads OVER
      // it, and a key the blob does not carry is therefore not overwritten. A
      // bump is required only to TRANSFORM stored data (the stride and jobs
      // rewrites in ``migrate``), because ``migrate`` never fires without one.
      // ``form.pcapPairs`` is the current example; the distinction is pinned by
      // tests/frontend/stores/pipeline-store.test.ts.
      merge: (persisted, current) => {
        const p = (persisted ?? {}) as Partial<PipelineState>;
        const form = (p.form ?? {}) as Partial<PipelineFormValues>;
        return {
          ...current,
          ...p,
          form: {
            ...current.form,
            ...form,
            reduce: form.reduce
              ? { ...current.form.reduce, ...form.reduce }
              : current.form.reduce,
            bruteForce: {
              ...current.form.bruteForce,
              ...(form.bruteForce ?? {}),
            },
          },
        };
      },
    },
  ),
);

/**
 * Non-hook "is a run in flight?" probe. Reads the current status without
 * subscribing, so a caller does not re-render on every progress event.
 *
 * Currently has NO call sites -- it was written for a Workspace.tsx
 * auto-switch guard that never landed (`grep -rn "isPipelineRunning"
 * frontend/src/` finds only this definition). Kept as the intended
 * non-subscribing entry point for that check; read the store directly via
 * ``usePipelineStore.getState()`` only if you need more than the status.
 */
export function isPipelineRunning(): boolean {
  const status = usePipelineStore.getState().status;
  return status === "running" || status === "pending";
}

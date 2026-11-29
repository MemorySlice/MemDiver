/**
 * Discriminated-union payload types for backend TaskProgressEvents.
 *
 * Mirrors the ProgressBus.Event schema emitted by
 * api/services/progress_bus.py. Every ``type`` literal below carries its
 * own ``extra`` payload shape (where the backend actually attaches one),
 * so consumers narrow on ``event.type`` via a ``switch`` and read
 * ``event.extra.<field>`` with full type safety and no ``as`` casts.
 *
 * ``stage_end`` is special: its ``extra`` shape also depends on
 * ``event.stage`` (brute_force / consensus / emit_plugin each attach a
 * different payload). ``stage`` is a plain ``string`` on some
 * constituents, so TypeScript's automatic discriminated-union narrowing
 * can't reliably exclude the wrong branch on a `stage ===` check alone
 * -- use the ``isBruteForceStageEnd`` / ``isConsensusStageEnd`` /
 * ``isEmitPluginStageEnd`` type-guards below, which state the narrowed
 * type directly instead of relying on that inference.
 *
 * ``isTaskProgressEvent`` is the runtime validation boundary: the one
 * place that decides whether a value parsed off the wire is shaped
 * enough to trust as a ``TaskProgressEvent`` before it is dispatched to
 * any handler.
 */

import type { InferredField } from "./pipeline";
import type { StageTimings } from "@/stores/pipeline-store";

export type TaskProgressEventType =
  | "stage_start"
  | "progress"
  | "stage_end"
  | "funnel"
  | "nsweep_point"
  | "oracle_tick"
  | "oracle_hit"
  | "artifact"
  | "done"
  | "error";

const TASK_PROGRESS_EVENT_TYPES: ReadonlySet<string> = new Set<TaskProgressEventType>([
  "stage_start",
  "progress",
  "stage_end",
  "funnel",
  "nsweep_point",
  "oracle_tick",
  "oracle_hit",
  "artifact",
  "done",
  "error",
]);

export interface ProgressArtifact {
  name: string;
  relpath?: string;
  path?: string;
  size?: number;
  sha256?: string;
  media_type?: string;
}

/** Fields every TaskProgressEvent variant carries, regardless of type. */
interface ProgressEventBase {
  task_id: string;
  seq: number;
  ts: number;
  stage?: string | null;
  pct?: number | null;
  msg?: string | null;
  artifact?: ProgressArtifact | null;
  error?: string | null;
}

// ---- per-type `extra` payload shapes --------------------------------------

/**
 * Counters carried by stage progress events.
 *
 * Search reduction can report its survivor counts. Brute-force
 * progress reports candidate counts for the rate and ETA display.
 */
export interface ProgressStageExtra {
  survivor_bytes?: number;
  input_bytes?: number;
  /** Candidate windows handed to the oracle so far, monotonically increasing. */
  tried?: number;
  /** Candidate windows the whole stage will test (the ETA denominator). */
  total?: number;
  /** Verified hits found so far in this stage. */
  hits?: number;
}

/**
 * The label naming *how* a hit was proven, as the UI knows it. Mirrors
 * ProjectDB's ``ground_truth.confirmed_by`` column. Exported for UI
 * consumers that want to switch on the three labels they render
 * specially -- NOT used to type the wire field itself (see the note on
 * ``BruteForceHitPayload.confirmed_by``).
 */
export type HitConfirmedBy = "pcap" | "oracle" | "verifier";

/** One verified brute-force hit, as attached to a `stage_end` payload. */
export interface BruteForceHitPayload {
  offset?: number;
  length?: number;
  region_index?: number;
  key_hex?: string;
  neighborhood_start?: number;
  neighborhood_variance?: number[];
  /** True when the backend proved this key rather than merely scoring it. */
  verified?: boolean;
  /**
   * Label the evidence that confirmed the key.
   *
   * Common labels are `pcap`, `oracle`, and `verifier`. Preserve other
   * labels supplied by the server.
   */
  confirmed_by?: string;
}

/**
 * A structured note qualifying a stage result (backend `core.service_result.Diagnostic`).
 *
 * `severity` is a plain `string`, not a literal union, for the same reason
 * `confirmed_by` is: a new backend severity must degrade gracefully in the UI
 * rather than break the build.
 */
export interface StageDiagnostic {
  code: string;
  message: string;
  severity?: string;
  details?: Record<string, unknown>;
}

/** `stage_end` for stage === "brute_force": verified hits + threshold + coverage. */
export interface BruteForceStageEndExtra {
  verified_count?: number;
  total_candidates?: number;
  variance_threshold?: number;
  hits?: BruteForceHitPayload[];
  /** Windows actually handed to the oracle (same number as `total_candidates`). */
  candidates_tested?: number;
  /** Windows a stride-1 grid would have tested — the coverage denominator. */
  candidates_possible?: number;
  /** Offset step the grid used; only multiples of it were tested. */
  stride?: number;
  /** `candidates_tested / candidates_possible`, 1.0 when fully exhaustive. */
  coverage_fraction?: number;
  /** Non-fatal notes, e.g. `brute_force.partial_coverage` on a zero-hit partial run. */
  warnings?: StageDiagnostic[];
}

/** `stage_end` for stage === "consensus": bytes folded + dump count. */
export interface ConsensusStageEndExtra {
  total_bytes?: number;
  num_dumps?: number;
}

/** `stage_end` for stage === "emit_plugin": inferred structure fields. */
export interface EmitPluginStageEndExtra {
  fields?: InferredField[];
}

export const SCUDO_REDUCE_SOURCE = "search-reduce:scudo";

/**
 * A partition of the reference's heap chunks rather than a filter chain, which
 * is why it has its own view instead of the positional funnel's bars.
 */
export interface ScudoReduceSummary {
  source: typeof SCUDO_REDUCE_SOURCE;
  num_regions: number;
  num_dumps: number;
  reference_dump: string;
  funnel: Record<string, { chunks: number; bytes: number }>;
  totals: {
    regions: number;
    bytes: number;
    key_sizes: number[];
    stride: number;
    windows: number;
  };
  not_judged: { chunks: number; bytes: number };
  diagnostics: StageDiagnostic[];
}

export const WINDOWS_HEAP_REDUCE_SOURCE = "search-reduce:winheap";

/** Byte totals for a group of heap areas the scan could not decode. */
export interface OpaqueAreaCount {
  areas: number;
  bytes: number;
}

/**
 * Heap areas of the reference the Windows heap scan could not decode into
 * blocks. Their bytes were never judged, which is neither kept nor ruled out.
 */
export interface OpaqueHeapAreas extends OpaqueAreaCount {
  by_reason: Record<string, OpaqueAreaCount>;
}

/** ``region_scope`` of a Windows heap run: the reference's heap scan record. */
export interface WindowsHeapScanScope {
  kind: "heap_parser";
  allocator: string;
  windows_heap: string;
  heap_kinds: string[];
  blocks: number;
  block_bytes: number;
  by_component: Record<string, unknown>;
  free_blocks: number;
  uncaptured_blocks: number;
  opaque: OpaqueHeapAreas;
  truncated: boolean;
  diagnostics: StageDiagnostic[];
}

/** The Scudo partition shape, over Windows heap blocks instead of Scudo chunks. */
export interface WindowsHeapReduceSummary extends Omit<ScudoReduceSummary, "source"> {
  source: typeof WINDOWS_HEAP_REDUCE_SOURCE;
  method: "windows_heap";
  opaque: OpaqueHeapAreas;
  region_scope?: WindowsHeapScanScope | null;
  consensus?: {
    method: string;
    version: number;
    aligned_rows: number;
    ambiguous_signatures: number;
    missing_signatures: number;
    empty_signatures: number;
  } | null;
}

export const GO_HEAP_REDUCE_SOURCE = "search-reduce:goheap";

/**
 * How the Go heap consensus paired the dumps (``GoHeapSlotConsensus.report``,
 * engine/goheap_block_consensus.py). Every count is optional: the UI shows
 * what the server sent and nothing else.
 */
export interface GoHeapPairingReport {
  span_pairing?: {
    paired_spans?: number | null;
    signature_pairs?: number | null;
    content_pairs?: number | null;
    shift_pairs?: number | null;
    [key: string]: unknown;
  } | null;
  anchor_pairing?: { label_pairs?: number | null; anchor_spans?: number | null } | null;
  /** Consensus rows by pairing kind (``span``, ``anchor_span``, ``anchor``, ``block``). */
  rows?: Record<string, number> | null;
  skipped?: Record<string, unknown> | null;
  [key: string]: unknown;
}

/** The Scudo partition shape, over Go heap slots paired by span across processes. */
export interface GoHeapReduceSummary extends Omit<ScudoReduceSummary, "source"> {
  source: typeof GO_HEAP_REDUCE_SOURCE;
  method: "go_heap";
  go_heap?: GoHeapPairingReport | null;
  skipped?: Record<string, number> | null;
  region_scope?: Record<string, unknown> | null;
  consensus?: WindowsHeapReduceSummary["consensus"];
}

/** Any heap-method partition: every chunk/block/slot of dump 1 gets one verdict. */
export type HeapReduceSummary = ScudoReduceSummary | WindowsHeapReduceSummary | GoHeapReduceSummary;

export function isWindowsHeapSummary(summary: HeapReduceSummary): summary is WindowsHeapReduceSummary {
  return summary.source === WINDOWS_HEAP_REDUCE_SOURCE;
}

export function isGoHeapSummary(summary: HeapReduceSummary): summary is GoHeapReduceSummary {
  return summary.source === GO_HEAP_REDUCE_SOURCE;
}

/** `nsweep_point`: one (N, counts) sample from an n-sweep run. */
export interface NSweepPointExtra {
  n?: number;
  stages?: Record<string, number>;
  candidates_tried?: number;
  hits?: number;
  hit_offset?: number | null;
  timing_ms?: Partial<StageTimings>;
}

/** `oracle_hit`: a single verified key hit. */
export interface OracleHitExtra {
  offset?: number;
  size?: number;
  region_index?: number;
  key_hex?: string;
  neighborhood_start?: number;
  neighborhood_variance?: number[];
  /** True when the backend proved this key rather than merely scoring it. */
  verified?: boolean;
  /**
   * Label the evidence that confirmed the key.
   *
   * Common labels are `pcap`, `oracle`, and `verifier`. Preserve other
   * labels supplied by the server.
   */
  confirmed_by?: string;
}

// ---- per-type event variants -----------------------------------------------

export interface StageStartEvent extends ProgressEventBase {
  type: "stage_start";
  extra?: Record<string, unknown> | null;
}

export interface ProgressEvent extends ProgressEventBase {
  type: "progress";
  extra?: ProgressStageExtra | null;
}

export interface BruteForceStageEndEvent extends ProgressEventBase {
  type: "stage_end";
  stage: "brute_force";
  extra?: BruteForceStageEndExtra | null;
}

export interface ConsensusStageEndEvent extends ProgressEventBase {
  type: "stage_end";
  stage: "consensus";
  extra?: ConsensusStageEndExtra | null;
}

export interface EmitPluginStageEndEvent extends ProgressEventBase {
  type: "stage_end";
  stage: "emit_plugin";
  extra?: EmitPluginStageEndExtra | null;
}

export interface ScudoReduceStageEndEvent extends ProgressEventBase {
  type: "stage_end";
  stage: "search_reduce";
  extra: ScudoReduceSummary;
}

export interface WindowsHeapReduceStageEndEvent extends ProgressEventBase {
  type: "stage_end";
  stage: "search_reduce";
  extra: WindowsHeapReduceSummary;
}

export interface GoHeapReduceStageEndEvent extends ProgressEventBase {
  type: "stage_end";
  stage: "search_reduce";
  extra: GoHeapReduceSummary;
}

/** `stage_end` for any other stage (e.g. "reduce"): no typed extra. */
export interface GenericStageEndEvent extends ProgressEventBase {
  type: "stage_end";
  stage?: string | null;
  extra?: Record<string, unknown> | null;
}

export type StageEndEvent =
  | BruteForceStageEndEvent
  | ConsensusStageEndEvent
  | EmitPluginStageEndEvent
  | ScudoReduceStageEndEvent
  | WindowsHeapReduceStageEndEvent
  | GoHeapReduceStageEndEvent
  | GenericStageEndEvent;

export interface FunnelEvent extends ProgressEventBase {
  type: "funnel";
  extra?: Record<string, unknown> | null;
}

export interface NSweepPointEvent extends ProgressEventBase {
  type: "nsweep_point";
  extra?: NSweepPointExtra | null;
}

export interface OracleTickEvent extends ProgressEventBase {
  type: "oracle_tick";
  extra?: Record<string, unknown> | null;
}

export interface OracleHitEvent extends ProgressEventBase {
  type: "oracle_hit";
  extra?: OracleHitExtra | null;
}

export interface ArtifactEvent extends ProgressEventBase {
  type: "artifact";
  extra?: Record<string, unknown> | null;
}

export interface DoneEvent extends ProgressEventBase {
  type: "done";
  extra?: Record<string, unknown> | null;
}

export interface ErrorEvent extends ProgressEventBase {
  type: "error";
  extra?: Record<string, unknown> | null;
}

/**
 * The full superset discriminated union the backend can emit; consumers
 * pick out the fields they care about.
 */
export type TaskProgressEvent =
  | StageStartEvent
  | ProgressEvent
  | StageEndEvent
  | FunnelEvent
  | NSweepPointEvent
  | OracleTickEvent
  | OracleHitEvent
  | ArtifactEvent
  | DoneEvent
  | ErrorEvent;

// ---- stage_end sub-narrowing guards ----------------------------------------
//
// `stage` is not a discriminant TypeScript can use automatically here
// (GenericStageEndEvent's `stage` is a plain `string`, so it isn't
// excluded by an `event.stage === "brute_force"` equality check the way
// a true literal discriminant would be). These guards state the
// narrowed type directly so callers get a precisely-typed `extra` with
// no cast.

export function isBruteForceStageEnd(
  event: TaskProgressEvent,
): event is BruteForceStageEndEvent {
  return event.type === "stage_end" && event.stage === "brute_force";
}

export function isConsensusStageEnd(
  event: TaskProgressEvent,
): event is ConsensusStageEndEvent {
  return event.type === "stage_end" && event.stage === "consensus";
}

export function isEmitPluginStageEnd(
  event: TaskProgressEvent,
): event is EmitPluginStageEndEvent {
  return event.type === "stage_end" && event.stage === "emit_plugin";
}

export function isScudoReduceStageEnd(
  event: TaskProgressEvent,
): event is ScudoReduceStageEndEvent {
  return (
    event.type === "stage_end" &&
    event.stage === "search_reduce" &&
    event.extra?.source === SCUDO_REDUCE_SOURCE
  );
}

export function isWindowsHeapReduceStageEnd(
  event: TaskProgressEvent,
): event is WindowsHeapReduceStageEndEvent {
  return (
    event.type === "stage_end" &&
    event.stage === "search_reduce" &&
    event.extra?.source === WINDOWS_HEAP_REDUCE_SOURCE
  );
}

export function isGoHeapReduceStageEnd(
  event: TaskProgressEvent,
): event is GoHeapReduceStageEndEvent {
  return (
    event.type === "stage_end" &&
    event.stage === "search_reduce" &&
    event.extra?.source === GO_HEAP_REDUCE_SOURCE
  );
}

// ---- runtime validation boundary -------------------------------------------

/**
 * Check the event type, task ID, sequence number and timestamp.
 * Consumers also check the fields they use from the event-specific payload.
 */
export function isTaskProgressEvent(value: unknown): value is TaskProgressEvent {
  if (typeof value !== "object" || value === null) return false;
  const v = value as Record<string, unknown>;
  return (
    typeof v.type === "string" &&
    TASK_PROGRESS_EVENT_TYPES.has(v.type) &&
    typeof v.task_id === "string" &&
    typeof v.seq === "number" &&
    typeof v.ts === "number"
  );
}

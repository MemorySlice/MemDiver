/**
 * Typed client for the Volatility 3 routes (`api/routers/vol3.py`):
 *
 *   GET  /api/vol3/plugins   — bundled plugins of an OS family
 *   POST /api/vol3/describe  — a plugin's user requirements (argument schema)
 *   POST /api/vol3/run       — INLINE (timeout_s <= 30 and limit <= 10000) or a JOB
 *   POST /api/vol3/scaffold  — source text of a new plugin
 *   POST /api/vol3/check     — load source (and test it against a view)
 *   GET/PUT /api/vol3/sources[/{name}] — plugin sources stored in a case
 *   GET/PUT /api/vol3/fixtures[/{name}], POST .../run — plugin fixtures (D13)
 *   POST /api/vol3/annotate  — file `plugin_row` entries for a registered run
 *   DELETE /api/tasks/{id}   — cancel a job
 *
 * A job returns `{task_id, status}`; progress streams over the task WebSocket
 * and the producer payload arrives as the terminal `done` event's `extra`.
 */

import { ApiError, apiErrorCode, compact, postJson as post, readableFailure, request } from "./client";
import type { PageStatesResponse } from "./types";
import { getTaskPayload, parseJsonLossless, postLossless } from "./lossless-json";
import { hasKey } from "./guards";

export interface Vol3Plugin {
  name: string;
  description: string;
  version: string;
  pid_argument?: string | null;
  /** Only on a detailed listing: how the plugin runs (in-process runner or stock `vol`). */
  runner?: Vol3Runner;
  /** Only on a detailed listing: where the plugin comes from. */
  source?: Vol3PluginSource;
}

export type Vol3Runner = "inprocess" | "subprocess";
export type Vol3PluginSource = "volatility3" | "memdiver" | "case";

export interface Vol3PluginList {
  os_family: string;
  /** `msl` for an `.msl` target (detailed listing only). */
  target?: "image" | "msl";
  plugins: Vol3Plugin[];
  count: number;
}

export type Vol3ArgType = "integer" | "string" | "boolean" | "array";

export interface Vol3Requirement {
  name: string;
  type: Vol3ArgType;
  requirement: string;
  description: string;
  optional: boolean;
  default: unknown;
  /** `array` only. */
  items?: { type: "integer" | "boolean" | "string" };
  min_elements?: number;
  max_elements?: number | null;
  /** Present for a `ChoiceRequirement`. */
  choices?: string[];
}

export interface Vol3PluginDescription extends Vol3Plugin {
  requirements: Vol3Requirement[];
  satisfied_by_context: string[];
}

export interface Vol3Column {
  name: string;
  /** int | hex | str | bytes | datetime | bool | float | multi */
  type: string;
  /** AddressSpace value for an address column, else null. */
  space: string | null;
  /** The kernel type the address column points at (e.g. `task_struct`); absent when unknown. */
  object_type?: string;
  /** Byte size of that type; the highlight length. Absent when unknown. */
  object_size?: number;
}

export interface Vol3Row {
  depth: number;
  /** One cell per column; `null` where the cell is absent. */
  values: unknown[];
  /** column name -> the absent-value class (why the cell has no value). */
  absent: Record<string, string>;
}

export interface Vol3RunResult {
  plugin: string;
  capture_id: string | null;
  columns: Vol3Column[];
  rows: Vol3Row[];
  row_count: number;
  rows_returned: number;
  truncated: boolean;
  /** `row_limit` | `timeout` | null. */
  stop_reason: string | null;
  elapsed_s: number;
  diagnostics: string[];
  files: string[];
  defaults_applied: Record<string, unknown>;
  args: Record<string, unknown>;
  /** Set only when the run was registered into a case. */
  table: Record<string, unknown> | null;
  run_id: string | null;
  /** The active `.mdview` the run read (absent on an older server). */
  view?: Vol3ViewBlock | null;
}

/** `app/image_preview.py::view_block`: the view's kind, pid and capture. */
export interface Vol3ViewBlock {
  kind: "physical" | "kernel" | "process" | "image";
  /** The process view's pid; `null` for physical / kernel views. */
  pid: number | null;
  capture_id: string | null;
  view_path: string;
}

export interface Vol3JobTicket {
  task_id: string;
  status: string;
}

export interface Vol3RunRequest {
  view_path: string;
  /** A bundled plugin's name; omit when running `source` / `source_name`. */
  plugin?: string;
  /** Raw (unsaved) plugin source: runs UNSANDBOXED in the server process. */
  source?: string;
  /** A source stored in `case_dir` (see `putVol3Source`). */
  source_name?: string;
  source_sha256?: string;
  args?: Record<string, unknown>;
  case_dir?: string;
  limit?: number;
  timeout_s?: number;
  max_rows?: number;
  column_map?: Record<string, string | null>;
  async?: boolean;
}

export interface Vol3AnnotateRequest {
  case_dir: string;
  table: string;
  run_id: string;
  column: string;
  label_column?: string;
  rows?: number[];
}

/** A run answers inline with its result, or as a job ticket. */
export const isJobTicket = (r: unknown): r is Vol3JobTicket => hasKey(r, "task_id");

/** Naming a view or a case asks for the detailed listing (stock + MemDiver + case plugins, with `runner`). */
export interface Vol3PluginListScope {
  viewPath?: string;
  caseDir?: string;
}

export const listVol3Plugins = (osFamily = "linux", scope?: Vol3PluginListScope, signal?: AbortSignal) => {
  const query = new URLSearchParams({ os_family: osFamily });
  if (scope) {
    query.set("detailed", "true");
    if (scope.viewPath) query.set("view_path", scope.viewPath);
    if (scope.caseDir) query.set("case_dir", scope.caseDir);
  }
  return request<Vol3PluginList>(`/api/vol3/plugins?${query.toString()}`, signal ? { signal } : undefined);
};

export const describeVol3Plugin = (plugin: string, caseDir?: string, sourceSha256?: string) =>
  post<Vol3PluginDescription>("/api/vol3/describe", caseDir ? { source_name: plugin, case_dir: caseDir, source_sha256: sourceSha256 } : { plugin });

export const runVol3Plugin = (req: Vol3RunRequest) =>
  // Lossless: kernel addresses exceed 2^53 and must not be rounded by JSON.parse.
  postLossless<Vol3RunResult | Vol3JobTicket>("/api/vol3/run", compact(req));

export const annotateVol3Run = (req: Vol3AnnotateRequest) =>
  post<Record<string, unknown>>("/api/vol3/annotate", compact(req));

/**
 * The exact run document of a finished JOB (`GET /api/tasks/{id}/result` ->
 * `.payload`), parsed losslessly; `null` when the server stored none. The task
 * WebSocket's copy went through `JSON.parse` and has rounded kernel addresses.
 */
export const getVol3JobPayload = (taskId: string) => getTaskPayload<Vol3RunResult>(taskId);

/**
 * The VA -> packed-offset map of a view (`page-states?view=vas`), parsed
 * losslessly: a kernel view's VAs exceed 2^53, so each interval `va` may arrive
 * as a decimal STRING — read it with `BigInt`. The default `va` request is
 * refused by a kernel view (it offers no `va`), but `vas` navigation needs only
 * this map. The legacy inspect contract answers a refusal as 200 + `{error}`.
 */
export async function getVasNavigationMap(viewPath: string): Promise<PageStatesResponse> {
  const qs = new URLSearchParams({ msl_path: viewPath, view: "vas" });
  const res = await fetch(`/api/inspect/page-states?${qs.toString()}`);
  const text = await res.text();
  if (!res.ok) throw new ApiError(res.status, text);
  const body = parseJsonLossless(text) as PageStatesResponse & { error?: string };
  if (body.error !== undefined || !Array.isArray(body.regions)) {
    throw new ApiError(res.status, text);
  }
  return body;
}

export const cancelVol3Job = (taskId: string) =>
  request<{ task_id: string; cancelled: boolean }>(
    `/api/tasks/${encodeURIComponent(taskId)}`, { method: "DELETE" });

// -- plugin editor (T2.5) ----------------------------------------------------

export interface Vol3ScaffoldResult {
  class_name: string;
  os_family: string;
  per_process: boolean;
  source: string;
  line_count: number;
}

export interface Vol3CheckError {
  type: string;
  message: string;
  /** 1-based line inside the plugin source, when the failure has one. */
  line: number | null;
  offset: number | null;
  text: string | null;
  code: string | null;
}

export interface Vol3UnsatisfiedRequirement {
  name: string;
  requirement: string;
  optional?: boolean;
  description?: string;
  path?: string;
  reason?: string;
  code?: string;
}

/** A broken plugin is a finding (`ok: false`), never an HTTP error. */
export type Vol3CheckOutcome =
  | {
      ok: true;
      plugin: Vol3PluginDescription;
      view_path?: string;
      unsatisfied?: Vol3UnsatisfiedRequirement[];
      satisfied?: boolean;
    }
  | { ok: false; error: Vol3CheckError };

export interface Vol3SourceMeta {
  name: string;
  sha256: string;
  size: number;
  created: string | null;
  updated: string | null;
  version: number | null;
  path: string;
  modified_externally?: boolean;
  /** "user" for a source saved from the editor, "synthesized" for one `synthesize_vol3_plugin` wrote. */
  origin?: Vol3SourceOrigin;
  description?: string | null;
  oracle_kind?: string | null;
  recipe_path?: string | null;
  proof?: { source_run: string; version: number } | null;
}

export interface RegisteredVol3Target {
  caseDir: string;
  name: string;
  sha256: string;
  version: number | null;
  destination: "run" | "editor";
}

export type Vol3SourceOrigin = "user" | "synthesized";

export interface Vol3SourceDocument extends Vol3SourceMeta {
  source: string;
}

export interface Vol3SourcePutResult {
  stored: Vol3SourceMeta;
  check: Vol3CheckOutcome;
}

export const scaffoldVol3Plugin = (name: string, perProcess: boolean) =>
  post<Vol3ScaffoldResult>("/api/vol3/scaffold", { name, per_process: perProcess });

export const checkVol3Source = (body: {
  source?: string; source_name?: string; case_dir?: string; view_path?: string;
}) => post<Vol3CheckOutcome>("/api/vol3/check", compact(body));

export const listVol3Sources = (caseDir: string) =>
  request<{ sources: Vol3SourceMeta[]; count: number }>(
    `/api/vol3/sources?case_dir=${encodeURIComponent(caseDir)}`);

export interface Vol3SourceVersion {
  version: number;
  active: boolean;
  updated: string;
  sha256: string;
  source_run: string | null;
}

/** List the recorded versions of a source in the case. */
export const listVol3SourceVersions = (caseDir: string, name: string) =>
  request<{ versions: Vol3SourceVersion[] }>(
    `/api/vol3/sources/${encodeURIComponent(name)}/versions?case_dir=${encodeURIComponent(caseDir)}`);

/** `origin` picks the user source or the synthesized plugin when both share `name`;
 *  omitted, the server returns the user source first. */
export const getVol3Source = (caseDir: string, name: string, origin?: Vol3SourceOrigin) =>
  request<Vol3SourceDocument>(
    `/api/vol3/sources/${encodeURIComponent(name)}?case_dir=${encodeURIComponent(caseDir)}`
    + (origin ? `&origin=${origin}` : ""));

export const putVol3Source = (
  caseDir: string, name: string, source: string, viewPath?: string,
) => request<Vol3SourcePutResult>(`/api/vol3/sources/${encodeURIComponent(name)}`, {
  method: "PUT",
  body: JSON.stringify(compact({ case_dir: caseDir, source, view_path: viewPath })),
});

/**
 * Register a reviewed synthesis result in the case.
 * Supply the recorded hash and version when replacing an existing source.
 */
export const registerReviewedVol3Source = (taskId: string, caseDir: string, expected?: { sha256: string; version: number | null }) =>
  post<Vol3SourceMeta>("/api/vol3/sources/register", compact({
    task_id: taskId, case_dir: caseDir, expected_sha256: expected?.sha256, expected_version: expected?.version ?? undefined,
  }));

export const removeRegisteredVol3Source = (caseDir: string, name: string, sha256: string, version: number) =>
  request<{ removed: boolean }>(`/api/vol3/sources/${encodeURIComponent(name)}?`
    + new URLSearchParams({ case_dir: caseDir, expected_sha256: sha256, expected_version: String(version) }), { method: "DELETE" });

// -- plugin fixtures (T2.8, D13) ---------------------------------------------

/** One declarative row predicate (see `analysis/fixture_predicates.py`). */
export type Vol3Predicate = Record<string, unknown>;

export interface Vol3Fixture {
  name: string;
  plugin: string;
  source_name: string | null;
  view_path: string;
  args: Record<string, unknown>;
  expect: Vol3Predicate[];
  version?: number;
  updated?: string;
}

export type Vol3Verdict = "pass" | "fail" | "indeterminate";

export interface Vol3PredicateResult {
  ok: boolean;
  detail?: string;
  [key: string]: unknown;
}

export interface Vol3FixtureRun {
  fixture: string;
  verdict: Vol3Verdict;
  reason: string | null;
  predicates: Vol3PredicateResult[];
  row_count: number | null;
  truncated: boolean | null;
  recorded: boolean;
}

export const listVol3Fixtures = (caseDir: string) =>
  request<{ fixtures: Vol3Fixture[]; count: number }>(
    `/api/vol3/fixtures?case_dir=${encodeURIComponent(caseDir)}`);

export const putVol3Fixture = (caseDir: string, name: string, body: {
  view_path: string; expect: Vol3Predicate[]; plugin?: string; source_name?: string;
  args?: Record<string, unknown>;
}) => request<Vol3Fixture>(`/api/vol3/fixtures/${encodeURIComponent(name)}`, {
  method: "PUT",
  body: JSON.stringify(compact({ case_dir: caseDir, ...body })),
});

export const runVol3Fixture = (caseDir: string, name: string, viewPath?: string) =>
  post<Vol3FixtureRun>(`/api/vol3/fixtures/${encodeURIComponent(name)}/run`,
    compact({ case_dir: caseDir, view_path: viewPath }));

// -- case queries (T2.7) -----------------------------------------------------

export interface Vol3SavedQuery {
  name: string;
  description: string;
  [extra: string]: unknown;
}

/** `POST /api/vol3/query` with sql/saved: columns are names, rows are arrays. */
export interface Vol3QueryResult {
  columns: string[];
  rows: unknown[][];
  truncated: boolean;
  row_count: number;
  limit: number;
  elapsed_s: number;
  saved?: string;
  description?: string;
  /** Backend caveats (e.g. raw SQL over a truncated table run). */
  warnings?: unknown[];
}

/** Neither `sql` nor `saved` lists the saved queries. */
export const listVol3SavedQueries = (caseDir: string) =>
  post<{ saved_queries: Vol3SavedQuery[]; count: number }>("/api/vol3/query", { case_dir: caseDir });

/** Lossless: `addr` columns of a case table are uint64. */
export const runVol3Query = (caseDir: string, body: { sql?: string; saved?: string; limit?: number }) =>
  postLossless<Vol3QueryResult>("/api/vol3/query", compact({ case_dir: caseDir, ...body }));

// -- synthesize + exec (contest T3) ------------------------------------------
//
//   GET  /api/vol3/plugin-dir  — the installed `memdiver/vol3plugins` (`vol -p`)
//   POST /api/vol3/synthesize  — located key -> standalone plugin, verified by its oracle
//   POST /api/vol3/exec        — run a plugin by NAME under stock `vol`
//
// `plugin-dir` and `exec` are SYNCHRONOUS. `synthesize` answers inline unless
// the request sets `async: true` (or `full_image`): then it is a job ticket
// `{task_id, status}` -- the job (kind `vol3_synth`) runs one at a time behind
// other jobs, progress streams over the task WebSocket, and the exact result is
// the task's stored payload (`getVol3SynthJobPayload`). A refused request is
// still a synchronous 4xx before any job exists.
//
// On the synthesize wire `secret_hex` is the SECRET the plugin is built for;
// `key_hex` keeps its container-decryption meaning (an encrypted `.msl`),
// exactly like `locateKey`. No key is ever echoed back.

/** `derived-state` chains (`oracles/formats/derived_state.py` CHAINS). */
export const DERIVED_STATE_CHAINS = [
  "aes", "hmac-sha256", "hmac-sha512", "hkdf-sha256", "chacha20-keystream",
] as const;
/** `packet-residue` protocols. */
export const PACKET_RESIDUE_PROTOCOLS = ["ssh", "wireguard"] as const;
/** `keys_kind` presets (`app/vol3_synth_keys.py` KEYS_KINDS). */
export const SYNTH_KEYS_KINDS = ["ssh"] as const;

/**
 * Initial list of format oracle kinds for the selectors.
 * Replace it with the live list from `GET /api/oracles/formats`
 * when the listing request succeeds.
 */
export const KNOWN_ORACLE_KINDS = [
  "gocryptfs-gcm", "luks", "xts-fsmagic", "aead-generic",
  "x25519-pubkey", "x25519-dh-consistency", "ssh-kdf-consistency", "derived-state",
  "packet-residue",
] as const;

/** One entry of `GET /api/oracles/formats`. */
export interface FormatOracleInfo {
  kind: string;
  /** `format:<kind>` */
  resource_type: string;
  candidate_lengths: number[];
  cost_us: number;
  sample_kind: string;
  unique: boolean;
}

export interface FormatOracleList {
  formats: FormatOracleInfo[];
  count: number;
}

export type FormatSuggestionConfidence = "high" | "medium" | "low";

/** The server's pick of a format oracle for a dump (`POST /api/oracles/formats/suggest`). */
export interface FormatOracleSuggestion {
  kind: string;
  sample_path: string | null;
  params: Record<string, unknown>;
  reason: string;
  confidence: FormatSuggestionConfidence;
  signal: "vault" | "key_hint" | "process";
  sample_needed: string | null;
  /** Memory-only oracles (`derived-state` / `packet-residue`) offered beside `kind`. */
  alternatives?: FormatOracleAlternative[];
}

/** A memory-only oracle offered beside the primary suggestion: needs no sample. */
export interface FormatOracleAlternative {
  kind: string;
  params: Record<string, unknown>;
  reason: string;
  memory_only: boolean;
  sample_needed: string | null;
}

export interface FormatOracleSuggestResponse {
  dump_path: string;
  suggestion: FormatOracleSuggestion | null;
  reason: string;
}

export const listFormatOracles = () => request<FormatOracleList>("/api/oracles/formats");

export const suggestFormatOracle = (dumpPath: string) =>
  post<FormatOracleSuggestResponse>("/api/oracles/formats/suggest", { dump_path: dumpPath });

/** `SYNTH_VERIFY_TARGETS`: the in-process targets `verify_on` accepts. */
export const SYNTH_VERIFY_TARGETS = ["msl"] as const;

export interface Vol3SynthesizeRequest {
  dump_paths: string[];
  name: string;
  oracle_kind: string;
  /** The SECRET: one for every dump, or one per dump. */
  secret_hex?: string | string[];
  /** A located key: `{key_hex}` or `{offset, length[, dump_path, view]}`; exclusive with `secret_hex`. */
  hit?: Record<string, unknown> | null;
  /** Oracle evidence (e.g. a gocryptfs cipher dir), one for all dumps or one per dump. */
  oracle_sample_path?: string | (string | null)[] | null;
  oracle_params?: Record<string, unknown> | null;
  /** Multi-key synthesis: ONE plugin for several labelled keys; replaces `secret_hex`. */
  /** `key_hex`: one key for every dump, or one per dump in dump order. */
  keys?: { label: string; key_hex: string | string[] }[];
  /** Preset oracles per key role (label prefix `enc` / `mac`). */
  keys_kind?: string;
  context?: number;
  /** An EXISTING case (directory or bare name); blank stores nothing durable. */
  case_dir?: string;
  verify_on?: string[];
  full_image?: string;
  pid?: number;
  full_image_sample?: string;
  /** Ground truth for the full image; never echoed. */
  full_image_secret_hex?: string;
  symbol_dirs?: string[];
  /** Held-out captures the plugin must also prove (it is learned without them). */
  prove_paths?: string[];
  allow_high_entropy_context?: boolean;
  review_only?: boolean;
  hunt_signature?: { task_id: string; offset: number; length: number; threshold: number };
  field_views?: { view_path: string; sample_path: string }[];
  negative_control?: { dump_path: string };
  /** Run as a background job: the answer is a {@link Vol3JobTicket}. */
  async?: boolean;
  // container decryption of an encrypted `.msl` (KeyMaterialFields)
  passphrase?: string | null;
  key_hex?: string | null;
  kem_key_hex?: string | null;
}

export type Vol3SynthStatus = "proven" | "not_proven" | "error";

export interface Vol3SynthProvenHit {
  key_offset: number;
  pattern_offset: number;
  proven: string;
}

export interface Vol3SynthVerdict {
  /** `msl` or `full_image`. */
  target: string;
  dump_path: string;
  name: string;
  status: Vol3SynthStatus;
  proven: boolean;
  proven_hits: Vol3SynthProvenHit[];
  rows: number;
  framework_version?: number[] | null;
  oracle_sample_override?: boolean;
  /** The exact `vol` command line that reproduces this verdict. */
  vol_command: string;
  /**
   * The exec request of that same command, built by the backend from the one
   * spec `vol_command` is rendered from. Absent on verdicts stored before it.
   */
  exec?: Vol3ExecRequest;
  matched_dump_index?: number | null;
  error: string | null;
  error_code: string | null;
  /** `full_image` only. */
  pid_honoured?: boolean | null;
  pid_scope?: string | null;
  image_sample?: boolean;
  proven_by_image_sample?: boolean;
}

export interface Vol3SynthDiagnostic {
  code: string;
  message: string;
  severity: string;
  details?: Record<string, unknown>;
}

export interface Vol3SynthesizeResult {
  source: string;
  review?: { task_id: string; case_dir: string };
  recipe: { name: string; class_name: string; description?: string; [k: string]: unknown };
  oracle: { kind: string; sample_bytes?: number; sample_sha256?: string };
  self_test: {
    error: string | null; found: boolean; proven: number; rows: number;
    expected_offset?: number | null; expected_offset_reported?: boolean;
  } | null;
  verdicts: Vol3SynthVerdict[];
  negative_control?: Vol3SynthVerdict & { passed: boolean };
  /** True iff at least one target ran and every target proved the key. */
  proven: boolean;
  proven_hits: number;
  export_files: string[];
  stored: {
    path: string; recipe_path: string; yara_path?: string | null; history_dir: string; sha256: string; versions_archived: number;
  } | null;
  vol_command: string;
  plugin_dir: string;
  diagnostics: Vol3SynthDiagnostic[];
}

export interface Vol3ExecRequest {
  /** A plugin NAME, e.g. `memdiver_gocryptfs.MemDiverSynthGocryptfs`. */
  plugin: string;
  image_path: string;
  plugin_dirs?: string[];
  symbol_dirs?: string[];
  /** Passed to the plugin after its name. */
  args?: string[];
  include_memdiver_plugins?: boolean;
  timeout_s?: number;
  max_rows?: number;
  /** A pipeline run whose emitted plugin to run: the server puts its folder on `-p`. */
  task_id?: string;
  out_dir?: string;
}

/** One `vol -r json` row: column -> value, plus the tree's `__children`. */
export type Vol3ExecRow = Record<string, unknown>;

export interface Vol3ExecResult {
  ok: boolean;
  returncode: number | null;
  plugin: string;
  image_path: string;
  plugin_dirs: string[];
  symbol_dirs: string[];
  args: string[];
  rows: Vol3ExecRow[];
  row_count: number;
  truncated: boolean;
  stderr_tail: string;
  framework: string | null;
  vol_command: string;
  launcher: string | null;
  elapsed_s: number;
  out_dir: string | null;
  output_files: string[];
}

export interface Vol3ExecViewRequest {
  plugin: string;
  /** The kernel view, or a process view for a plugin that takes `--pid`. */
  view_path: string;
  args?: string[];
  /** Overrides the server-owned symbol directory built from the view's ISF. */
  symbol_dirs?: string[];
  plugin_dirs?: string[];
  /** The case whose registered plugins (the catalogue's `case` group) join `-p`. */
  case_dir?: string;
  timeout_s?: number;
  max_rows?: number;
  async?: boolean;
}

/** How a view run found its symbols and which process it was scoped to. */
export interface Vol3ExecViewFacts {
  view_path: string;
  image_path: string;
  isf: string;
  os_family: string;
  symbol_source: "view_profile" | "override";
  pid: number | null;
  pid_flag: string | null;
}

/** A file a `--export` run wrote in the server's per-run export directory. */
export interface Vol3ExecExport {
  name: string;
  size: number;
  /** Same-origin download route of the file (`GET /api/vol3/exports/<run>/<name>`). */
  download_url: string;
}

export interface Vol3ExecViewResult extends Vol3ExecResult {
  view: Vol3ExecViewFacts;
  /** Files the run wrote into its own export directory (absent in results saved by older servers). */
  exports?: Vol3ExecExport[];
}

/** The inline result (short run), or a job ticket (`async` or a long timeout). */
export const execVol3OnView = (req: Vol3ExecViewRequest) =>
  postLossless<Vol3ExecViewResult | Vol3JobTicket>("/api/vol3/exec-view", compact(req));

/** The exact result of a finished exec-view JOB (its stored task payload), or `null`. */
export const getVol3ExecViewJobPayload = (taskId: string) => getTaskPayload<Vol3ExecViewResult>(taskId);

export const getVol3PluginDir = () => request<{ path: string }>("/api/vol3/plugin-dir");

/** The inline result, or a job ticket for an `async` (or `full_image`) request. */
export const synthesizeVol3Plugin = (req: Vol3SynthesizeRequest) =>
  post<Vol3SynthesizeResult | Vol3JobTicket>("/api/vol3/synthesize", compact(req));

/** The exact result of a finished synthesize JOB (its stored task payload), or `null`. */
export const getVol3SynthJobPayload = (taskId: string) => getTaskPayload<Vol3SynthesizeResult>(taskId);

/** Lossless: a physical-layer offset in a row can exceed 2^53. */
export const execVol3Plugin = (req: Vol3ExecRequest) =>
  postLossless<Vol3ExecResult>("/api/vol3/exec", compact(req));

/**
 * The `code` and message of a refused request: the standard CapabilityError
 * body is `{error, code, category}`; anything else (a 422, a proxy page) keeps
 * the readable text and has no code.
 */
export function vol3ErrorOf(err: unknown): { code: string | null; message: string } {
  return { code: apiErrorCode(err) ?? null, message: readableFailure(err) };
}

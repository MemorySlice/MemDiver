/**
 * Typed client for the BYO oracle registry endpoints.
 *
 * Mirrors the Pydantic + dataclass models in api/routers/oracles.py
 * and api/services/oracle_registry.py. Upload uses multipart/form-data
 * so it bypasses the shared JSON request() helper.
 */

import { ApiError, postJson, request } from "./client";

/** Repository-relative directory for the bundled example oracles. */
export const ORACLE_EXAMPLES_DIR = "docs/oracle/examples/";

/** Bundled example oracle from docs/oracle/examples/ served read-only. */
export interface OracleExample {
  filename: string;
  path: string;
  sha256: string;
  size: number;
  shape: 1 | 2;
  summary: string;
  head_lines: string[];
  /**
   * Parsed configuration template from the sibling TOML file.
   *
   * The server removes the reserved automation table. Use
   * `config_placeholders` to identify values that require input.
   * A missing template gives `null`.
   */
  config_template: Record<string, unknown> | null;
  /**
   * Names of template values that require input.
   *
   * The server includes keys with placeholders and keys declared in
   * the reserved autofill table. An empty list means it found none.
   * Earlier server versions can omit this field.
   */
  config_placeholders?: string[];
}

/** Uploaded oracle tracked in the in-memory OracleRegistry. */
export interface OracleEntry {
  id: string;
  filename: string;
  sha256: string;
  size: number;
  shape: 1 | 2;
  head_lines: string[];
  uploaded_at: number;
  armed: boolean;
  description: string | null;
  /**
   * The config this oracle was registered with, echoed back by the server.
   *
   * Always present on the wire (``OracleRecord.to_dict``); optional here so a
   * fixture can describe an entry without restating an empty object.
   */
  config?: Record<string, unknown>;
  /** Set for a built-in format oracle (`filename` is `format:<kind>`); null for an uploaded file. */
  format_kind?: string | null;
  /** The sample path a format oracle was added with (display and hand-on only). */
  format_sample_path?: string | null;
}

/**
 * Where oracle files are stored, and who decided that.
 *
 * Mirrors `_status()` in api/routers/oracles.py. `enabled: false` is a normal
 * state the UI renders as a consent panel — the endpoint answers 200 for it,
 * so it is never an ApiError. `source` says whether the directory came from
 * `MEMDIVER_ORACLE_DIR` (`"env"`) or the user's own opt-in (`"user_config"`),
 * and `env_pinned` means the UI must not offer to change it: the server
 * answers 409 to `POST /api/oracles/enable` in that case.
 */
export interface OracleStatus {
  enabled: boolean;
  path: string | null;
  source: "env" | "user_config" | null;
  env_pinned: boolean;
  default_path: string;
}

/**
 * Report the oracle result for one sample.
 *
 * An accepted sample has `ok: true`. If `error` is present, the call
 * raised an error. The aggregate counts rejections and errors separately.
 */
export interface OracleSampleResult {
  index: number;
  ok: boolean;
  duration_us?: number;
  error?: string;
}

/**
 * Report the known control sample used to test the oracle.
 *
 * With `present: true`, `ok` is true if the oracle accepted the control.
 * If false, read `error` to distinguish an exception from a rejection.
 *
 * With `present: false`, `ok` is null and `reason` can explain why the
 * server did not run a control.
 */
export interface SmokeTestPositive {
  present: boolean;
  index: number | null;
  ok: boolean | null;
  error: string | null;
  /** Absolute path of the dump/keyfile the control key came from. */
  source: string | null;
  /** Human sentence naming where the key came from, e.g. "run meta.json". */
  provenance_label: string | null;
  /** Why no control was run. Only meaningful when ``present`` is false. */
  reason: string | null;
}

/** The decoy half of the test: real dump bytes that are NOT the key. */
export interface SmokeTestNegatives {
  count: number;
  accepted: number;
  rejected: number;
  errors: number;
  key_size: number;
  /**
   * How many negatives were drawn from low-entropy regions. Disclosed because
   * a run of zero bytes is a much easier "no" than real key-shaped noise, so a
   * bar made mostly of them overstates how discriminating the oracle is.
   */
  low_entropy_included: number;
  /** Byte offsets the negatives were read from, in the dump below. */
  offsets: number[];
}

/** Which dump the negatives were actually read out of, and how. */
export interface SmokeTestDump {
  path: string;
  format: string;
  /** ``raw`` / ``vas`` / ``va`` — the coordinate space the offsets are in. */
  view: string;
  size: number;
}

/**
 * The server's smoke-test verdict, in decision order.
 *
 * - `accepts_noise` means at least one negative was accepted.
 * - `no_positive_control` means the test did not run a known-key sample.
 * - `discriminates` means the oracle accepted the known key and rejected at least one negative.
 * - `inconclusive` means the known key passed but no negative was rejected.
 * - `never_accepts` means the oracle failed to accept the known key.
 */
export type SmokeTestVerdict =
  | "discriminates"
  | "never_accepts"
  | "accepts_noise"
  | "no_positive_control"
  | "inconclusive";

/**
 * Result of ``POST /api/oracles/{id}/smoke-test``.
 *
 * Mirrors the legacy ``DryRunResult`` counters so the shared summary line keeps
 * working, and adds the parts that make the bar mean something: a positive
 * control, negatives drawn from a real dump, and a verdict.
 *
 * When ``positive.present`` is true the control is ``results[0]`` — the rest of
 * ``results`` are the negatives, in ``negatives.offsets`` order.
 */
export interface SmokeTestResult {
  oracle_id: string;
  samples: number;
  passes: number;
  fails: number;
  errors: number;
  per_call_us_avg: number;
  results: OracleSampleResult[];
  positive: SmokeTestPositive;
  negatives: SmokeTestNegatives;
  /** ``null`` when no dump could be opened, in which case there are no negatives. */
  dump: SmokeTestDump | null;
  verdict: SmokeTestVerdict;
  /** Everything that qualifies the verdict, already phrased for display. */
  caveats: string[];
}

/** Request body for ``smokeTestOracle``; every field but ``source_paths`` is optional. */
export interface SmokeTestRequest {
  source_paths: string[];
  key_size?: number;
  negatives?: number;
  include_positive_control?: boolean;
  seed?: number | null;
}

export interface DryRunResult {
  oracle_id: string;
  samples: number;
  passes: number;
  fails: number;
  errors: number;
  per_call_us_avg: number;
  results: Array<{
    index: number;
    ok: boolean;
    duration_us?: number;
    error?: string;
  }>;
}

// ---- endpoints ----

export const listOracleExamples = () =>
  request<{ examples: OracleExample[] }>("/api/oracles/examples");

export const listOracles = () =>
  request<{ oracles: OracleEntry[] }>("/api/oracles");

/** Read the oracle-directory status. Always 200, including when disabled. */
export const getOracleStatus = () => request<OracleStatus>("/api/oracles/status");

/**
 * Record the user's consent to store and execute oracle code.
 *
 * `path` defaults server-side to the reported `default_path`, so the common
 * case sends an empty body. Rejects with 409 when the env var pins the value
 * and 400 when the directory is refused.
 */
export const enableOracles = (path?: string) =>
  request<OracleStatus>("/api/oracles/enable", {
    method: "POST",
    body: JSON.stringify(path === undefined ? {} : { path }),
  });

export async function uploadOracle(
  file: File,
  description?: string,
): Promise<OracleEntry> {
  const form = new FormData();
  form.append("file", file);
  if (description !== undefined) {
    form.append("description", description);
  }
  const res = await fetch("/api/oracles/upload", {
    method: "POST",
    body: form,
  });
  if (!res.ok) {
    throw new ApiError(res.status, await res.text());
  }
  return (await res.json()) as OracleEntry;
}

/**
 * Register a bundled example as a real, runnable oracle, server-side.
 *
 * The file is never uploaded: the server copies it out of its own read-only
 * examples directory, so what runs is byte-for-byte the template the card
 * showed. ``config`` is what a Shape 2 example's ``build_oracle(cfg)`` receives
 * — omitted for Shape 1, which takes no configuration. Rejects with 503 when
 * oracle execution is disabled, 404 for an unknown filename and 400 when the
 * file will not load.
 */
export const loadOracleExample = (
  filename: string,
  config?: Record<string, unknown>,
  description?: string,
) =>
  request<OracleEntry>(
    `/api/oracles/examples/${encodeURIComponent(filename)}/load`,
    {
      method: "POST",
      body: JSON.stringify({
        ...(config === undefined ? {} : { config }),
        ...(description === undefined ? {} : { description }),
      }),
    },
  );

/**
 * What the server can work out about a Shape 2 example's config on its own.
 *
 * Mirrors ``ConfigSuggestion`` in app/oracle_autoconfig.py. The config an
 * example such as ``gocryptfs.py`` needs is a *sibling of the dump the user
 * already picked* on the dumps step, so the server derives it from
 * ``source_paths`` rather than asking the analyst to go find it: the bundled
 * template can only name a placeholder, and a placeholder is not an answer.
 *
 * Every field is advisory except ``blocked_reason``:
 *
 *  - ``config`` — values to prefill, keyed exactly as the template's keys.
 *    ``{}`` means nothing was derivable, which is a normal 200, not an error.
 *  - ``provenance`` — one sentence saying where the values came from, so a
 *    value that appeared by itself is never mysterious.
 *  - ``blocked_reason`` — the oracle cannot verify this run at all (a cipher
 *    mismatch, say). Arming anyway would sweep every candidate to ``False``
 *    and read as "the key is not in the dump", so the UI refuses to load.
 *  - ``reference_run`` / ``reference_dump`` — which run ``source_paths[0]``
 *    belongs to. Only that dump is ever verified by the sweep and every run
 *    has its own master key, so a config derived against another run yields
 *    silent zero hits; the UI compares these before arming.
 */
export interface ConfigSuggestion {
  config: Record<string, unknown>;
  provenance: string | null;
  blocked_reason: string | null;
  warnings: string[];
  reference_run: string | null;
  reference_dump: string | null;
}

/**
 * Ask the server to derive a bundled example's config from the picked dumps.
 *
 * Answers 200 with an empty ``config`` when nothing could be derived — an
 * example without an autofill rule, a dump with no run metadata beside it, a
 * vault directory that is not there any more — because "I could not work this
 * out" is an answer, not a failure. 404 is the same rule as ``.../load``: no
 * such bundled example.
 */
export const suggestExampleConfig = (filename: string, sourcePaths: string[]) =>
  request<ConfigSuggestion>(
    `/api/oracles/examples/${encodeURIComponent(filename)}/suggest-config`,
    { method: "POST", body: JSON.stringify({ source_paths: sourcePaths }) },
  );

/**
 * Confirm the displayed digest and validate the oracle configuration.
 *
 * The server checks the SHA-256 digest against the file and validates
 * the configuration before it marks the oracle armed. Supply `config`
 * to update the stored configuration as part of the request.
 */
export const armOracle = (
  oracleId: string,
  sha256: string,
  config?: Record<string, unknown>,
) =>
  request<OracleEntry>(
    `/api/oracles/${encodeURIComponent(oracleId)}/arm`,
    {
      method: "POST",
      body: JSON.stringify({
        sha256,
        ...(config === undefined ? {} : { config }),
      }),
    },
  );

/**
 * Dry-run the oracle against a list of sample bytes (base64-encoded).
 * The registry does NOT require the oracle to be armed first so the
 * user can smoke-test before committing.
 */
export const dryRunOracle = (oracleId: string, samplesB64: string[]) =>
  request<DryRunResult>(
    `/api/oracles/${encodeURIComponent(oracleId)}/dry-run`,
    { method: "POST", body: JSON.stringify({ samples_b64: samplesB64 }) },
  );

/**
 * Run an oracle test with samples selected by the server.
 *
 * The server reads negative samples from the first dump. When requested
 * and available, it runs a known-key control first. The verdict reports
 * whether the oracle distinguished that control from the negatives.
 */
export const smokeTestOracle = (oracleId: string, body: SmokeTestRequest) =>
  request<SmokeTestResult>(
    `/api/oracles/${encodeURIComponent(oracleId)}/smoke-test`,
    { method: "POST", body: JSON.stringify(body) },
  );

export const deleteOracle = (oracleId: string) =>
  request<{ oracle_id: string; deleted: boolean }>(
    `/api/oracles/${encodeURIComponent(oracleId)}`,
    { method: "DELETE" },
  );

/** Register a built-in format oracle (unarmed) from a sample path: `POST /api/oracles/formats/{kind}`. */
export const addFormatOracle = (kind: string, oracleSamplePath: string, description?: string) =>
  postJson<OracleEntry>(`/api/oracles/formats/${encodeURIComponent(kind)}`, {
    oracle_sample_path: oracleSamplePath || undefined,
    description: description || undefined,
  });

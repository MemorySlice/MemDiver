import type { ImageContributionIssue } from "./types";
/**
 * Run and inspect analysis pipelines over selected captures.
 *
 * Keep these request and response types consistent with the models in
 * `api/routers/pipeline.py` and the persisted task record.
 */

import { request, uploadFile } from "./client";
import { withSessionRegionFilter } from "@/stores/region-selection-store";
// ``StageDiagnostic`` is the ONE diagnostic shape every producer emits, so
// the paired-field result below reuses it rather than declaring a second.
import type { StageDiagnostic } from "./progress-events";
import type { HeapPolicy } from "./types";
import { HEAP_WIRE_METHODS } from "./heap-methods";

// ---- request models (must match api/routers/pipeline.py) ----

export interface ReduceParams {
  /**
   * What `search_reduce` does with the consensus heap roles. Optional and only
   * sent once chosen; absent/null = automatic (``user_data`` when the floor
   * resolves to 0 on a user-data-ready allocator, else ``"annotate"``).
   */
  heap_policy?: HeapPolicy;
  alignment?: number;
  block_size?: number;
  density_threshold?: number;
  /**
   * The variance floor. ``null``/absent = derived from the dump count N
   * (``engine.candidate_pipeline.default_floor_for_n``); a number = explicit.
   */
  min_variance?: number | null;
  /** ``rank`` (backend default): floor + score order; ``variance`` forces the floor to 0. */
  order?: CandidateOrderName;
  entropy_window?: number;
  entropy_threshold?: number;
  min_region?: number;
}

/** Mirrors ``CandidateOrderName`` in api/routers/pipeline.py. */
export type CandidateOrderName = "rank" | "offset" | "variance";

/**
 * Where the variance floor a reduction applied came from
 * (``FLOOR_SOURCES`` in engine/candidate_pipeline.py). Open ``string`` so a
 * newer backend value degrades to its raw name.
 */
export type FloorSource = "auto_n" | "explicit" | "classes" | "order" | string;

export interface BruteForceParams {
  key_sizes?: number[];
  stride?: number;
  jobs?: number;
  exhaustive?: boolean;
  top_k?: number;
}

export interface NSweepParams {
  n_values: number[];
  reduce_kwargs?: ReduceParams | null;
  key_sizes?: number[];
  stride?: number;
  exhaustive?: boolean;
}

export interface EmitParams {
  name?: string;
  description?: string | null;
  hit_index?: number;
  min_static_ratio?: number;
  variance_threshold?: number | null;
  /**
   * ``"auto"`` (the backend default), ``"anchor"`` or ``"proven"``. The run
   * form always sends it explicitly: an omitted value means ``auto``.
   */
  template?: EmitTemplate;
  /**
   * Scudo plugin test pass of a pcap run: one capture (or ``null``: untested) per
   * source dump. Unset: each dump's capture with the same stem.
   */
  test_pcaps?: (string | null)[] | null;
}

/** Mirrors ``EmitParams.template`` in api/routers/pipeline.py. */
export type EmitTemplate = "auto" | "anchor" | "proven";

/**
 * Mirrors the verdict constants in engine/auto_floor.py. Kept as a closed union
 * with an open ``string`` escape on the wire type so a newer backend verdict
 * degrades to its raw name instead of crashing the view.
 */
export type EscalationVerdictName =
  | "RECOVERED"
  | "FLOOR_WAS_TOO_HIGH"
  | "ABSENT"
  | "INCONCLUSIVE";

/** ``summary["escalation"]`` from the run's ``done`` event (``escalation_verdict``). */
export interface EscalationVerdict {
  verdict: EscalationVerdictName | string;
  key_hex?: string | null;
  offset?: number | null;
  phi_star?: number | null;
  phi0?: number | null;
  coverage?: number | null;
  hit_tier?: string | null;
  inconclusive_reason?: string | null;
  assumptions?: string[];
  /** Every distinct key the floor-free sweep verified (live summary only). */
  hits?: EscalationHit[];
  /**
   * Keys brute force had already verified, which the sweep skipped. When > 0
   * an ABSENT / INCONCLUSIVE verdict means "no ADDITIONAL key", not "no key".
   */
  known_keys?: number;
  /** The floor brute force actually used, the verdict's reference point. */
  brute_force_floor?: number | null;
  brute_force_floor_source?: FloorSource | null;
}

/** One row of ``summary["escalation"].hits``. */
export interface EscalationHit {
  offset: number;
  length: number;
  /** Live ``done`` summary only; the persisted task record never stores key bytes. */
  key_hex?: string;
  phi_star?: number | null;
  verdict?: string | null;
  hit_tier?: string | null;
  /** The same neighborhood slice brute force gives its own hits (live summary). */
  neighborhood_start?: number;
  neighborhood_variance?: number[];
}

/** ``hits.json`` ``oracle_health``: the pre-sweep self-test of the oracle. */
export interface OracleHealth {
  negatives_ok?: boolean;
  positive_ok?: boolean | null;
  deterministic?: boolean;
  healthy?: boolean;
  detail?: string | null;
}

/** ``summary["oracle_self_test"]``: present only when the oracle was refused. */
export interface OracleSelfTest {
  verdict?: string | null;
  inconclusive_reason?: string | null;
  code: string;
  message?: string;
  oracle_health?: OracleHealth;
}

/**
 * ``summary["run_verdict"]`` (app/pipeline/run_verdict.py): the run's single
 * verdict, on the live ``done`` event and the persisted task record.
 */
export interface RunVerdict {
  verdict: EscalationVerdictName | string | null;
  verdict_label?: string | null;
  verdict_source?: "brute_force" | "escalate" | string | null;
  verdict_reason?: string | null;
  exit_code?: number;
  /** The requested MINIMUM; ``keys_found`` may exceed it. */
  expected_keys?: number | null;
  /** Distinct key byte strings in the final hit set. */
  keys_found?: number;
  /** ``keys_found < expected_keys``; null/absent when ``expected_keys`` is unset. */
  keys_short?: boolean | null;
  /**
   * Key-count warnings (``pipeline.keys_short`` / ``pipeline.escalation_many_keys``),
   * then the consensus stage's ``alignment.private_memory_not_comparable`` diagnostic.
   */
  warnings?: RunVerdictWarning[];
}

/** One structured warning of ``summary["run_verdict"].warnings``. */
export interface RunVerdictWarning {
  code: "pipeline.keys_short" | "pipeline.escalation_many_keys" | string;
  message: string;
  keys_found?: number;
  expected_keys?: number;
  /** Distinct keys the escalation added (``pipeline.escalation_many_keys``). */
  escalated_keys?: number;
  limit?: number;
  /** Set on a consensus diagnostic carried as a run warning (``Diagnostic.to_dict``). */
  severity?: string;
  details?: Record<string, unknown>;
}

/** ``summary["heap_policy_effective"]``: the heap policy the reduction actually ran under. */
export type HeapPolicyEffective = HeapPolicy | string;

/**
 * ``summary["heap_policy_source"]`` (app/pipeline/heap_policy_auto.py): an
 * explicit choice, the automatic floor-0 ``user_data`` filter, or the default.
 */
export type HeapPolicySource = "explicit" | "auto_floor0" | "default" | string;

/**
 * ``summary["heap_fallback"]``: the re-test of the candidates the automatic
 * ``user_data`` filter removed, run when too few keys were found.
 */
export interface HeapFallback {
  eligible: boolean;
  ran: boolean;
  reason: "no_key" | "keys_short" | string | null;
  regions: number;
  bytes: number;
  candidates: number;
  budget: number | null;
  truncated: boolean;
  hits: number;
  keys_added: number;
  seconds: number;
}

/** The three heap-policy fields of a run summary (``HEAP_POLICY_FIELDS``). */
export interface HeapPolicyOutcome {
  heap_policy_effective?: HeapPolicyEffective | null;
  heap_policy_source?: HeapPolicySource | null;
  heap_fallback?: HeapFallback | null;
}

/** ``summary["emit"].refusal`` when ``template="proven"`` was refused. */
export interface EmitRefusal {
  code: string;
  message?: string;
}

/** ``summary["emit"].fallback``: an ``auto`` emit wrote the anchor plugin instead (app/pipeline/emit_proven.py). */
export interface EmitFallback {
  /** ``pipeline.emit.anchor_fallback``. */
  code: string;
  severity?: "info" | "warning" | string;
  /** The proven refusal's code (``pipeline.emit.proven_*``). */
  cause?: string | null;
  /** The synthesis' own refusal code, when ``cause`` is ``proven_synthesis_refused``. */
  cause_detail?: string | null;
  /** English sentence from the backend: the fallback for an unknown code. */
  message?: string;
}

/** How one dump's key for the proven plugin was proven (``app.pipeline.emit_peers``). */
export type EmitKeyProof = "brute_force" | "format_oracle" | "derived_state" | "none";

/** One entry of ``summary["emit"].keys`` (``DumpKey.to_live_dict``; key bytes live only). */
export interface EmitKeyRecord {
  index: number;
  dump_path: string;
  proof: EmitKeyProof | string;
  detail?: string | null;
  key_id?: string | null;
  /** This dump's key (live ``done`` summary only; the persisted task record drops it). */
  key_hex?: string | null;
  sample_path?: string | null;
  chain?: string | null;
  vas?: string[];
}

/** A coded emit warning (``code``, ``severity``, ``message``[, ``cause``]). */
export interface EmitWarning {
  code: string;
  severity?: string;
  message?: string;
  cause?: string | null;
}

/** One key of a Scudo plugin site (``ScudoSite.summary`` in architect/vol3_recipe_scudo.py). */
export interface ScudoPluginSiteKey {
  label: string;
  offset: number;
  length: number;
  /** The derived-state chains that prove it from memory (empty: candidates only). */
  chains: string[];
}

/** One block kind the Scudo plugin scans for (no key bytes). */
export interface ScudoPluginSite {
  signature: string;
  keys: ScudoPluginSiteKey[];
  proof_mappings?: string[];
  mask_static_bytes?: number | null;
}

/** Run-level counts of the Scudo plugin test (``emit_scudo.summarize``). */
export interface ScudoPluginTest {
  dumps: number;
  tested: number;
  candidates: number;
  both: number;
  pcap_only: number;
  memory_only: number;
  unverified: number;
  pcap_proven?: number;
  memory_recall?: number | null;
  held_out_recall?: number | null;
}

/** One dump's counts of the Scudo plugin test. */
export interface ScudoPluginTestDump {
  dump: string;
  role: "reference" | "held_out" | string;
  tested: boolean;
  /** The capture or oracle file the dump was checked with (``null``: untested). */
  oracle?: string | null;
  pairing?: string | null;
  candidates: number;
  both: number;
  pcap_only: number;
  memory_only: number;
  unverified: number;
}

/** ``summary["emit"]``: which template ran, its per-dump keys, any fallback / refusal / warnings. */
export interface EmitSummary {
  template?: string | null;
  template_requested?: string | null;
  plugin_path?: string | null;
  proven?: boolean;
  targets?: (string | null)[];
  proven_targets?: (string | null)[];
  refusal?: EmitRefusal | null;
  fallback?: EmitFallback | null;
  keys?: EmitKeyRecord[];
  warnings?: EmitWarning[];
  /** Scudo ``scudo_block`` plugin: the sites, the test totals and one row per dump. */
  sites?: ScudoPluginSite[];
  test?: ScudoPluginTest | null;
  test_dumps?: ScudoPluginTestDump[];
  vol_command?: string | null;
}

export interface ScudoParams {
  allocator: "scudo" | "auto";
}

/** Windows heap block reduction; ``auto`` detects segment heap vs NT heap per dump. */
export interface WindowsHeapParams {
  allocator: "auto" | "segment_heap" | "nt_heap";
}

/** Go heap slot reduction; ``auto`` detects the Go heap per dump, ``golang`` requires it. */
export interface GoHeapParams {
  allocator: "auto" | "golang";
}

/**
 * ``PipelineRunRequest.method``: ``auto`` (the server's default) lets the
 * server probe the dumps; any other value is an explicit choice.
 */
export type PipelineMethod = "auto" | "positional" | "windows_heap" | "go_heap" | "scudo";

/** The methods ``auto`` may resolve to (``app.pipeline_method.AUTO_METHODS``). */
export type AutoPipelineMethod = "positional" | "windows_heap" | "go_heap" | "scudo";

/** One dump's heap probe in ``POST /api/pipeline/method-suggestion``. */
export interface MethodSuggestionDump {
  path: string;
  format: string | null;
  os: string | null;
  allocator: string | null;
  heap_kinds?: string[];
  blocks?: number;
  error?: string | null;
  /** ``.msl`` only: the AEAD tag status (``TagStatus`` value); auto skips encrypted dumps. */
  tag_status?: string;
  /** ``.msl`` only: the dump carries a Go arena hint (no memory read). */
  go_arena?: boolean;
  /** ``.msl`` only: the dump names an ``[anon:scudo:primary*]`` mapping. */
  scudo_primary?: boolean;
  /** Reference only, when Scudo is in question: the detected allocator (``"scudo"`` lets auto pick it). */
  detected_allocator?: string;
}

/**
 * The method a run left on ``auto`` picks for the selected dumps, with a
 * backend-composed English reason.
 */
export interface MethodSuggestion {
  method: AutoPipelineMethod;
  /** English fallback for ``reason_code`` (absent on older servers). */
  reason: string;
  reason_code?: string | null;
  reason_params?: Record<string, unknown> | null;
  dumps: MethodSuggestionDump[];
}

export interface HuntExtractionEvidence {
  image: string;
  artifact?: string | null;
  pid?: number | null;
  excluded?: boolean;
  failed?: boolean;
  contribution_issue?: ImageContributionIssue | null;
  captured_bytes?: number | null;
  reused?: boolean | null;
}

export interface PipelineRunRequest {
  image_extraction?: HuntExtractionEvidence[];
  source_paths: string[];
  // Supply exactly one oracle source: an armed BYO oracle (oracle_id) or a
  // pcap/pcapng of the same TLS session (pcap_path), which routes the
  // brute-force stage through the first-party trusted pcap oracle.
  oracle_id?: string | null;
  /**
   * One oracle sample path (or ``null``) per source path, for a first-party
   * format oracle: a dump with its own sample has its key proven by that
   * oracle for the proven plugin, one without by its memory alone. Absent:
   * only the armed oracle's own sample (the first dump's).
   */
  oracle_samples?: (string | null)[] | null;
  pcap_path?: string | null;
  tls_client_random?: string | null;
  // Pcap-oracle work caps, both validated server-side as >= 1 (api/routers/
  // pipeline.py). Omit or send null to keep the backend defaults: 16 records
  // per direction, no total challenge cap. Both are silent truncations of
  // verification coverage, so send them only deliberately -- and read the arm
  // step's `caps` / `records_truncated` to see what a capture actually loses.
  pcap_max_records?: number | null;
  pcap_max_challenges?: number | null;
  reduce?: ReduceParams;
  brute_force?: BruteForceParams;
  nsweep?: NSweepParams | null;
  emit?: EmitParams | null;
  /**
   * Floor-free fall-through; ON by default server-side, so ``false`` must be
   * sent explicitly to turn it off. Produces ``summary["escalation"]``.
   */
  escalate?: boolean;
  /**
   * At least this many distinct keys are expected (>= 1). Fewer verified keys
   * trigger escalation, which then keeps every additional key it verifies.
   */
  expected_keys?: number | null;
  // The server refuses this together with `reduce` thresholds, `nsweep` or
  // `emit`, which all need a positional consensus.
  scudo?: ScudoParams;
  // Mutually exclusive with `scudo`, and refused together with the same stages.
  windows_heap?: WindowsHeapParams;
  // The Go heap slot method; mutually exclusive with the other two.
  go_heap?: GoHeapParams;
  /**
   * Unset or ``auto``: the server picks from the dumps -- unless the body
   * carries a positional-only option (``nsweep``, ``emit``, an explicit
   * ``escalate: true``, a region filter, any ``reduce`` field), which makes
   * it pick ``positional``. A params object above or a different explicit
   * method alongside it is refused (``pipeline.method_conflict``).
   */
  method?: PipelineMethod;
  /** Re-send past the server memory guard (see `@/api/memory-budget`). */
  force_memory?: boolean;
  /** Allow dumps from different experiment cohorts (else refused: `cohort.mixed`). */
  mixed_ok?: boolean;
  // Key material for encrypted ``.msl`` dumps. Each is omitted while empty;
  // one input is enough, the container header decides which one applies.
  // The server never echoes the passphrase (the task record redacts it).
  /** Server-side path of a 32-byte raw content-encryption key file. */
  key_file?: string;
  /** Passphrase for an Argon2id-derived key; sent verbatim (whitespace kept). */
  passphrase?: string;
  /** Server-side path of a recipient private key file (X25519 / ML-KEM / hybrid). */
  kem_key_file?: string;
}

/**
 * ``POST /api/pipeline/run``. The method fields are resolved before the job is
 * submitted (``app.pipeline_method``), so an ``auto`` run's stage list is known
 * from the start; absent on an older server.
 */
export interface PipelineRunResponse extends MethodOutcome {
  task_id: string;
  status: string;
  // null for a pcap-oracle run (no BYO oracle file to hash).
  oracle_sha256?: string | null;
}

// ---- pcap oracle upload + validation (api/routers/pcaps.py) ----

/** Result of uploading a pcap/pcapng to the server-managed pcap dir. */
export interface PcapUploadResult {
  pcap_path: string;
  filename: string;
  size: number;
}

/**
 * One TLS session dpkt could parse out of the capture. ``version`` is the
 * negotiated TLS version ("12" = 1.2, "13" = 1.3); the app-record counts hint
 * whether there is ciphertext worth decrypting on each side.
 */
export interface PcapSession {
  client_random: string;
  server_random: string;
  version: "12" | "13";
  cipher_suite: number;
  cipher_name: string;
  client_app_records: number;
  server_app_records: number;
  // True when the session carries at least one application_data record the
  // oracle can decrypt. Always emitted by the backend, so ``sessionHasAppRecords``
  // reads it directly.
  has_app_records: boolean;
  // Record accounting added by ``TlsPcapResource.describe_capture``: how many
  // application-data records the parser saw across both directions, and how
  // many of those the challenge stream actually COVERS -- after the per-
  // direction record cap, the TLS 1.2 ChangeCipherSpec gate, and whatever is
  // left of the total challenge budget. ``records_returned < app_records_seen``
  // means this session is only partially verified; ``records_returned: 0`` on a
  // session with records means it is not verified at all (look in
  // ``skipped_sessions`` for the reason). Optional so a caller holding a
  // ``describe_sessions`` dict (which carries neither) still type-checks.
  app_records_seen?: number;
  records_returned?: number;
  // Challenge accounting. A challenge is NOT a record: a TLS 1.3 record is
  // probed over a sequence-number window (up to 9 candidates), so one record
  // can contribute several challenges and this can far exceed
  // ``records_returned``. ``challenges_available`` is what the session would
  // contribute uncapped, ``challenges_returned`` what survives
  // ``caps.max_challenges`` -- which is spent ACROSS sessions in parse order,
  // so a later session can legitimately report 0 here.
  challenges_available?: number;
  challenges_returned?: number;
  // Which transport the session was read from: ``"tcp"`` (TLS records in a
  // reassembled TCP stream) or ``"quic"`` (TLS 1.3 inside a QUIC connection on
  // UDP; the app-record counts are then protected packets, one challenge each).
  // Added by ``describe_capture``; optional for the same reason as above.
  transport?: "tcp" | "quic";
  // The C2 byte-addressed view: which bytes of this handshake could be hunted
  // for in a memory dump, and where on the wire each came from. Present ONLY
  // when the request asked for it (``validatePcap(path, {includeFields: true})``
  // -> ``include_fields`` on the body); the arm request does not, so these are
  // optional exactly as ``app_records_seen`` above is -- a response that
  // predates the flag, or one that simply did not ask, still type-checks.
  fields?: PcapField[];
  field_notes?: PcapFieldNote[];
}

/**
 * Which handshake message a field's bytes were read out of. A CLOSED union
 * mirroring the ``SOURCE_*`` constants in
 * ``engine/resources/protocol_fields.py`` -- named there rather than inlined so
 * a consumer can switch on them instead of matching free text.
 */
export type PcapFieldSource =
  | "client_hello"
  | "server_hello"
  | "certificate"
  | "record_layer";

/**
 * A field's value shape, mirroring the ``TYPE_*`` vocabulary in
 * ``protocol_fields.py``. ``bytes`` and ``string`` are the byte-needle cases;
 * ``uint``/``uint[]`` are wire-encoding artifacts no TLS library stores in wire
 * form, so no dump search over them is meaningful. ``bytes[]`` is reserved --
 * nothing emits it today (certificates come out individually so each keeps its
 * own provenance) but it is part of the agreed vocabulary, so a consumer must
 * tolerate it.
 */
export type PcapFieldType = "bytes" | "uint" | "string" | "uint[]" | "bytes[]";

/**
 * Where on the wire a field's bytes sat. Carried so a hit at some dump offset
 * can be cross-checked against WHICH record of WHICH direction produced the
 * bytes it matched. ``null`` for a field with no wire position at all -- the
 * record-sequence lists, which TLS never transmits.
 */
export interface PcapFieldProvenance {
  direction: "client" | "server";
  /** Index into that direction's record list. */
  record_index: number;
  /** Byte offset in the reassembled direction stream. */
  stream_offset: number;
  /** Byte offset inside the record fragment. */
  record_offset: number;
}

/**
 * A protocol field with its bytes, decoded value, and provenance.
 *
 * The server marks byte or string fields of at least eight bytes as
 * searchable. Such a search can still return incidental matches.
 * Use the per-session flag before offering the field for search.
 *
 * The field identifier is unique within a session. Extension identifiers
 * distinguish the client and server hello with separate prefixes.
 */
export interface PcapField {
  field_id: string;
  label: string;
  type: PcapFieldType;
  /** The field's raw wire bytes as hex; empty for a field with no byte form. */
  value_hex: string;
  /** The decoded form when there is a more useful one than hex (the hostname
   * for ``sni``, the int for ``cipher_suite``, the list for ``cipher_suites``);
   * ``null`` when hex is all there is. */
  value: string | number | number[] | null;
  /** Bytes for a byte field, element count for a ``uint[]``. */
  length: number;
  source: PcapFieldSource;
  provenance: PcapFieldProvenance | null;
  searchable: boolean;
}

/**
 * Explain why an expected field is unavailable.
 *
 * For example, `tls13_certificates_encrypted` records that the
 * certificate is inside the encrypted handshake and this inspection
 * does not decode it. Display `detail` for unrecognized codes.
 */
export interface PcapFieldNote {
  code: string;
  detail: string;
}

/**
 * One entry of the top-level ``field_index``: the ids a capture offers, and
 * which sessions carry each. A CATALOGUE, deliberately without values -- a
 * capture's two sessions both have a ``client_random`` field with different
 * bytes, so an id-keyed map of values could only be wrong.
 *
 * ``searchable`` here means "in at least one of the listed sessions", because
 * the flag is derived from a length and two sessions can legitimately disagree.
 * The authoritative per-session flag is ``PcapField.searchable``.
 */
export interface PcapFieldIndexEntry {
  label: string;
  type: PcapFieldType;
  source: PcapFieldSource;
  searchable: boolean;
  /** Positions in ``PcapValidateResult.sessions`` that carry this id. */
  sessions: number[];
}

/**
 * Why the parser had to drop work, machine-readable. Mirrors the ``reason``
 * values ``TlsPcapResource._note_skipped`` emits; the list is closed on the
 * backend today, so a new reason is a deliberate contract change on both sides.
 *
 * Not every reason drops a whole session. ``no_change_cipher_spec`` KEEPS the
 * session and reports that one direction's application data is unreachable,
 * and ``client_random_mismatch`` reports a session that parsed fine but is not
 * the one the resource is pinned to -- so a row can appear in both ``sessions``
 * and ``skipped_sessions``, which is the point: it explains a
 * ``records_returned: 0`` that would otherwise read as an unexplained zero.
 * ``client_random_mismatch`` requires a pinned resource, which the arm producer
 * does not do, so expect it from a run rather than from this response.
 *
 * ``unsupported_quic_version`` comes from the QUIC half of the parser: an
 * association that speaks QUIC, but only in versions (drafts, grease) without
 * known packet protection. QUIC entries carry ``transport: "quic"``.
 *
 * ``no_cipher_suite`` and ``short_random`` are defensive guards the bundled
 * dpkt cannot actually produce (it always yields a 32-byte random and an int
 * suite code, and a short random surfaces as ``no_server_hello``). They stay
 * in the union so a different dpkt build cannot break the narrowing, but a UI
 * must not present them as expected outcomes.
 */
export type PcapSkipReason =
  | "no_client_hello"
  | "no_server_hello"
  | "no_cipher_suite"
  | "short_random"
  | "unsupported_cipher_suite"
  | "no_change_cipher_spec"
  | "client_random_mismatch"
  | "unsupported_quic_version";

/**
 * One piece of work the parser saw but could not use. ``flow`` is the
 * human-readable directional flow label ("ip:port -> ip:port"); the remaining
 * fields are reason-specific context (``cipher_suite`` for an out-of-table
 * suite, the two random lengths for a truncated handshake, ``direction`` plus
 * that direction's ``app_records_seen`` for a missing ChangeCipherSpec, and
 * the hex ``client_random`` of a session this run is not pinned to).
 */
export interface PcapSkippedSession {
  reason: PcapSkipReason;
  flow: string;
  cipher_suite?: number;
  client_random_len?: number;
  server_random_len?: number;
  /** ``no_change_cipher_spec`` only: which half of the session is unreachable. */
  direction?: "client" | "server";
  /** ``no_change_cipher_spec`` only: application-data records lost on that
   * direction. Per-direction, so it does NOT match the session-level
   * ``PcapSession.app_records_seen``, which sums both directions. */
  app_records_seen?: number;
  /** ``client_random_mismatch`` only: hex ``client_random`` of the session the
   * stream skipped, so the UI can say WHICH session was passed over. */
  client_random?: string;
}

/**
 * The caps in force for a capture (``describe_capture().caps``).
 *
 * Both are silent losses of verification coverage, which is why both are
 * reported rather than only the record one. ``max_challenges`` is ``null`` when
 * uncapped -- the KEY is always present, so "uncapped" can never be mistaken
 * for "unreported".
 */
export interface PcapCaps {
  /** Application-data records each DIRECTION of each session contributes. */
  max_records_per_direction: number;
  /** Total challenges the oracle keeps, spent across sessions in parse order;
   * ``null`` = uncapped. A value below 1 is rejected server-side. */
  max_challenges?: number | null;
}

/**
 * Server-side validation of an uploaded pcap: the sessions it contains.
 *
 * The accounting fields below say what the parse *dropped*, and exist so a
 * zero-confirmation run is never mistaken for full coverage: a session with a
 * cipher suite outside the parser's table used to vanish with only a log line.
 * They are optional purely for backward compatibility with a cached or older
 * response.
 *
 * ``POST /api/pcaps/validate`` returns the ``app.tools_pipeline.inspect_pcap``
 * dict verbatim, and that producer emits every key below. They stay optional so
 * a cached or older response still type-checks -- read them defensively, do not
 * treat an absent one as an error.
 */
export interface PcapValidateResult {
  pcap_path: string;
  session_count: number;
  sessions: PcapSession[];
  /** Work the parser dropped, each entry with a machine-readable reason. Not
   * all of it is a whole session -- see ``PcapSkipReason``. */
  skipped_sessions?: PcapSkippedSession[];
  /** Directional TCP flows the capture yielded -- the denominator for
   * ``session_count``: "1 session out of 40 flows" is not "1 out of 2". */
  flow_count?: number;
  caps?: PcapCaps;
  /** True when any session returns fewer records than it saw, WHATEVER the
   * cause: ``caps.max_records_per_direction``, a missing TLS 1.2
   * ChangeCipherSpec (which makes a direction undecryptable outright), or an
   * exhausted ``caps.max_challenges`` budget. It is not a statement about the
   * record cap alone. */
  records_truncated?: boolean;
  /** Challenges the whole capture would contribute uncapped. Reported because
   * it is not derivable from the record counts: a TLS 1.3 record is probed over
   * a sequence-number window, so the corpus average is ~3.9 challenges per
   * record -- a ``max_challenges`` of 50 therefore covers only ~13 records. */
  challenges_available?: number;
  /** Challenges that survive ``caps.max_challenges``. */
  challenges_returned?: number;
  /** ``challenges_returned < challenges_available`` -- some record got only
   * part of its sequence window, so a no-hit run is a statement about the
   * challenges tried, not about the capture. */
  challenges_truncated?: boolean;
  /** The C2 catalogue of field ids this capture offers, keyed by ``field_id``.
   * Present only when the request asked for fields. */
  field_index?: Record<string, PcapFieldIndexEntry>;
}

// ---- paired field search (POST /api/pcaps/locate-field) ----

/**
 * ONE explicit ``(dump, capture)`` pairing.
 *
 * Mirrors the backend's ``PCAP_PAIR_KEYS``: ``client_random`` is the only
 * optional key and picks a session when the capture holds several (there is no
 * default server-side -- the wrong session's field is a valid-looking needle
 * from another handshake).
 *
 * Explicit pairings are the alternative to letting each dump discover the
 * capture of the run it lives in; supply one form or the other, never both.
 */
export interface PcapPair {
  dump_path: string;
  pcap_path: string;
  client_random?: string;
}

/**
 * How a pair's capture was arrived at. A CLOSED union mirroring the
 * ``PAIRING_*`` constants in ``app/tools_pipeline.py`` -- ``"unpaired"`` is a
 * VALUE, not an absence: a dump with no capture is still a row, because
 * dropping it would shrink the denominator every ratio is computed over.
 */
export type PcapPairing = "explicit" | "discovered" | "unpaired";

/**
 * What HAPPENED to a pair. Three-valued for the same reason the per-dump
 * ``status`` in a ``locate-key`` census is, and it must be read BEFORE any
 * number on the row:
 *
 * * ``"searched"`` -- ``location`` is non-null and carries the census.
 * * ``"unpaired"`` -- no capture, so nothing was searched. NOT an absence.
 * * ``"field_unresolved"`` -- a capture was found but yields no usable field;
 *   ``detail`` says why. Also NOT an absence.
 */
export type PcapPairStatus = "searched" | "unpaired" | "field_unresolved";

/** One pair row. ``location`` is non-null iff ``status === "searched"``. */
export interface PcapPairRow {
  dump_path: string;
  dump_name: string;
  /** ``""`` when no capture was resolved for this dump. */
  pcap_path: string;
  pairing: PcapPairing;
  /** ``"supplied"`` for an explicit pair; otherwise the run walker's own
   * three-state verdict (``"present"`` / ``"absent"`` / ``"unreadable"``). */
  capture_status: string;
  field_id: string;
  /** The bytes actually searched for, hex. ``""`` means none was resolved --
   * never "the empty needle". Echoed (unlike a key census) because a handshake
   * field is public wire material and it is what makes the row reproducible. */
  needle_hex: string;
  status: PcapPairStatus;
  /** Why, whenever ``status`` is not ``"searched"``. */
  detail: string;
  /** The ``locate-key``-shaped census over this ONE dump, or ``null``. Typed
   * loosely because it is the key-location payload verbatim and no screen
   * consumes its interior yet; narrow it where one does. */
  location: Record<string, unknown> | null;
}

/** Per-status pair census. Every ratio must be read over these, not over
 * ``pairs.length``: unpaired and field-unresolved pairs were never searched. */
export interface PcapPairCounts {
  pairs_total: number;
  pairs_searched: number;
  pairs_unpaired: number;
  pairs_field_unresolved: number;
  pairs_present: number;
  pairs_absent: number;
  dumps_searched: number;
  dumps_unreadable: number;
  dumps_too_small: number;
  /** How many distinct captures were consulted, and how many distinct needles
   * they yielded -- together, whether this was a real pairing or one needle
   * wearing N hats. */
  captures_distinct: number;
  needles_distinct: number;
}

/**
 * Result of the paired field search. ``verdict`` uses the SAME three-valued
 * vocabulary a ``locate-key`` result does, so ``"not_searched"`` claims
 * nothing at all and must never render as an absence.
 */
export interface LocateFieldPairsResult {
  verdict: "found" | "absent" | "not_searched";
  mode: "explicit" | "discovery";
  field_id: string;
  view: string | null;
  caps: {
    pcap_max_records: number | null;
    pcap_max_challenges: number | null;
  };
  counts: PcapPairCounts;
  /**
   * Whether the pairs with hits agree on their first offset.
   * Read `common_offset` for the offset, if established.
   */
  offsets_agree: boolean;
  common_offset: number | null;
  pairs: PcapPairRow[];
  elapsed_s: number;
  diagnostics: StageDiagnostic[];
}

/** Request body for the paired field search: exactly one of the two forms. */
export interface LocateFieldPairsRequest {
  pairs?: PcapPair[] | null;
  dump_paths?: string[] | null;
  field_id?: string;
  view?: string | null;
  max_offsets?: number;
  pcap_max_records?: number | null;
  pcap_max_challenges?: number | null;
}

// ---- response models ----

/**
 * A single inferred structure field over a hit's neighborhood window.
 *
 * Produced server-side by ``PatternGenerator.infer_fields()`` (exposed via
 * ``POST /api/pipeline/infer-fields`` and the ``/refine`` response) so the
 * frontend consumes it instead of recomputing the segmentation client-side.
 * Shape matches the ``InferredField`` Pydantic contract byte-for-byte.
 */
export interface InferredField {
  offset: number;
  length: number;
  type: "static" | "key_material" | "dynamic";
  label: string;
  mean_variance: number;
}

export type TaskStatus =
  | "pending"
  | "running"
  | "succeeded"
  | "failed"
  | "cancelled";

export interface StageRecord {
  name: string;
  status: TaskStatus;
  pct: number;
  msg: string;
  started_at: number | null;
  ended_at: number | null;
}

export interface ArtifactSpec {
  name: string;
  relpath: string;
  media_type: string;
  size: number;
  sha256: string | null;
  registered_at: number;
}

export interface TaskRecord {
  task_id: string;
  kind: string;
  status: TaskStatus;
  params: Record<string, unknown>;
  stages: StageRecord[];
  artifacts: ArtifactSpec[];
  created_at: number;
  started_at: number | null;
  ended_at: number | null;
  error: string | null;
  /** Structured failure, e.g. `{code: "memory_budget_exceeded", estimate_bytes, budget_bytes, details}`. */
  error_info?: Record<string, unknown> | null;
  schema_version: number;
  /**
   * The persisted, non-secret run summary (no key bytes): the escalation
   * verdict and the emit refusal, so a reload can repaint them. Absent on a
   * run that had neither, and on every record written before the field existed.
   */
  run_summary?: RunSummary | null;
}

/** Where a run's reduction method came from (``app.pipeline_method``). */
export type MethodSource = "explicit" | "auto";

/** The method fields of a run summary (``METHOD_FIELDS``). */
export interface MethodOutcome {
  method_effective?: string | null;
  method_source?: MethodSource | string | null;
  /** English sentence composed by the backend: the fallback for an unknown code. */
  method_reason?: string | null;
  /** The reason, structured (``app.pipeline_method.REASON_CODES``); worded by the UI. */
  method_reason_code?: string | null;
  method_reason_params?: Record<string, unknown> | null;
}

/** ``TaskRecord.run_summary`` -- the slice of ``done.extra`` a reload keeps. */
export interface RunSummary extends HeapPolicyOutcome, MethodOutcome {
  escalation?: EscalationVerdict | null;
  /** Live ``done.extra`` only; never persisted to the task record. */
  run_verdict?: RunVerdict | null;
  /** Present (live and persisted) only when the oracle failed its self-test. */
  oracle_self_test?: OracleSelfTest | null;
  emit?: EmitSummary | null;
}

/** The heap-block methods: no plugin, N-sweep, region filter, reduce knobs or escalation. */
export const HEAP_PIPELINE_METHODS: readonly PipelineMethod[] = HEAP_WIRE_METHODS;

/** True when the body explicitly selects a heap-block method (params object or ``method``). */
export function isHeapMethodRequest(
  body: Pick<PipelineRunRequest, "scudo" | "windows_heap" | "go_heap" | "method">,
): boolean {
  return Boolean(body.scudo || body.windows_heap || body.go_heap ||
    (body.method && HEAP_PIPELINE_METHODS.includes(body.method)));
}

// ---- endpoints ----

export const runPipeline = (body: PipelineRunRequest) =>
  request<PipelineRunResponse>("/api/pipeline/run", {
    method: "POST",
    // Session region filter (wizard Regions step), unless the body sets one.
    // Never on an explicit heap-method run (Scudo, Windows heap, Go heap): its
    // offsets are in the dump's unfiltered view, so the server refuses a
    // filter rather than report offsets that do not match. On ``auto`` the
    // filter is the user's choice and makes the server pick ``positional``.
    body: JSON.stringify(isHeapMethodRequest(body) ? body : withSessionRegionFilter(body)),
  });

/** The run request's decryption inputs, which the method suggestion takes too. */
export type PipelineKeyMaterialFields = Pick<PipelineRunRequest, "key_file" | "passphrase" | "kem_key_file">;

/**
 * Ask the server which reduction method fits these dumps (heap probe of each).
 * ``keyMaterial`` decrypts an encrypted ``.msl`` cohort for the probe, so the
 * answer is the keyed run's method; its absent fields are not sent.
 */
export const suggestPipelineMethod = (
  dumpPaths: string[],
  signal?: AbortSignal,
  keyMaterial: PipelineKeyMaterialFields = {},
) =>
  request<MethodSuggestion>("/api/pipeline/method-suggestion", {
    method: "POST",
    body: JSON.stringify({ dump_paths: dumpPaths, ...keyMaterial }),
    signal,
  });

/**
 * Upload a pcap/pcapng. Multipart, so it delegates to the shared
 * ``uploadFile`` helper, which posts under the ``file`` form field and unwraps
 * FastAPI's ``{"detail": ...}`` error body into an ``ApiError`` so callers can
 * surface the capability-error message verbatim.
 */
export const uploadPcap = (file: File): Promise<PcapUploadResult> =>
  uploadFile<PcapUploadResult>("/api/pcaps/upload", file);

/**
 * Options for inspecting TLS sessions in a packet capture.
 *
 * The request helper reports an unreadable capture or an unavailable
 * parser as an `ApiError`.
 */
export interface ValidatePcapOptions {
  /**
   * Also ask for each session's byte-addressable protocol fields
   * (``PcapField``) plus the top-level ``field_index``. Costs a second
   * server-side read of the capture, so the arm request leaves it off and only
   * the field browser opts in. Omitted from the body entirely when false, so
   * the arm request stays byte-identical to what it has always sent.
   */
  includeFields?: boolean;
}

export const validatePcap = (pcapPath: string, options?: ValidatePcapOptions) =>
  request<PcapValidateResult>("/api/pcaps/validate", {
    method: "POST",
    body: JSON.stringify(
      options?.includeFields
        ? { pcap_path: pcapPath, include_fields: true }
        : { pcap_path: pcapPath },
    ),
  });

/**
 * Search N dumps for a handshake field, each dump taking the field from the
 * capture that belongs to IT.
 *
 * ``validatePcap`` above arms one capture; this is the multi-dump search built
 * on top. Supply exactly one of ``pairs`` (explicit) or ``dump_paths``
 * (discovery) -- the backend refuses both, with no precedence, and that
 * refusal arrives as an ``ApiError`` via the capability-error funnel.
 */
export const locateFieldPairs = (body: LocateFieldPairsRequest) =>
  request<LocateFieldPairsResult>("/api/pcaps/locate-field", {
    method: "POST",
    body: JSON.stringify(body),
  });

export const getPipelineRun = (taskId: string) =>
  request<TaskRecord>(
    `/api/pipeline/runs/${encodeURIComponent(taskId)}`,
  );

/** One dump of a run, as the emitted plugin's proof saw it. */
export interface EmittedPluginDump {
  index: number;
  path: string;
  name: string;
  proven: boolean | null;
  proven_hits: number | null;
  /** The plugin arguments its proof ran with on this dump (`--oracle-sample <path>` or none). */
  args: string[];
}

/** `GET /api/pipeline/runs/{id}/emitted-plugin`: the plugin the run's emit stage wrote. */
export interface EmittedPlugin {
  task_id: string;
  plugin_dir: string;
  plugin_file: string;
  /** The vol plugin name, `<module>.<Class>`. */
  plugin_name: string;
  proven: boolean | null;
  proven_hits: number | null;
  oracle_kind: string | null;
  self_test: { rows: number | null; proven: number | null; error: string | null } | null;
  dumps: EmittedPluginDump[];
}

export const getEmittedPlugin = (taskId: string) =>
  request<EmittedPlugin>(`/api/pipeline/runs/${encodeURIComponent(taskId)}/emitted-plugin`);

export const cancelPipelineRun = (taskId: string) =>
  request<{ task_id: string; cancelled: boolean; status?: string }>(
    `/api/pipeline/runs/${encodeURIComponent(taskId)}`,
    { method: "DELETE" },
  );

/**
 * Return the same-origin path for a registered artifact.
 *
 * Supply the artifact name from the task record. Encode the task ID
 * and artifact name as path components.
 */
export const artifactDownloadUrl = (taskId: string, name: string): string =>
  `/api/pipeline/runs/${encodeURIComponent(taskId)}/artifacts/${encodeURIComponent(name)}`;

/** The variance floor a finished run's search-reduce stage actually applied. */
export interface RunFloor {
  min_variance: number;
  min_variance_source: FloorSource | null;
}

/** A floor from a numeric value + optional source label, else ``null``. */
function toRunFloor(value: unknown, source: unknown): RunFloor | null {
  if (typeof value !== "number") return null;
  return { min_variance: value, min_variance_source: typeof source === "string" ? source : null };
}

/**
 * The applied floor the search-reduce ``stage_end`` carries
 * (``min_variance_effective`` / ``min_variance_source``); ``null`` for an
 * event without it (older runs, a replayed synthetic stage_end, Scudo).
 */
export function runFloorFromStageEnd(extra: Record<string, unknown> | null | undefined): RunFloor | null {
  return toRunFloor(extra?.min_variance_effective, extra?.min_variance_source);
}

/**
 * Read the applied floor from the run's ``candidates`` artifact
 * (``search_reduce/candidates.json`` ``thresholds``): the fallback when the
 * search-reduce ``stage_end`` floor (:func:`runFloorFromStageEnd`) is not at
 * hand (older runs, reloads). ``null`` when the artifact carries no numeric
 * floor (e.g. a Scudo run).
 */
export async function getRunFloor(taskId: string): Promise<RunFloor | null> {
  const doc = await request<{ thresholds?: Record<string, unknown> }>(
    artifactDownloadUrl(taskId, "candidates"),
  );
  return toRunFloor(doc?.thresholds?.min_variance, doc?.thresholds?.min_variance_source);
}

// --- Phase C: Refine workflow ---

export interface RefineResponse {
  num_dumps: number;
  static_count: number;
  dynamic_count: number;
  /** Variance threshold (PLUGIN_STATIC_THRESHOLD) used to classify bytes. */
  variance_threshold: number;
  hit_neighborhoods: Array<{
    offset: number;
    neighborhood_start: number;
    neighborhood_variance: number[];
    static_count: number;
    dynamic_count: number;
    /** Server-inferred field structure for this neighborhood window. */
    fields: InferredField[];
  }>;
}

/** Request body for ``POST /api/pipeline/infer-fields``. */
export interface InferFieldsRequest {
  neighborhood_variance: number[];
  neighborhood_start: number;
  offset: number;
  length: number;
  variance_threshold?: number | null;
}

/**
 * Segment a neighborhood variance array into contiguous static /
 * key_material / dynamic fields, server-side. Returns the inferred fields
 * plus the ``variance_threshold`` actually applied (so callers never hardcode
 * it). Replaces the former client-side ``inferNeighborhoodFields`` port.
 */
export async function inferFields(
  body: InferFieldsRequest,
): Promise<{ fields: InferredField[]; variance_threshold: number }> {
  return request<{ fields: InferredField[]; variance_threshold: number }>(
    "/api/pipeline/infer-fields",
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    },
  );
}

export async function refinePipeline(
  taskId: string,
  additionalPaths: string[],
): Promise<RefineResponse> {
  return request<RefineResponse>(
    `/api/pipeline/runs/${encodeURIComponent(taskId)}/refine`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ additional_paths: additionalPaths }),
    },
  );
}

export async function getNeighborhood(
  taskId: string,
  offset: number,
  length: number = 32,
): Promise<{ offset: number; neighborhood_start: number; num_dumps: number; variance: number[] }> {
  return request(
    `/api/pipeline/runs/${encodeURIComponent(taskId)}/neighborhood?offset=${offset}&length=${length}`,
  );
}

/**
 * Map a range from the aligned hunt reference back to its source view.
 * Addresses can exceed JavaScript's safe integer range, so retain the strings.
 */
export interface HuntReferenceLocation {
  capture_path: string;
  region: string;
  virtual_address: string;
  file_block_offset: number | null;
  view_path: string;
  view_offset: number;
  capture_id?: string;
  physical_address?: string | null;
}

/** Resolve an aligned byte range. Return null when the range has no source mapping. */
export async function getHuntReferenceLocation(taskId: string, offset: number, length: number, viewPath?: string | null) {
  const query = new URLSearchParams({ offset: String(offset), length: String(length) });
  if (viewPath) query.set("view_path", viewPath);
  const response = await request<{ location: HuntReferenceLocation | null }>(
    `/api/pipeline/runs/${encodeURIComponent(taskId)}/reference-location?${query}`,
  );
  return response.location;
}

/** Describe a signature window. Cells marked as masked omit their byte value. */
export interface HuntSignaturePreview {
  start: number;
  cells: { type: "anchor" | "wildcard" | "masked"; reference: string | null; variance: number | null }[];
  blocked: ("key_overlap" | "adjacent_secret" | "degenerate_anchor")[];
  anchors: number;
  threshold: number;
  num_dumps: number;
}

export const getHuntSignaturePreview = (taskId: string, offset: number, length: number, threshold: number, signal?: AbortSignal) =>
  request<HuntSignaturePreview>(
    `/api/pipeline/runs/${encodeURIComponent(taskId)}/signature-preview?offset=${offset}&length=${length}&threshold=${threshold}`,
    { signal },
  );

export interface HuntSignatureMatches {
  anchors: number;
  captures: { path: string; status: "match" | "mismatch" | "changed" | "unavailable"; matched: number }[];
}

/** Check signature anchors at the aligned location in each capture. */
export const matchHuntSignature = (taskId: string, offset: number, length: number, threshold: number) =>
  request<HuntSignatureMatches>(
    `/api/pipeline/runs/${encodeURIComponent(taskId)}/signature-preview?offset=${offset}&length=${length}&threshold=${threshold}&match_captures=true`,
  );

export interface CohortHuntRun {
  task_id: string;
  status: TaskStatus;
  created_at: number;
  capture_count: number;
}

/** List previous hunt runs for these source paths. */
export const listCohortHuntRuns = (paths: string[]) =>
  request<{ runs: CohortHuntRun[] }>("/api/pipeline/run-history", {
    method: "POST",
    body: JSON.stringify({ source_paths: paths }),
  });

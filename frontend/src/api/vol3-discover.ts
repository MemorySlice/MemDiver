/**
 * Start a Volatility discovery task and read its result metadata.
 *
 * `POST /api/vol3/discover` returns a task ID and status. The terminal
 * `done` event contains the discovery result. Rows identify each finding
 * by `key_id` and fingerprint.
 */

import { compact, getPageStates, postJson } from "./client";
import type { ImageJobTicket } from "./image";
import i18n from "@/i18n";
import { fetchChunkData } from "@/api/inspect";
import { useDumpStore } from "@/stores/dump-store";
import { byteToHex } from "@/utils/hex-codec";

/** The oracle spec that re-proves a key (`{kind, params[, sample_path]}`), put on the wire by the backend. */
export interface WireOracle {
  kind: string;
  params?: Record<string, unknown>;
  sample_path?: string;
}

/** One proven key of a member (`tools_discover._member_report` row, redacted). */
export interface DiscoverProvenRow {
  /** Rank of the differential region the key lies in; null for a keyscan key outside every region. */
  rank: number | null;
  offset: number | null;
  va: number;
  va_hex: string;
  length: number;
  /** The proving chain: `ds:<chain>` (derived-state), `pr:<protocol>` (residue), `ks:<alg>` (keyscan), or a format. */
  chain: string;
  /** The oracle format that proved it (`derived-state`, `packet-residue`, `keyscan`, ...). */
  kind: string;
  role: string;
  key_id: string;
  fingerprint: string;
  key_kind: string;
  low_entropy: boolean;
  sources: string[];
  /** Set on an AES schedule led by a shorter proven key at the same VA (that key's role). */
  schedule_of: string | null;
  /** The oracle spec that proved it; absent on older payloads, null for a chain the run does not hold. */
  oracle?: WireOracle | null;
  /** A low-entropy key: how many addresses its bytes were proven at (one row per chain + key). */
  copies?: number;
  /** Every region window that proved the row at its address (absent on keyscan rows / older payloads). */
  regions?: DiscoverProofSite[];
}

/** One candidate-region window that proved a row (`candidate_oracle._site`). */
export interface DiscoverProofSite {
  rank: number | null;
  offset: number | null;
  chain: string;
}

/** A coded discovery warning (`discover.propagation_skipped`, ...). */
export interface DiscoverWarning {
  code: string;
  severity?: string;
  /** English sentence from the backend: the fallback for an unknown code. */
  message?: string;
  details?: Record<string, unknown>;
}

export interface DiscoverMember {
  /** The member id of the differential: the process pid (image) or the dump index (dumps). */
  pid: number;
  /** The member's memory: its `.mdview` (image) or the dump path. */
  path: string;
  comm: string | null;
  process_pid: number | null;
  proven: DiscoverProvenRow[];
  keys: number;
  budget_exhausted?: boolean;
}

export interface DiscoverKeySlot {
  slot: string;
  rank: number;
  offset: number;
  length: number;
  key_kind: string;
  pids: number[];
  distinct_keys: number;
  agreed: boolean;
  low_entropy: boolean;
  chains: string[];
  /** Role label per kind (`enc_1`, ...) and the oracle of its first proof; absent on older payloads. */
  label?: string;
  oracle?: WireOracle | null;
}

export type DiscoverVerdict = "recovered" | "none_proven" | "inconclusive";

export interface DiscoverResult {
  differential: {
    mode: string;
    regime?: { regime: string; shape: string; explanation?: string };
    /** Pointer propagation as requested, and as the differential ran it (members that cannot propagate run without). */
    propagate?: boolean;
    propagate_effective?: boolean;
  } & Record<string, unknown>;
  /** Coded warnings (absent on older payloads). */
  warnings?: DiscoverWarning[];
  /** The proving chains, first proof first (`ds:aes`, `ks:chacha20-poly1305+packet-residue`); absent on older payloads. */
  proven_by?: string[];
  sources: string[];
  oracle: { source?: string; reason?: string; chains?: string[] } & Record<string, unknown>;
  members: DiscoverMember[];
  key_slots: DiscoverKeySlot[];
  verdict: DiscoverVerdict;
  verdict_reason: string;
  seconds: number;
  /** The plugin synthesis of a `synthesize` run (`tools_discover._SynthRun.done` / `_refusal`); null otherwise. */
  synthesis?: DiscoverSynthesis | null;
}

/** One learned key label of a synthesized plugin. */
export interface DiscoverSynthesisLabel {
  label: string;
  slot: string;
  oracle: WireOracle | null;
}

/** `synthesize_vol3_plugin`'s result as the discovery carries it (its `source` dropped). */
export interface DiscoverSynthesisResult {
  /** The plugin recipe: vol runs it as `<name>.<class_name>`. */
  recipe?: { name: string; class_name: string } & Record<string, unknown>;
  self_test?: Record<string, unknown> | null;
  proven?: boolean;
  /** Number of proven hits over every verdict. */
  proven_hits?: number;
  /** Every held-out verdict proved; null when no verdict was held out. */
  held_out_proven?: boolean | null;
  export_files?: string[];
  stored?: Record<string, unknown> | null;
  vol_command?: string;
  /** The folder holding the plugin: what `vol -p` (the "Run a plugin" plugin dirs) takes. */
  plugin_dir?: string;
}

/** A discovery's synthesis: `done` with the plugin, or `refused` with a coded reason. */
export interface DiscoverSynthesis {
  status: "done" | "refused";
  /** The held-out member id (the dump index over N dumps). */
  held_out?: number;
  plugin_path?: string;
  learners?: number[];
  left_out?: string[];
  labels?: DiscoverSynthesisLabel[];
  result?: DiscoverSynthesisResult;
  pairing?: string;
  code?: string;
  reason?: string;
}

/** Body of `POST /api/vol3/discover` (the subset the UI sends; the rest keep server defaults). */
export interface DiscoverArgs {
  image_path?: string;
  isf?: string;
  pids?: number[];
  comm?: string;
  dump_paths?: string[];
  case_dir?: string;
  top?: number;
  budget_s?: number;
  /** Prove keys by packet residue (`--residue`). */
  residue?: boolean;
  /** The oracle kind (`packet-residue`, ...); unset picks one automatically. */
  oracle_kind?: string;
  oracle_params?: Record<string, unknown>;
  /** Key lengths to prove (`--length`). */
  lengths?: number[];
  /** Synthesize a vol3 plugin from the proven keys (`--synthesize <synth_name>`). */
  synthesize?: boolean;
  synth_name?: string;
  /** The member held out to verify the plugin on (the dump index over N dumps). */
  hold_out?: number;
  /** Synthesis options the server accepts remotely; `case_dir` stores the plugin in that case. */
  synth_options?: { case_dir?: string; symbol_dirs?: string[] };
}

/** The "Verify with oracle" options as the form holds them (blank = server default). */
export interface DiscoverOptions {
  residue: boolean;
  /** `""` = automatic. */
  oracleKind: string;
  protocol: string;
  length: string;
  top: string;
  synthesize: boolean;
  synthName: string;
  /** Dump index as a string; `""` = the server's default (the last dump). */
  holdOut: string;
}

export const DEFAULT_DISCOVER_OPTIONS: DiscoverOptions = {
  residue: false, oracleKind: "", protocol: "", length: "", top: "",
  synthesize: false, synthName: "", holdOut: "",
};

/** A positive integer typed into a form field, else undefined (blank keeps the default). */
function positiveInt(text: string): number | undefined {
  const n = Number(text.trim());
  return text.trim() !== "" && Number.isInteger(n) && n > 0 ? n : undefined;
}

function oracleArgsOf(o: DiscoverOptions): Partial<DiscoverArgs> {
  if (!o.oracleKind) return {};
  const protocol = o.oracleKind === "packet-residue" ? o.protocol.trim() : "";
  return { oracle_kind: o.oracleKind, ...(protocol ? { oracle_params: { protocol } } : {}) };
}

function synthesisArgsOf(o: DiscoverOptions): Partial<DiscoverArgs> {
  if (!o.synthesize) return {};
  const name = o.synthName.trim();
  const holdOut = o.holdOut === "" ? undefined : Number(o.holdOut);
  return { synthesize: true, ...(name ? { synth_name: name } : {}),
    ...(holdOut !== undefined && Number.isInteger(holdOut) ? { hold_out: holdOut } : {}) };
}

/** The backend's plugin-name rule (`NAME_PATTERN`, analysis/plugin_store.py; the synthesizer enforces it). */
export const SYNTH_NAME_PATTERN = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/;

/** A typed synthesis name the backend would refuse after the whole discovery (blank keeps its default). */
export const badSynthName = (o: DiscoverOptions): boolean =>
  o.synthesize && o.synthName.trim() !== "" && !SYNTH_NAME_PATTERN.test(o.synthName.trim());

/** The discover body for *dumpPaths*: only the options the user set, the rest server defaults. */
export function discoverArgsOf(dumpPaths: readonly string[], o: DiscoverOptions): DiscoverArgs {
  const length = positiveInt(o.length);
  const top = positiveInt(o.top);
  return {
    dump_paths: [...dumpPaths],
    ...(o.residue ? { residue: true } : {}),
    ...oracleArgsOf(o),
    ...(length !== undefined ? { lengths: [length] } : {}),
    ...(top !== undefined ? { top } : {}),
    ...synthesisArgsOf(o),
  };
}

export const startDiscoverJob = (args: DiscoverArgs): Promise<ImageJobTicket> =>
  postJson<ImageJobTicket>("/api/vol3/discover", compact(args));

/** Lowercase hex of the first 16 digits of SHA-256(bytes): the backend's `key_id`. */
export async function keyIdOf(bytes: Uint8Array): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes as BufferSource));
  return Array.from(digest.slice(0, 8), byteToHex).join("");
}

/**
 * Lowest VA of a dump's page-state map: offset 0 of its `va` view (the hex store's rule,
 * `fetchPageStates`), read with the dump's own credentials.
 */
export async function vaSpanStartOf(dumpPath: string): Promise<number> {
  const states = await getPageStates(dumpPath, useDumpStore.getState().getKeyMaterialByPath(dumpPath));
  let start = Infinity;
  for (const region of states.regions) start = Math.min(start, region.base_addr);
  if (!Number.isFinite(start)) throw new Error(i18n.t("image:siblings.discover.noMappedRegions"));
  return start;
}

/** Resolves a dump's VA span start (inject a memoized one to read several keys of one dump). */
export type SpanStartOf = (dumpPath: string) => Promise<number>;

/** The bytes of `[va, va+length)` in a dump's own address space (hex store's credentialed fetch). */
async function readVaBytes(dumpPath: string, va: number, length: number, spanStartOf: SpanStartOf): Promise<Uint8Array> {
  return fetchChunkData(dumpPath, va - (await spanStartOf(dumpPath)), length, "va");
}

/**
 * A proven key's bytes as hex, read from its member's memory and checked against the
 * row's `key_id`. `null` when the read fails or the bytes are not that key: a secret is
 * never handed on unverified. The hex is never logged.
 */
export async function readKeyBytesAtVa(
  dumpPath: string, row: Pick<DiscoverProvenRow, "va" | "length" | "key_id">,
  spanStartOf: SpanStartOf = vaSpanStartOf,
): Promise<string | null> {
  try {
    const bytes = await readVaBytes(dumpPath, row.va, row.length, spanStartOf);
    if (bytes.length !== row.length || (await keyIdOf(bytes)) !== row.key_id) return null;
    return Array.from(bytes, byteToHex).join("");
  } catch {
    return null;
  }
}

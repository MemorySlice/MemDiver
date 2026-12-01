/**
 * Pure view model of a blind key discovery (`POST /api/vol3/discover`) for the sibling
 * candidate table: the proven keys grouped into slots (the same key position in several
 * members), the slots of each differential rank, and the synthesize oracle of a slot.
 * No key bytes ever pass through here (the discovery result has none).
 */

import type { SiblingDiffResult } from "@/api/image-siblings";
import type {
  DiscoverMember, DiscoverProvenRow, DiscoverResult, WireOracle,
} from "@/api/vol3-discover";

/** One member's copy of a proven key: where it lies and what identifies its bytes. */
export interface ProvenSlotMember {
  pid: number;
  viewPath: string;
  va: number;
  vaHex: string;
  length: number;
  keyId: string;
  /** Addresses the key was proven at in this member (a low-entropy key's `copies`; else 1). */
  copies: number;
}

/** A proven key position: one region rank + offset + length + kind, held by >= 1 member. */
export interface ProvenSlot {
  /** Stable id: the backend's slot (`enc@r32+0/32`), or `key:<key_id>` outside every region. */
  id: string;
  rank: number | null;
  length: number;
  keyKind: string;
  /** Proving chains (`ds:aes`, `pr:ssh`, `ks:aes`, ...), sorted. */
  chains: string[];
  /** The oracle format of the first proof (`derived-state`, `packet-residue`, ...). */
  kind: string;
  lowEntropy: boolean;
  members: ProvenSlotMember[];
  /** Role label per kind (`enc_1`, `mac_1`, ...): the wire's (the synthesis' own), else numbered here. */
  label: string;
  /** The oracle spec the wire carries for this key (slot's, else its first row's); null on older payloads. */
  oracle: WireOracle | null;
  /** The label of an earlier slot holding the very same keys (same key_id in every member). */
  sameKeyAs: string | null;
}

/** A member's distinct proven keys: an AES schedule led by a proven key is that key. */
const keysOf = (m: DiscoverMember): DiscoverProvenRow[] => m.proven.filter((r) => r.schedule_of === null);

const slotIdOf = (r: DiscoverProvenRow): string => (r.rank === null || r.offset === null
  ? `key:${r.key_id}`
  : `${r.key_kind}@r${r.rank}+${r.offset}/${r.length}`);

/** Every proven key of the discovery as slots, in rank order (keys outside a region last). */
export function provenSlots(result: DiscoverResult): ProvenSlot[] {
  const wireSlots = new Map((result.key_slots ?? []).map((k) => [k.slot, k]));
  const slots = new Map<string, ProvenSlot>();
  for (const member of result.members) {
    for (const row of keysOf(member)) {
      const id = slotIdOf(row);
      const slot = slots.get(id) ?? {
        id, rank: row.rank, length: row.length, keyKind: row.key_kind, chains: [], kind: row.kind,
        lowEntropy: false, members: [], label: wireSlots.get(id)?.label ?? "",
        oracle: wireSlots.get(id)?.oracle ?? row.oracle ?? null, sameKeyAs: null,
      };
      if (!slot.chains.includes(row.chain)) slot.chains = [...slot.chains, row.chain].sort();
      slot.lowEntropy ||= row.low_entropy;
      if (!slot.members.some((m) => m.pid === member.pid)) {
        slot.members.push({ pid: member.pid, viewPath: member.path, va: row.va, vaHex: row.va_hex,
          length: row.length, keyId: row.key_id, copies: row.copies ?? 1 });
      }
      slots.set(id, slot);
    }
  }
  const order = (s: ProvenSlot) => (s.rank === null ? Number.MAX_SAFE_INTEGER : s.rank);
  const sorted = [...slots.values()].sort((a, b) => order(a) - order(b) || a.id.localeCompare(b.id));
  labelSlots(sorted);
  return sorted;
}

/** The key identity of a slot: its members' key_ids, in pid order. */
const keySetOf = (slot: ProvenSlot): string =>
  [...slot.members].sort((a, b) => a.pid - b.pid).map((m) => `${m.pid}:${m.keyId}`).join(",");

/**
 * Number the slots the wire did not label (older payloads) per kind in order, and mark a
 * slot whose keys repeat an earlier slot's.
 */
function labelSlots(sorted: ProvenSlot[]): void {
  const counters = new Map<string, number>();
  const seen = new Map<string, string>();
  for (const slot of sorted) {
    if (slot.label === "") {
      const n = (counters.get(slot.keyKind) ?? 0) + 1;
      counters.set(slot.keyKind, n);
      slot.label = `${slot.keyKind}_${n}`;
    }
    const keys = keySetOf(slot);
    slot.sameKeyAs = seen.get(keys) ?? null;
    if (!seen.has(keys)) seen.set(keys, slot.label);
  }
}

/** The short key fingerprint of a slot as one member holds it (`key_id` prefix; never key bytes). */
export const shortKeyIdOf = (slot: ProvenSlot, pid: number): string | null => {
  const at = slot.members.find((m) => m.pid === pid) ?? slot.members[0];
  return at ? at.keyId.slice(0, 8) : null;
};

/** How many addresses a slot's key was proven at in one member (its first member's when absent). */
export const copiesOf = (slot: ProvenSlot, pid: number): number =>
  (slot.members.find((m) => m.pid === pid) ?? slot.members[0])?.copies ?? 1;

/** Pointer propagation as the discovery ran it, or `null` when the payload does not say. */
export function propagationOf(result: Pick<DiscoverResult, "differential">): { requested: boolean | null; effective: boolean } | null {
  const { propagate, propagate_effective: effective } = result.differential;
  if (typeof effective !== "boolean") return null;
  return { requested: typeof propagate === "boolean" ? propagate : null, effective };
}

/** The slots of each differential rank (a region may hold several keys). */
export function slotsByRank(slots: readonly ProvenSlot[]): Map<number, ProvenSlot[]> {
  const byRank = new Map<number, ProvenSlot[]>();
  for (const slot of slots) {
    if (slot.rank === null) continue;
    byRank.set(slot.rank, [...(byRank.get(slot.rank) ?? []), slot]);
  }
  return byRank;
}

/** Proving chains of several slots, de-duplicated, in order. */
export const chainsOf = (slots: readonly ProvenSlot[]): string[] =>
  [...new Set(slots.flatMap((s) => s.chains))].sort();

/** The synthesize oracle (`oracle_kind` + its parameter) that re-proves a slot's key. */
export interface SlotOracle {
  kind: string;
  chain?: string;
  protocol?: string;
}

/** Fallback for payloads without a wire oracle: keyscan algorithm -> its oracle (`_KEYSCAN_ORACLE`). */
const KEYSCAN_ORACLES: Record<string, SlotOracle> = {
  aes: { kind: "derived-state", chain: "aes" },
  chacha20: { kind: "derived-state", chain: "chacha20-keystream" },
  "chacha20-poly1305": { kind: "packet-residue", protocol: "ssh" },
};

/** A wire oracle spec (`{kind, params}`) as the dialog's oracle parameters. */
const fromWireOracle = ({ kind, params }: WireOracle): SlotOracle => {
  const { chain, protocol } = params ?? {};
  return {
    kind, ...(typeof chain === "string" ? { chain } : {}), ...(typeof protocol === "string" ? { protocol } : {}),
  };
};

/**
 * The oracle of a slot: the wire's spec when present, else derived from the first chain
 * (`ds:x` -> derived-state x, `pr:p` -> packet-residue p, `ks:a` -> the keyscan table).
 */
export function oracleOfSlot(slot: Pick<ProvenSlot, "chains" | "kind"> & { oracle?: WireOracle | null }): SlotOracle {
  if (slot.oracle) return fromWireOracle(slot.oracle);
  const chain = slot.chains[0] ?? "";
  const sep = chain.indexOf(":");
  const prefix = sep < 0 ? "" : chain.slice(0, sep);
  const rest = chain.slice(sep + 1);
  if (prefix === "ds") return { kind: "derived-state", chain: rest };
  if (prefix === "pr") return { kind: "packet-residue", protocol: rest };
  if (prefix === "ks" && KEYSCAN_ORACLES[rest]) return { ...KEYSCAN_ORACLES[rest] };
  return { kind: slot.kind };
}

/** A default plugin name for a slot: `memdiver_enc_r32`. */
export const slotPluginName = (slot: Pick<ProvenSlot, "keyKind" | "rank">): string =>
  `memdiver_${slot.keyKind.replace(/[^A-Za-z0-9_]/g, "_")}${slot.rank === null ? "" : `_r${slot.rank}`}`;

/** Exportable: proven (not low-entropy) in at least one member with a view to read it from. */
export const canExportSlot = (slot: ProvenSlot): boolean =>
  !slot.lowEntropy && slot.members.length > 0 && slot.members.every((m) => m.viewPath !== "");

/**
 * A discovery seen as a differential result with no ranked rows, so the candidate table
 * can show its proven keys before (or without) "Run sibling differential".
 */
export function discoveryAsDiffResult(result: DiscoverResult): SiblingDiffResult {
  const regime = result.differential.regime;
  return {
    image: "",
    members: result.members.map((m) => ({
      pid: m.pid, comm: m.comm ?? String(m.pid), role: "", view_path: m.path,
    })),
    regime: {
      regime: regime?.regime ?? result.differential.mode, reason: "",
      explanation: regime?.explanation ?? "", shape: regime?.shape ?? "",
    },
    num_candidates: 0,
    candidates: [],
  };
}

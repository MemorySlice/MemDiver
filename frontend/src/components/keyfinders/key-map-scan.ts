import type { KeyFindersResult, KeyHitRow } from "@/api/keyfinders";
import { wireIntToBigInt, type WireInt } from "@/api/lossless-json";
import type { VerificationContext } from "@/stores/verification-store";
import { keySpanOf } from "./keyfinder-hits";

export interface KeyMapScan {
  path: string;
  view: string;
  limited: boolean;
  hits: KeyMapHit[];
}

export interface KeyMapHit {
  finder: string;
  /** Physical address or process VA, depending on the source descriptor. */
  address: string | null;
  length: number;
  keyOffset: WireInt;
  keyLength: number;
}

function toMapHit(row: KeyHitRow): KeyMapHit {
  const address = wireIntToBigInt(row.space === "physical" ? row.addr : row.va);
  const key = keySpanOf(row);
  return {
    finder: row.finder,
    address: address !== null && address >= 0n ? address.toString(16) : null,
    length: row.length,
    keyOffset: key.addr,
    keyLength: key.length,
  };
}

/** Keep detector identity and coordinates only. The result's candidate data stays in Key Hunt. */
export function toKeyMapScan(result: KeyFindersResult): KeyMapScan | null {
  if (!/\.mdview$/i.test(result.dump_path)) return null;
  return {
    path: result.dump_path,
    view: result.view,
    limited: result.truncated || !result.complete,
    hits: result.rows.map(toMapHit),
  };
}

/** Only attach an oracle outcome to the same source view and exact tested span. */
export function keyMapVerification(scan: KeyMapScan, hit: KeyMapHit, context: VerificationContext | null,
  verified: boolean | null | undefined): boolean | null | undefined {
  const offset = wireIntToBigInt(hit.keyOffset);
  if (!context || context.path !== scan.path || context.view !== scan.view
    || offset === null || !Number.isSafeInteger(context.offset)
    || offset !== BigInt(context.offset) || context.length !== hit.keyLength) return undefined;
  return verified;
}

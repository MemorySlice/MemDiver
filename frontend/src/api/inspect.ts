/**
 * The one client for `GET /api/inspect/hex-raw`.
 *
 * Every raw byte read in the app goes through here, so every read carries the
 * dump's own credentials: the passphrase / key_hex / kem_key_hex the analyst
 * typed for an encrypted `.msl`. A read that forgot them would come back as an
 * "encrypted dump" error for a dump the user already unlocked.
 */
import i18n from "@/i18n";
import { decodeBase64 } from "@/utils/hex-codec";
import { useDumpStore } from "@/stores/dump-store";

/** The byte stream a read addresses: the container, the VAS projection or the VA span. */
export type HexRawView = "raw" | "vas" | "va";

export interface HexRawPage {
  bytes: Uint8Array;
  fileSize: number;
}

/** The query for one read, credentials included. `view` is omitted when the caller has none. */
export function hexRawQuery(
  dumpPath: string,
  offset: number,
  length: number,
  view?: HexRawView,
): URLSearchParams {
  const qs = new URLSearchParams({
    dump_path: dumpPath,
    offset: String(offset),
    length: String(length),
  });
  if (view) qs.set("view", view);
  const key = useDumpStore.getState().getKeyMaterialByPath(dumpPath);
  if (key?.passphrase) qs.set("passphrase", key.passphrase);
  if (key?.key_hex) qs.set("key_hex", key.key_hex);
  if (key?.kem_key_hex) qs.set("kem_key_hex", key.kem_key_hex);
  return qs;
}

/** The raw HTTP response of one read, for callers that decide for themselves what a failure means. */
export function fetchHexRawResponse(
  dumpPath: string,
  offset: number,
  length: number,
  view?: HexRawView,
): Promise<Response> {
  return fetch(`/api/inspect/hex-raw?${hexRawQuery(dumpPath, offset, length, view).toString()}`);
}

/**
 * One read's JSON body, whatever the status (the view-size probes read
 * `file_size` / `distinct_views` off it and treat a failure as "unknown").
 */
export async function fetchHexRawJson<T = Record<string, unknown>>(
  dumpPath: string,
  offset: number,
  length: number,
  view?: HexRawView,
): Promise<T> {
  const res = await fetchHexRawResponse(dumpPath, offset, length, view);
  return (await res.json()) as T;
}

/** One page of bytes plus the stream's size; an unreadable page is empty rather than an error. */
export async function fetchHexRawPage(
  dumpPath: string,
  offset: number,
  length: number,
  view?: HexRawView,
): Promise<HexRawPage> {
  const res = await fetchHexRawResponse(dumpPath, offset, length, view);
  if (!res.ok) return { bytes: new Uint8Array(0), fileSize: 0 };
  const json = await res.json();
  return {
    bytes: decodeBase64(json.bytes ?? json.data ?? ""),
    fileSize: json.file_size ?? 0,
  };
}

/** The bytes of one read; a failed request or an `error` body throws. */
export async function fetchChunkData(
  dumpPath: string,
  offset: number,
  length: number,
  view: HexRawView,
): Promise<Uint8Array> {
  const res = await fetchHexRawResponse(dumpPath, offset, length, view);
  if (!res.ok) {
    throw new Error(i18n.t("hex:fetchErrors.hex", { status: res.status }));
  }
  const json = await res.json();
  if (json.error) {
    throw new Error(json.error);
  }
  return decodeBase64(json.bytes);
}

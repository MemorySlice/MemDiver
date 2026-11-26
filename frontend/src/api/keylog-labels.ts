/**
 * TLS secret labels for the NSS key log composer.
 *
 * Each TLS line contains `<LABEL> <client_random> <secret>`.
 * The backend exporter also accepts SSH2 and AES secret types.
 */
export const NSS_KEYLOG_LABELS = [
  "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
  "SERVER_HANDSHAKE_TRAFFIC_SECRET",
  "CLIENT_TRAFFIC_SECRET_0",
  "SERVER_TRAFFIC_SECRET_0",
  "EXPORTER_SECRET",
  "CLIENT_RANDOM",
] as const;

export type NssKeylogLabel = (typeof NSS_KEYLOG_LABELS)[number];

/**
 * The TLS ClientHello random is 32 bytes → 64 hex characters. Every canonical
 * label above keys its secret by this full client random, so Wireshark can
 * only match a key-log line whose client_random is exactly this length.
 */
export const CLIENT_RANDOM_HEX_LEN = 64;

/** Default label used when seeding an entry from a verified recovered key. */
export const DEFAULT_SECRET_TYPE: NssKeylogLabel = "CLIENT_TRAFFIC_SECRET_0";

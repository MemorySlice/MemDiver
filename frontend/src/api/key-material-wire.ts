import type { KeyMaterial } from "./types";

/**
 * Format the supplied key material for a POST body or multipart form.
 * Keep passphrase whitespace, trim the hex fields and omit empty values.
 */
export function keyMaterialWire(km?: KeyMaterial): Record<string, string> {
  return {
    ...(km?.passphrase ? { passphrase: km.passphrase } : {}),
    ...(km?.key_hex?.trim() ? { key_hex: km.key_hex.trim() } : {}),
    ...(km?.kem_key_hex?.trim() ? { kem_key_hex: km.kem_key_hex.trim() } : {}),
  };
}

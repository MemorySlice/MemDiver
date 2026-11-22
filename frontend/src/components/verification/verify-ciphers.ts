/**
 * The ciphers the Verify Key panel offers: the frontend mirror of the backend
 * verifier registry (`engine/verification.py` VERIFIER_REGISTRY), in registry
 * order. tests/test_frontend_cipher_parity.py fails when the two drift.
 * The values are the backend's cipher names and double as the option labels
 * (technical identifiers, not translatable text).
 */
export const VERIFY_CIPHERS = [
  "AES-128-CBC",
  "AES-256-CBC",
  "AES-128-GCM",
  "AES-256-GCM",
  "AES-128-CCM-8",
  "AES-256-CCM-8",
  "CHACHA20-POLY1305",
] as const;

export type VerifyCipher = (typeof VERIFY_CIPHERS)[number];

#!/usr/bin/env python3
"""Generate the deterministic ciphertext fixture for the browser verify-key test.

Locate the known 32-byte fixture key in the dense VAS view of
``synthetic_msl/sample.msl``. Read it back to check the coordinate,
then use the fixed nonce and plaintext to generate an AES-256-GCM
ciphertext and tag. Store the zero-based offset and verification
inputs in ``verify-fixture.json``.
"""

from __future__ import annotations

import json
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from memdiver.app.composition import open_dump

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[3]  # .../tests/e2e/fixtures/verify_key -> repo root
SAMPLE_MSL = REPO_ROOT / "tests" / "e2e" / "fixtures" / "synthetic_msl" / "sample.msl"

OUT = HERE / "verify-fixture.json"

KEY = bytes([0xAA]) * 32
NONCE = bytes(range(12))
PLAINTEXT = bytes(range(32))
_TAG_LEN = 16


def _locate_key_offset() -> int:
    """Return the vas offset of KEY in sample.msl; assert it round-trips."""
    with open_dump(SAMPLE_MSL) as src:
        offsets = src.find_all(KEY)  # view="vas"
        if not offsets:
            raise AssertionError(f"{KEY.hex()} not found in {SAMPLE_MSL}")
        offset = offsets[0]
        if src.read_range(offset, len(KEY)) != KEY:
            raise AssertionError("read_range(offset, 32) did not return the key")
    return offset


def main() -> None:
    if not SAMPLE_MSL.is_file():
        raise SystemExit(
            f"missing {SAMPLE_MSL}; run synthetic_msl/generate.py first"
        )

    offset = _locate_key_offset()

    ct_tag = AESGCM(KEY).encrypt(NONCE, PLAINTEXT, None)
    ciphertext, tag = ct_tag[:-_TAG_LEN], ct_tag[-_TAG_LEN:]

    # Sanity: the key really does authenticate/decrypt this ciphertext.
    if AESGCM(KEY).decrypt(NONCE, ciphertext + tag, None) != PLAINTEXT:
        raise AssertionError("AES-256-GCM round-trip failed")

    fixture = {
        "offset": offset,
        "length": len(KEY),
        "cipher": "AES-256-GCM",
        "ciphertext_hex": ciphertext.hex(),
        "nonce_hex": NONCE.hex(),
        "tag_hex": tag.hex(),
        "key_hex": KEY.hex(),
    }
    OUT.write_text(json.dumps(fixture, indent=2) + "\n")

    print("SELF-VERIFY OK")
    print(f"offset = {offset}  (read_range(offset, 32) == key)")
    print(f"wrote {OUT}  ({OUT.stat().st_size} bytes)")


if __name__ == "__main__":
    main()

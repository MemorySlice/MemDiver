"""Check candidate bytes at an offset against supplied ciphertext evidence."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable, Dict, Optional

from memdiver.core.service_errors import (
    CapabilityError,
    ErrorCategory,
    FileNotFoundServiceError,
)

from ._pipeline_common import _raise_if_locked


# ----------------------------------------------------------------------
# verify-key  (decryption verification of a candidate key at an offset)
# ----------------------------------------------------------------------


def _read_candidate(source, offset, length, view, include_coverage):
    if view is not None:
        from memdiver.app.tools_inspect import _require_supported_view

        _require_supported_view(source, view)
    if include_coverage:
        from memdiver.core.dump_source import read_range_with_validity

        candidate, runs = read_range_with_validity(source, offset, length, view)
        return candidate, sum(count for _, count in runs)
    return (source.read_range(offset, length) if view is None
            else source.read_range(offset, length, view=view)), None


def verify_coverage(dump_path: str, offset: int, length: int, view: Optional[str],
                    key_material: Optional[Dict[str, Any]] = None) -> dict:
    """Return counts only for a bounded verification preview."""
    from memdiver.app.composition import open_dump

    if not Path(dump_path).is_file():
        raise FileNotFoundServiceError(f"Dump not found: {dump_path}")
    with open_dump(Path(dump_path), **(key_material or {})) as source:
        source.open()
        _raise_if_locked(source)
        _, captured = _read_candidate(source, offset, length, view, True)
    return {"captured": captured, "requested": length}


def verify_key_result(
    *,
    dump_path: str,
    offset: int,
    length: int,
    ciphertext_hex: str,
    cipher: str = "AES-256-CBC",
    iv_hex: Optional[str] = None,
    nonce_hex: Optional[str] = None,
    aad_hex: Optional[str] = None,
    tag_hex: Optional[str] = None,
    view: Optional[str] = None,
    key_material: Optional[Dict[str, Any]] = None,
    on_source: Optional[Callable[[Any], None]] = None,
    include_coverage: bool = False,
) -> Dict[str, Any]:
    """Check a candidate read from the capture at *offset*.

    Use the supplied view or the capture source's default view. Supply key
    material if the dump is encrypted. The verifier checks authentication
    or expected plaintext according to the cipher. The result includes the
    candidate bytes only when verification succeeds.

    Set ``include_coverage`` to report captured and requested byte counts.
    """
    from memdiver.app.composition import open_dump
    from memdiver.engine.verification import (
        VERIFICATION_IV,
        VERIFICATION_PLAINTEXT,
        VERIFIER_REGISTRY,
    )

    if not Path(dump_path).is_file():
        raise FileNotFoundServiceError(f"Dump not found: {dump_path}")
    if cipher not in VERIFIER_REGISTRY:
        raise CapabilityError(
            f"Unknown cipher: {cipher}. Available: {list(VERIFIER_REGISTRY)}",
            category=ErrorCategory.INVALID_INPUT,
        )
    # A negative offset would make read_range slice from the tail; a
    # non-positive length can never satisfy the len(candidate) < length check
    # meaningfully. Reject both up front (the over-run case is caught below).
    if offset < 0 or length <= 0:
        raise CapabilityError(
            "offset must be non-negative and length positive",
            category=ErrorCategory.INVALID_INPUT,
        )
    verifier = VERIFIER_REGISTRY[cipher]

    km = dict(key_material or {})
    with open_dump(Path(dump_path), **km) as source:
        source.open()
        if on_source is not None:
            on_source(source)
        _raise_if_locked(source)
        candidate, captured = _read_candidate(source, offset, length, view, include_coverage)

    if len(candidate) < length:
        raise CapabilityError(
            "Offset+length exceeds dump size",
            category=ErrorCategory.INVALID_INPUT,
        )
    try:
        ciphertext = bytes.fromhex(ciphertext_hex)
        iv = bytes.fromhex(iv_hex) if iv_hex else VERIFICATION_IV
        nonce = bytes.fromhex(nonce_hex) if nonce_hex else None
        aad = bytes.fromhex(aad_hex) if aad_hex else None
        tag = bytes.fromhex(tag_hex) if tag_hex else None
    except ValueError as exc:
        raise CapabilityError(
            f"Invalid hex input: {exc}", category=ErrorCategory.INVALID_INPUT
        ) from exc

    # AEAD ciphers (GCM, ChaCha20-Poly1305) authenticate against a real record
    # whose plaintext is unknown, so the expected plaintext is dropped; the CBC
    # path keeps the fixed known-plaintext. AEAD-ness is a fact of the resolved
    # verifier, not of which optional args the caller happened to pass.
    is_aead = getattr(verifier, "is_aead", False)
    expected_plaintext = None if is_aead else VERIFICATION_PLAINTEXT
    verified = verifier.verify(
        candidate, ciphertext, iv, expected_plaintext, nonce=nonce, aad=aad, tag=tag
    )
    return {
        "verified": verified,
        "offset": offset,
        "length": length,
        "cipher": cipher,
        "key_hex": candidate.hex() if verified else None,
        **({"coverage": {"captured": captured, "requested": length}} if include_coverage else {}),
    }

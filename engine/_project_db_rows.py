"""Build finding rows and record identifiers for the project database."""

import datetime
import json
import uuid
from typing import Optional, Sequence

from memdiver.engine._project_db_vocab import METHOD_CONSENSUS_SEARCH
from memdiver.msl.hashing import hash_bytes

def _json_array(values: Optional[Sequence[object]]) -> str:
    """Encode values as a JSON array of strings.

    Return an empty array for ``None``. Pass through a string unchanged
    when the caller already has serialized JSON.
    """
    if values is None:
        return "[]"
    if isinstance(values, str):
        return values
    return json.dumps([str(v) for v in values])


def _now_iso() -> str:
    """Return the current UTC time in ISO 8601 format."""
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _new_id() -> str:
    """Return a random ID of 32 hexadecimal characters."""
    return uuid.uuid4().hex


def _row_identity(*parts: str) -> str:
    """Derive a stable row ID from the ordered identity parts.

    Length prefixes preserve the boundaries between parts, including
    paths and names that contain punctuation. The ID uses the first 32
    hexadecimal characters of the BLAKE3 digest. Stable IDs let the ledger
    deduplicate rows when a sweep repeats or resumes.

    Raise ``HashAlgoUnavailable`` if BLAKE3 is unavailable.
    """
    joined = "".join(str(len(p)) + ":" + p for p in parts)
    return hash_bytes(joined.encode("utf-8")).hex()[:32]


def _confirmed_by(hit: dict) -> Optional[str]:
    """Return the explicit provenance label or ``verifier`` for a verified hit."""
    return hit.get("confirmed_by") or ("verifier" if hit.get("verified") else None)


def _finding_row_from_hit(hit: dict, *, method: str = METHOD_CONSENSUS_SEARCH,
                          kind: str = "secret") -> dict:
    """Build a findings row from a serialized hit.

    Keep the evidence value and the verification metadata. Copy the secret
    type to both persisted type fields. Store ``run_id`` as the corpus run
    number. A method or kind supplied by the hit overrides its default.
    """
    metadata = {
        "confirmed": bool(hit.get("verified")),
        "confirmed_by": _confirmed_by(hit),
        "cipher": hit.get("cipher"),
    }
    metadata = {k: v for k, v in metadata.items() if v is not None}
    secret_type = hit.get("secret_type", "")
    return {
        "finding_type": secret_type,
        "offset": hit.get("offset"),
        "length": hit.get("length"),
        "value_hex": hit.get("value_hex"),
        "value_text": hit.get("value_text"),
        "confidence": hit.get("confidence", 1.0),
        "metadata": metadata,
        "secret_type": secret_type,
        "kind": hit.get("kind", kind),
        "method": hit.get("method", method),
        "dump_path": str(hit.get("dump_path", "") or ""),
        "phase": hit.get("phase", "") or "",
        "canonical_phase": hit.get("canonical_phase", "") or "",
        "library": hit.get("library", "") or "",
        "verified": hit.get("verified"),
        # `SecretHit.run_id` is an int CORPUS RUN NUMBER, not a foreign key to
        # `analysis_runs` — every serializer emitted it and every writer then
        # discarded it, because there was no column to put it in. It lands in
        # `findings.run_number`, whose name matches its meaning and the four
        # other tables that carry the same axis.
        "run_number": int(hit.get("run_id") or 0),
    }

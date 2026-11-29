"""Which KEY a verified window holds: one key stored twice counts once.

A verified window may hold a stored copy of a key rather than the key itself:
on the Windows AES set every run proves four windows, the two real keys plus
the same two keys word-swapped (``derived-state`` encoding
``swapped-candidate``). Distinct-key counting (``keys_found``, ``known_keys``,
the escalation's new-key dedupe, the excess-key warning) uses a window's
IDENTITY, its natural key bytes, so the copy is the same key; both hit rows
stay, the copy marked:

``encoding``
    ``"swapped"``.
``canonical_key_hex``
    The natural key bytes, which every distinct-key count uses.
``same_key_as``
    The offset of the row holding the natural bytes, when the hit set has one.

The identity comes from the oracle's own canonicalization (a ``canonical_key``
hook, see ``FormatOracleAdapter.canonical_key``); without one a window is its
own natural key.
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Mapping, MutableMapping, Optional

#: ``encoding`` of a hit row holding a word-swapped copy of its key.
SWAPPED_ENCODING = "swapped"


def canonical_key(oracle: Any, candidate: bytes) -> bytes:
    """The natural key bytes of a verified *candidate* (itself without a hook)."""
    hook = getattr(oracle, "canonical_key", None)
    natural = hook(bytes(candidate)) if callable(hook) else None
    return bytes(natural) if natural else bytes(candidate)


def key_identity_hex(row: Mapping[str, Any]) -> Optional[str]:
    """A hit row's key identity: ``canonical_key_hex`` when it is a copy, else ``key_hex``."""
    value = row.get("canonical_key_hex") or row.get("key_hex")
    return str(value) if value else None


def key_identities(rows: Iterable[Mapping[str, Any]]) -> List[str]:
    """The distinct key identities of *rows*, in row order."""
    return list(dict.fromkeys(i for i in map(key_identity_hex, rows) if i))


def copy_fields(candidate: bytes, natural: bytes) -> Dict[str, Any]:
    """The marking fields of a row whose *candidate* is a copy of *natural* (else ``{}``)."""
    if bytes(natural) == bytes(candidate):
        return {}
    return {"encoding": SWAPPED_ENCODING, "canonical_key_hex": bytes(natural).hex()}


def link_copies(rows: List[MutableMapping[str, Any]]) -> None:
    """Point every copy row at the row holding its natural key bytes (``same_key_as``)."""
    natural_at: Dict[str, int] = {}
    for row in rows:
        if not row.get("canonical_key_hex") and row.get("key_hex"):
            natural_at.setdefault(str(row["key_hex"]), int(row["offset"]))
    for row in rows:
        target = row.get("canonical_key_hex")
        if target and str(target) in natural_at:
            row["same_key_as"] = natural_at[str(target)]


__all__ = [
    "SWAPPED_ENCODING", "canonical_key", "copy_fields", "key_identities",
    "key_identity_hex", "link_copies",
]

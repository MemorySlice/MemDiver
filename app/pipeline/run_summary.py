"""Select result fields for the persisted pipeline task record.

Keep the escalation verdict and any emit refusal using explicit
field lists. The live result contains details such as key bytes
that the task summary omits.
"""

from __future__ import annotations

from typing import Any, Dict, Mapping, Optional

#: Escalation fields the persisted summary keeps. ``key_hex`` is deliberately absent.
ESCALATION_FIELDS = (
    "verdict", "hit_tier", "inconclusive_reason", "assumptions",
    "offset", "phi_star", "phi0", "coverage",
)
#: Refusal fields the persisted summary keeps.
REFUSAL_FIELDS = ("code", "message")


def record_summary(summary: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
    """Return the included escalation and refusal fields, or None if both are absent."""
    out: Dict[str, Any] = {}
    escalation = _escalation(summary.get("escalation"))
    if escalation is not None:
        out["escalation"] = escalation
    emit = _emit_refusal(summary.get("emit"))
    if emit is not None:
        out["emit"] = emit
    return out or None


def _escalation(value: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(value, Mapping) or not isinstance(value.get("verdict"), str):
        return None
    return {k: value.get(k) for k in ESCALATION_FIELDS if k in value}


def _emit_refusal(value: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(value, Mapping):
        return None
    refusal = value.get("refusal")
    if not isinstance(refusal, Mapping) or not isinstance(refusal.get("code"), str):
        return None
    return {
        "template": value.get("template"),
        "refusal": {k: refusal[k] for k in REFUSAL_FIELDS if k in refusal},
    }

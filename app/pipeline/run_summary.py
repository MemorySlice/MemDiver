"""The persisted run summary of a pipeline task (``TaskRecord.run_summary``).

The live ``done`` event carries the full ``summary`` dict, but a page reload
only sees the persisted task record. This module picks the small, non-secret
part of that summary the UI must still show after a reload -- the escalation
verdict and the emit refusal -- and nothing else.

Key bytes never enter it: the escalation envelope carries ``key_hex`` (and a
neighbourhood-variance profile), so the escalation is copied through an
allow-list, never as a whole.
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
    """``{"escalation"?: {...}, "emit"?: {"template", "refusal"}}``, or ``None`` when empty.

    ``None`` keeps a run without an escalation and without an emit refusal (the
    default pipeline) from adding anything to its task record.
    """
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

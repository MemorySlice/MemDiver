"""Select result fields for the persisted pipeline task record.

Keep the escalation verdict, the run verdict and any emit refusal using
explicit field lists. The live result contains details such as key bytes
that the task summary omits: escalation hits are kept WITHOUT ``key_hex``
(the run's ``hits.json`` artifacts already hold the keys; the task record
must not become another key-bearing place).
"""

from __future__ import annotations

from typing import Any, Dict, Mapping, Optional

#: Escalation fields the persisted summary keeps. ``key_hex`` is deliberately absent.
ESCALATION_FIELDS = (
    "verdict", "hit_tier", "inconclusive_reason", "assumptions",
    "offset", "phi_star", "phi0", "coverage",
    "known_keys", "brute_force_floor", "brute_force_floor_source",
)
#: Fields of each escalation hit the persisted summary keeps (never ``key_hex``).
ESCALATION_HIT_FIELDS = ("offset", "length", "phi_star", "verdict", "hit_tier")
#: ``summary["run_verdict"]`` fields the persisted summary keeps.
RUN_VERDICT_FIELDS = (
    "verdict", "verdict_label", "verdict_source", "verdict_reason",
    "exit_code", "expected_keys", "keys_found", "keys_short", "warnings",
)
#: Refusal fields the persisted summary keeps.
REFUSAL_FIELDS = ("code", "message")
#: Fields of a failed pre-sweep oracle self-test the persisted summary keeps.
ORACLE_SELF_TEST_FIELDS = (
    "verdict", "inconclusive_reason", "code", "message", "oracle_health",
)
#: Heap-policy fields (``app.pipeline.heap_policy_auto``) the persisted summary
#: keeps; ``heap_fallback`` is a counts-only block (no key bytes).
HEAP_POLICY_FIELDS = ("heap_policy_effective", "heap_policy_source", "heap_fallback")
#: The run's reduction method and how it was chosen (``app.pipeline_method``).
METHOD_FIELDS = ("method_effective", "method_source", "method_reason")


def record_summary(summary: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
    """Return the escalation, run-verdict, emit-refusal, oracle self-test, heap-policy and method fields, or None if all are absent."""
    out: Dict[str, Any] = {}
    escalation = _escalation(summary.get("escalation"))
    if escalation is not None:
        out["escalation"] = escalation
    verdict = summary.get("run_verdict")
    if isinstance(verdict, Mapping) and "verdict" in verdict:
        out["run_verdict"] = {k: verdict[k] for k in RUN_VERDICT_FIELDS if k in verdict}
    emit = _emit_refusal(summary.get("emit"))
    if emit is not None:
        out["emit"] = emit
    gate = summary.get("oracle_self_test")
    if isinstance(gate, Mapping) and isinstance(gate.get("code"), str):
        out["oracle_self_test"] = {k: gate[k] for k in ORACLE_SELF_TEST_FIELDS if k in gate}
    out.update({k: summary[k] for k in HEAP_POLICY_FIELDS if summary.get(k) is not None})
    out.update({k: summary[k] for k in METHOD_FIELDS if summary.get(k) is not None})
    return out or None


def _escalation(value: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(value, Mapping) or not isinstance(value.get("verdict"), str):
        return None
    out = {k: value.get(k) for k in ESCALATION_FIELDS if k in value}
    hits = value.get("hits")
    if isinstance(hits, list):
        out["hits"] = [{k: hit[k] for k in ESCALATION_HIT_FIELDS if k in hit}
                       for hit in hits if isinstance(hit, Mapping)]
    return out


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

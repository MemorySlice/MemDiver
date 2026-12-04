"""Select result fields for the persisted pipeline task record.

Keep the escalation verdict, the run verdict and the emit outcome (refusal,
``auto`` fallback, per-dump key proofs by key id, emit warnings) using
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
#: ``summary["emit"]["fallback"]`` fields the persisted summary keeps (``auto`` -> anchor).
EMIT_FALLBACK_FIELDS = ("code", "severity", "cause", "cause_detail", "message")
#: Fields of each ``summary["emit"]["keys"]`` row the persisted summary keeps: the proof
#: kind and the key's *id* (a hash prefix), never the key bytes nor the per-dump VAs.
EMIT_KEY_FIELDS = ("index", "dump_path", "proof", "detail", "key_id", "chain")
#: ``summary["emit"]["test"]`` fields of a heap method's plugin (Scudo ``scudo_block``):
#: run-level counts of the plugin's test pass, no key bytes.
EMIT_TEST_FIELDS = ("dumps", "tested", "candidates", "both", "pcap_only", "memory_only",
                    "unverified", "pcap_proven", "memory_recall", "held_out_recall")
#: Fields of each ``summary["emit"]["sites"]`` entry (Scudo block signature, key offsets
#: and lengths, proof chains): what the plugin looks for, never a key byte.
EMIT_SITE_FIELDS = ("signature", "keys", "proof_mappings", "mask_static_bytes")
#: Fields of each ``summary["emit"]["test_dumps"]`` row: one dump's test counts.
EMIT_TEST_DUMP_FIELDS = ("dump", "role", "tested", "oracle", "pairing", "candidates",
                         "both", "pcap_only", "memory_only", "unverified")
#: Fields of each ``summary["emit"]["warnings"]`` entry the persisted summary keeps.
EMIT_WARNING_FIELDS = ("code", "severity", "message", "cause")
#: Fields of a failed pre-sweep oracle self-test the persisted summary keeps.
ORACLE_SELF_TEST_FIELDS = (
    "verdict", "inconclusive_reason", "code", "message", "oracle_health",
)
#: Heap-policy fields (``app.pipeline.heap_policy_auto``) the persisted summary
#: keeps; ``heap_fallback`` is a counts-only block (no key bytes).
HEAP_POLICY_FIELDS = ("heap_policy_effective", "heap_policy_source", "heap_fallback")
#: The run's reduction method and how it was chosen (``app.pipeline_method``):
#: ``method_reason`` is the English sentence, ``method_reason_code`` /
#: ``method_reason_params`` the same reason, structured.
METHOD_FIELDS = ("method_effective", "method_source", "method_reason",
                 "method_reason_code", "method_reason_params")


def record_summary(summary: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
    """Return the escalation, run-verdict, emit-refusal, oracle self-test, heap-policy and method fields, or None if all are absent."""
    out: Dict[str, Any] = {}
    escalation = _escalation(summary.get("escalation"))
    if escalation is not None:
        out["escalation"] = escalation
    verdict = summary.get("run_verdict")
    if isinstance(verdict, Mapping) and "verdict" in verdict:
        out["run_verdict"] = {k: verdict[k] for k in RUN_VERDICT_FIELDS if k in verdict}
    emit = _emit_record(summary.get("emit"))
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


def _emit_record(value: Any) -> Optional[Dict[str, Any]]:
    """The emit refusal, ``auto`` fallback, per-dump key proofs and emit warnings, or
    None when the record carries none of them (a plain successful emit is not persisted)."""
    if not isinstance(value, Mapping):
        return None
    out: Dict[str, Any] = {}
    refusal = _emit_refusal(value.get("refusal"))
    if refusal is not None:
        out["refusal"] = refusal
    fallback = value.get("fallback")
    if isinstance(fallback, Mapping) and isinstance(fallback.get("code"), str):
        out["fallback"] = _pick(fallback, EMIT_FALLBACK_FIELDS)
    keys = _rows(value.get("keys"), EMIT_KEY_FIELDS)
    if keys:
        out["keys"] = keys
    warnings = [w for w in _rows(value.get("warnings"), EMIT_WARNING_FIELDS)
                if isinstance(w.get("code"), str)]
    if warnings:
        out["warnings"] = warnings
    test = value.get("test")
    if isinstance(test, Mapping):
        out["test"] = _pick(test, EMIT_TEST_FIELDS)
    sites = _rows(value.get("sites"), EMIT_SITE_FIELDS)
    if sites:
        out["sites"] = sites
    test_dumps = _rows(value.get("test_dumps"), EMIT_TEST_DUMP_FIELDS)
    if test_dumps:
        out["test_dumps"] = test_dumps
    if not out:
        return None
    out["template"] = value.get("template")
    if value.get("template_requested") is not None:
        out["template_requested"] = value["template_requested"]
    return out


def _emit_refusal(refusal: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(refusal, Mapping) or not isinstance(refusal.get("code"), str):
        return None
    return _pick(refusal, REFUSAL_FIELDS)


def _rows(value: Any, fields: tuple) -> list:
    if not isinstance(value, list):
        return []
    return [_pick(row, fields) for row in value if isinstance(row, Mapping)]


def _pick(row: Mapping[str, Any], fields: tuple) -> Dict[str, Any]:
    return {k: row[k] for k in fields if k in row}

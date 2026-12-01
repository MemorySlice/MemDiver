"""Derive the single verdict of a pipeline run from its summary.

One rule for every surface (web ``summary["run_verdict"]``, the MCP / CLI /
library ``pipeline_run`` payload):

1. The oracle failed its pre-sweep self-test -> ``INCONCLUSIVE`` (``oracle``).
2. Escalation verified at least one NEW key -> the escalation's verdict:
   ``FLOOR_WAS_TOO_HIGH`` when any new key lies below the brute-force floor
   (``brute_force_floor``: explicit, else N-scaled),
   else ``RECOVERED`` (source ``escalate``).
3. Brute force verified a key -> ``RECOVERED`` (source ``brute_force``); a
   partial escalation that found nothing more is named in the reason.
4. Escalation ran and found nothing -> its ``ABSENT`` / ``INCONCLUSIVE``.
5. Otherwise no verdict (``None``), with the reason why.

``keys_found`` counts DISTINCT keys in the final hit set (copies of one key
at several offsets are one key, and so is a stored copy in another encoding,
such as a word-swapped AES key: ``engine.key_identity``); ``expected_keys`` echoes the request
(a minimum, so ``keys_found`` may exceed it).

A shortfall never downgrades the verdict: ``keys_short`` (``None`` without
``expected_keys``) and a ``pipeline.keys_short`` warning flag it instead. A
second warning, ``pipeline.escalation_many_keys``, flags an escalation that
added implausibly many distinct keys (more than ``expected_keys`` +
``EXCESS_KEYS_MARGIN``, or more than ``EXCESS_KEYS_UNSET`` without
``expected_keys``) -- usually an oracle that accepts wrong keys.

The consensus stage's alignment warnings in :data:`CONSENSUS_WARNING_CODES`
(``alignment.private_memory_not_comparable``: the positional consensus
dropped heap memory that separate processes keep at different addresses)
follow them, as the stage's ``Diagnostic`` dicts, so a run that ends without
a key says why the differential search could not see it. The consensus stage
has already fitted that warning's remedy to how the run chose its method
(:mod:`memdiver.app.pipeline.private_memory_remedy`).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional

from memdiver.core.private_memory_alignment import PRIVATE_MEMORY_NOT_COMPARABLE
from memdiver.engine.key_identity import key_identities

#: ``engine.auto_floor`` verdicts -> the label every surface shows.
VERDICT_LABELS = {
    "RECOVERED": "Recovered",
    "FLOOR_WAS_TOO_HIGH": "Floor too high",
    "ABSENT": "Absent",
    "INCONCLUSIVE": "Inconclusive",
}
#: Exit codes of ``memdiver auto-floor`` (``engine.auto_floor``), by verdict.
EXIT_HIT, EXIT_ABSENT, EXIT_INCONCLUSIVE = 0, 2, 3
HIT_VERDICTS = ("RECOVERED", "FLOOR_WAS_TOO_HIGH")
#: ``source`` stamped on a hit the escalation sweep added to the hit set.
ESCALATED_HIT_SOURCE = "escalate"
#: Escalation may add this many keys beyond ``expected_keys`` before it is flagged.
EXCESS_KEYS_MARGIN = 3
#: Without ``expected_keys``, escalation adding more keys than this is flagged.
EXCESS_KEYS_UNSET = 8
KEYS_SHORT_CODE = "pipeline.keys_short"
MANY_KEYS_CODE = "pipeline.escalation_many_keys"
#: Consensus-stage diagnostic codes that become run warnings.
CONSENSUS_WARNING_CODES = (PRIVATE_MEMORY_NOT_COMPARABLE,)


def load_hits(summary: Mapping[str, Any]) -> Dict[str, Any]:
    """The run's final ``hits.json`` document, or ``{}`` when there is none."""
    from memdiver.app.pipeline.escalation_hits import read_hits

    hits_path = summary.get("hits_path")
    return (read_hits(Path(hits_path)) if hits_path else None) or {}


def distinct_keys(hits: List[Mapping[str, Any]]) -> int:
    """How many different keys ``hits`` hold, counted by identity (``engine.key_identity``)."""
    return len(key_identities(hits))


def run_verdict(summary: Mapping[str, Any], *, escalate: bool, pcap: bool,
                expected_keys: Optional[int] = None) -> Dict[str, Any]:
    """Apply the module rule to a run summary; see the module docstring."""
    doc = load_hits(summary)
    hits = list(doc.get("hits") or [])
    new_keys = len(set(key_identities([h for h in hits if h.get("source") == ESCALATED_HIT_SOURCE]))
                   - set(key_identities([h for h in hits if h.get("source") != ESCALATED_HIT_SOURCE])))
    counts = key_counts(distinct_keys(hits), expected_keys, new_keys)
    counts["warnings"] += consensus_warnings(summary)
    counts["warnings"] += _emit_warnings(summary)
    gate = summary.get("oracle_self_test")
    if gate:
        return {**_oracle_gate_verdict(gate), **counts}
    brute_count = int(doc.get("brute_force_verified_count", doc.get("verified_count", 0)))
    return {**_verdict_from(brute_count, new_keys, summary.get("escalation"),
                            escalate=escalate, pcap=pcap),
            **counts}


def key_counts(keys_found: int, expected_keys: Optional[int],
               escalated_keys: int) -> Dict[str, Any]:
    """The key-count fields of a run verdict: counts, shortfall flag and warnings."""
    short = None if expected_keys is None else keys_found < expected_keys
    return {"expected_keys": expected_keys, "keys_found": keys_found, "keys_short": short,
            "warnings": run_warnings(keys_found, expected_keys, escalated_keys)}


def consensus_warnings(summary: Mapping[str, Any]) -> List[Dict[str, Any]]:
    """The consensus stage's diagnostics whose code is in :data:`CONSENSUS_WARNING_CODES`."""
    consensus = summary.get("consensus")
    diagnostics = consensus.get("diagnostics") if isinstance(consensus, Mapping) else None
    return [dict(d) for d in diagnostics or ()
            if isinstance(d, Mapping) and d.get("code") in CONSENSUS_WARNING_CODES]


def _emit_warnings(summary: Mapping[str, Any]) -> List[Dict[str, Any]]:
    """The emit stage's fallback / refusal / unproven-plugin warnings
    (``app.pipeline.emit_proven.emit_warnings``)."""
    from memdiver.app.pipeline.emit_proven import emit_warnings
    emit = summary.get("emit")
    return emit_warnings(emit if isinstance(emit, Mapping) else None)


def run_warnings(keys_found: int, expected_keys: Optional[int],
                 escalated_keys: int) -> List[Dict[str, Any]]:
    """Structured key-count warnings (``code`` + ``message`` + their numbers)."""
    warnings: List[Dict[str, Any]] = []
    if expected_keys is not None and keys_found < expected_keys:
        warnings.append({
            "code": KEYS_SHORT_CODE, "keys_found": keys_found, "expected_keys": expected_keys,
            "message": f"only {keys_found} of at least {expected_keys} expected keys "
                       f"were found"})
    limit = excess_keys_limit(expected_keys)
    if escalated_keys > limit:
        warnings.append({
            "code": MANY_KEYS_CODE, "escalated_keys": escalated_keys, "limit": limit,
            "message": f"escalation added {escalated_keys} keys \u2014 check that the "
                       f"oracle rejects wrong keys"})
    return warnings


def excess_keys_limit(expected_keys: Optional[int]) -> int:
    """Most distinct keys escalation may add before the run is flagged."""
    if expected_keys is None:
        return EXCESS_KEYS_UNSET
    return expected_keys + EXCESS_KEYS_MARGIN


def _verdict_from(brute_count: int, new_keys: int,
                  escalation: Optional[Mapping[str, Any]], *,
                  escalate: bool, pcap: bool) -> Dict[str, Any]:
    esc_verdict = str((escalation or {}).get("verdict"))
    if escalation and esc_verdict in HIT_VERDICTS and new_keys > 0 and brute_count > 0:
        return verdict(esc_verdict, "escalate",
                       f"brute force verified {brute_count} hit(s) at the run's floor; "
                       f"escalation found {new_keys} more key(s)")
    if brute_count > 0:
        reason = f"brute force verified {brute_count} hit(s) at the run's floor"
        if escalation:
            reason += f"; escalation found no additional key ({esc_verdict})"
        return verdict("RECOVERED", "brute_force", reason)
    if escalation:
        reason = escalation.get("inconclusive_reason") or "floor-free escalation"
        return verdict(esc_verdict, "escalate", str(reason))
    if pcap:
        why = "no verified hit; escalation needs an oracle file, not a pcap"
    elif not escalate:
        why = "no verified hit; pass escalate for a floor-free verdict"
    else:
        why = "no verified hit and the escalation did not run"
    return {"verdict": None, "verdict_label": None, "verdict_source": None,
            "verdict_reason": why, "exit_code": EXIT_INCONCLUSIVE}


def _oracle_gate_verdict(gate: Mapping[str, Any]) -> Dict[str, Any]:
    """INCONCLUSIVE: the oracle failed its self-test, so brute force tested nothing."""
    return {**verdict(str(gate.get("verdict") or "INCONCLUSIVE"), "brute_force", "oracle"),
            "oracle_self_test": dict(gate)}


def verdict(value: str, source: str, reason: str) -> Dict[str, Any]:
    """The verdict fields every surface reports, with the matching exit code."""
    if value in HIT_VERDICTS:
        code = EXIT_HIT
    elif value == "ABSENT":
        code = EXIT_ABSENT
    else:
        code = EXIT_INCONCLUSIVE
    return {"verdict": value, "verdict_label": VERDICT_LABELS.get(value, value),
            "verdict_source": source, "verdict_reason": reason, "exit_code": code}

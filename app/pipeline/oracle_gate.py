"""Carry a failed pre-sweep oracle self-test through the later pipeline stages.

The brute-force engine self-tests the oracle before any candidate reaches it
(``engine.auto_floor.sweep_oracle_self_test``) and, on a failure, writes a
refused ``hits.json`` (no hits, ``inconclusive_reason="oracle"``). This module
turns that record into the run summary's ``oracle_self_test`` entry, the emit
stage's named refusal, and the escalation verdict, so the oracle is never
called again once it is known to be unusable.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable, Dict, Optional

#: Emit refusal code when the oracle failed its pre-sweep self-test.
REFUSAL_ORACLE_UNHEALTHY = "pipeline.emit.oracle_unhealthy"


def oracle_gate_record(hits_path: Optional[Path]) -> Optional[Dict[str, Any]]:
    """Return the ``oracle_self_test`` summary entry for a refused sweep, else None."""
    if hits_path is None:
        return None
    try:
        payload = json.loads(Path(hits_path).read_text())
    except (OSError, ValueError):
        return None
    if payload.get("inconclusive_reason") != "oracle":
        return None
    from memdiver.app.tools_brute_force import ORACLE_UNHEALTHY_CODE, _oracle_unhealthy_diagnostic

    health = dict(payload.get("oracle_health") or {})
    return {
        "verdict": payload.get("verdict"),
        "inconclusive_reason": "oracle",
        "code": ORACLE_UNHEALTHY_CODE,
        "message": _oracle_unhealthy_diagnostic(health).message,
        "oracle_health": health,
    }


def emit_refusal(template: str, gate: Dict[str, Any]) -> Dict[str, Any]:
    """The ``summary["emit"]`` record of a plugin refused for an unusable oracle."""
    from memdiver.app.pipeline.emit_proven import refusal

    return {"template": template, "plugin_path": None,
            "refusal": refusal(REFUSAL_ORACLE_UNHEALTHY,
                               "No plugin was emitted: " + gate["message"])}


def escalation_from_gate(gate: Dict[str, Any], out_dir: Path,
                         emit: Callable[..., None]) -> Dict[str, Any]:
    """Write the escalation verdict for a known-unusable oracle without calling it.

    Same artifacts (``verdict.json`` / ``report.md``), same ``escalate`` stage
    events and the same canonical envelope the escalation producer returns for
    an oracle that fails its own stage-0 self-test.
    """
    from memdiver.app.reports import write_auto_floor_artifacts
    from memdiver.engine.auto_floor import (
        OracleHealth,
        escalation_verdict,
        oracle_inconclusive_result,
    )

    health = OracleHealth(**gate["oracle_health"])
    result = oracle_inconclusive_result(health)
    emit("stage_start", stage="escalate", pct=0.0,
         msg="skipped: the oracle failed its pre-sweep self-test")
    write_auto_floor_artifacts(result, out_dir)
    envelope = escalation_verdict(result)
    emit("stage_end", stage="escalate", pct=1.0,
         msg=f"{result.verdict} (oracle)",
         extra={"verdict": result.verdict, "hit_tier": envelope["hit_tier"],
                "phi_star": result.phi_star, "phi0": result.phi0})
    return envelope

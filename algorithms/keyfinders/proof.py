"""The ``proof`` metadata block shared by the key finders that can prove a key live.

Memory-only proof class D: the structure stored beside (or around) the key can be
recomputed from the key alone, so the key is a LIVE key of its algorithm in that
memory; which session, peer or direction it serves is not known.
"""

from typing import Any, Dict

PROOF_CLASS = "D"
PROVEN = "proven"
UNVERIFIED = "unverified"
LIVE_KEY = "live key, role unknown"
CANDIDATE_KEY = "candidate key, role unknown"


def proof_metadata(proven: bool) -> Dict[str, Any]:
    """``proof`` / ``proof_class`` / ``proof_detail`` for a finder hit."""
    return {"proof": PROVEN if proven else UNVERIFIED, "proof_class": PROOF_CLASS,
            "proof_detail": LIVE_KEY if proven else CANDIDATE_KEY}

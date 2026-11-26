"""Describe the evidence behind a key-finder result.

Class D evidence confirms an algorithm-specific relation between the
candidate and the structure in memory. It establishes the candidate's
role in that structure. Session, peer, direction, and current use
require separate evidence.
"""

from typing import Any, Dict

PROOF_CLASS = "D"
PROVEN = "proven"
UNVERIFIED = "unverified"
LIVE_KEY = "live key, role unknown"
CANDIDATE_KEY = "candidate key, role unknown"


def proof_metadata(proven: bool) -> Dict[str, Any]:
    """Return the class D evidence code and finder result status."""
    return {"proof": PROVEN if proven else UNVERIFIED, "proof_class": PROOF_CLASS,
            "proof_detail": LIVE_KEY if proven else CANDIDATE_KEY}

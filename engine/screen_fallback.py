"""Re-test, unscreened, the candidates a memory screen rejected when too few keys were proven.

The ``chacha-sigma-state`` screen (:mod:`memdiver.engine.oracle_memory_screen`)
is a locator, not a proof condition: a key whose ChaCha state was wiped while
a packet it authenticated is still resident is screened out although the
oracle would prove it. So when a screened sweep proves fewer DISTINCT keys
(``engine.key_identity``) than ``expected_keys`` (a minimum), or none when it
is unset, the sweep runs once more over exactly the candidates the screen
rejected (never over one already tested), straight into the oracle.

An unscreened ``packet-residue`` miss costs tens of seconds in a real sweep
(measured on the Windows chacha sets: ~20 s per window on the 52 MB ARM64
dumps, ~35 s on the 27 MB x64 ones, against ~40k distinct rejected windows per
run), so the fallback is capped by an oracle-call budget:
the caller's (the pipeline passes ``escalate_oracle_budget``), else
:data:`DEFAULT_SCREEN_FALLBACK_BUDGET`. A repeat of a window already judged
costs no call and is not charged. ``memory_context["screen_fallback"]``
(:class:`ScreenFallback`) records what happened.

Because that budget is small, the fallback re-tests the strongest rejects
first: in the shared rank order (descending region score, as
``engine.candidate_pipeline._rank_regions`` with order ``"rank"``, ties by
offset; :func:`strongest_first`), not in sweep order.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple, TypeVar

from memdiver.engine.key_identity import canonical_key
from memdiver.engine.progress import check_cancel

logger = logging.getLogger(__name__)

T = TypeVar("T")

#: Oracle calls the fallback may spend when the caller sets no budget.
DEFAULT_SCREEN_FALLBACK_BUDGET = 8
REASON_NO_KEY = "no_key"
REASON_KEYS_SHORT = "keys_short"


@dataclass
class ScreenFallback:
    """What the screen dropped and what re-testing it unscreened found."""

    #: Windows the screen dropped (the sweep's, plus the oracle self-test's decoys).
    screened: int = 0
    #: Of ``screened``, the drops of a non-exact screen (the fallback's pool).
    inexact_screened: int = 0
    ran: bool = False
    reason: Optional[str] = None
    candidates: int = 0
    budget: Optional[int] = None
    truncated: bool = False
    hits: int = 0
    keys_added: int = 0
    seconds: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {"screened": self.screened, "inexact_screened": self.inexact_screened,
                "ran": self.ran, "reason": self.reason,
                "candidates": self.candidates, "budget": self.budget,
                "truncated": self.truncated, "hits": self.hits,
                "keys_added": self.keys_added, "seconds": round(self.seconds, 3)}


def fallback_reason(keys_found: int, expected_keys: Optional[int]) -> Optional[str]:
    """Why a screened sweep needs the fallback, or ``None`` when it proved enough keys."""
    if keys_found == 0:
        return REASON_NO_KEY
    if expected_keys is not None and keys_found < int(expected_keys):
        return REASON_KEYS_SHORT
    return None


def resolve_budget(budget: Optional[int]) -> int:
    """The caller's oracle-call budget, else the default; never negative."""
    return max(0, int(DEFAULT_SCREEN_FALLBACK_BUDGET if budget is None else budget))


def strongest_first(scores: Sequence[float], offsets: Sequence[int],
                    strengths: Optional[Sequence[float]] = None) -> List[int]:
    """Indices in rank order: descending region score, ties by ascending offset.

    The order ``engine.candidate_pipeline._rank_regions`` gives with order
    ``"rank"`` (the shared default), applied to items that carry the score of
    the region they lie in. *strengths*, when given, orders items of an equal
    score (descending) before the offset does: the escalation's maximal set is
    often one dump-wide region, inside which its window variance still ranks.
    """
    if strengths is None:
        return sorted(range(len(offsets)), key=lambda i: (-float(scores[i]), int(offsets[i])))
    return sorted(range(len(offsets)),
                  key=lambda i: (-float(scores[i]), -float(strengths[i]), int(offsets[i])))


def run_screen_fallback(
    rejected: Iterable[T],
    window_of: Callable[[T], bytes],
    oracle: Any,
    *,
    known_keys: Set[bytes],
    expected_keys: Optional[int],
    budget: Optional[int],
    stop_at_first: bool = False,
    cancel_event: Optional[object] = None,
) -> Tuple[List[T], ScreenFallback]:
    """Verify the screen-rejected items unscreened when too few keys are known.

    *rejected* yields the items a non-exact screen dropped
    (``MemoryBoundOracle.fallback_rejects``), strongest first
    (:func:`strongest_first`; lazily: the fallback usually stops at its
    budget); it runs only when such items exist. *known_keys* are the
    identities the screened sweep proved. Returns the proven items and the record, which is
    also stored on ``oracle.fallback``.
    """
    record = ScreenFallback(screened=int(getattr(oracle, "screened_out", 0)),
                            inexact_screened=int(getattr(oracle, "inexact_screened_out", 0)),
                            reason=fallback_reason(len(known_keys), expected_keys))
    proven: List[T] = []
    # Only a non-exact screen can have dropped a key the oracle would prove.
    if record.reason is not None and record.inexact_screened > 0:
        started = time.monotonic()
        record.ran, record.budget = True, resolve_budget(budget)
        proven = _verify_unscreened(rejected, window_of, oracle, record,
                                    stop_at_first=stop_at_first, cancel_event=cancel_event)
        identities = {canonical_key(oracle, window_of(item)) for item in proven}
        record.hits, record.keys_added = len(proven), len(identities - known_keys)
        record.seconds = time.monotonic() - started
    oracle.fallback = record.to_dict()
    return proven, record


def _verify_unscreened(rejected: Iterable[T], window_of: Callable[[T], bytes], oracle: Any,
                       record: ScreenFallback, *, stop_at_first: bool,
                       cancel_event: Optional[object]) -> List[T]:
    proven: List[T] = []
    for item in rejected:
        check_cancel(cancel_event)
        window = window_of(item)
        if not oracle.is_memoized(window):
            if record.candidates >= int(record.budget or 0):
                record.truncated = True
                break
            record.candidates += 1
        try:
            ok = bool(oracle.verify_admitted(window))
        except Exception as exc:  # noqa: BLE001 - an oracle error is a non-hit, as in the sweep
            logger.debug("oracle raised in the screen fallback: %s", exc)
            ok = False
        if ok:
            proven.append(item)
            if stop_at_first:
                break
    return proven


__all__ = [
    "DEFAULT_SCREEN_FALLBACK_BUDGET", "REASON_KEYS_SHORT", "REASON_NO_KEY", "ScreenFallback",
    "fallback_reason", "resolve_budget", "run_screen_fallback", "strongest_first",
]

"""Give a memory-proof format oracle the memory of the dump being swept.

The memory-proof formats (``SAMPLE_KIND == "none"``: ``derived-state``,
``packet-residue``) prove a key from the memory it was found in and need a
verify ctx with ``find`` / ``read`` / ``readable``. A brute-force sweep loads
an oracle from its config alone, so without this binding every candidate got
the ``error`` verdict "ctx['find'] is missing" and a sweep with these oracles
proved nothing.

:func:`bind_memory_context` wraps such an oracle (any other oracle passes
through unchanged) around the sweep's reference bytes, in the coordinate space
of the candidates. The context and the screen index are built lazily, on the
first call, once per sweep. :meth:`MemoryBoundOracle.prescreen` lets the sweep
screen a batch (:mod:`memdiver.engine.oracle_memory_screen`) before the
expensive memory search; :meth:`MemoryBoundOracle.fallback_rejects` repeats the
non-exact drops uncounted for the screen fallback (:mod:`memdiver.engine.screen_fallback`).
"""

from __future__ import annotations

import time
from collections import defaultdict
from typing import Any, Dict, List, Optional, Sequence

from memdiver.engine.oracle import OracleFn
from memdiver.engine.oracle_memory_screen import (
    EXACT_SCREENS,
    MemoryIndex,
    screen,
    screen_name,
)


class MemoryBoundOracle:
    """A format oracle verifying against one reference memory, behind a batch screen."""

    def __init__(self, adapter: Any, reference_data: bytes) -> None:
        self._adapter = adapter
        self._data = reference_data
        self._index = MemoryIndex(reference_data)
        self._bound = False
        self._verdicts: Dict[bytes, bool] = {}
        self._natural: Dict[bytes, bytes] = {}
        self._screens: Dict[str, int] = defaultdict(int)
        self.admitted = 0
        self.screened_out = 0
        #: Of :attr:`screened_out`, those dropped by a screen that is not exact
        #: (``EXACT_SCREENS``): the only ones the fallback can turn into keys.
        self.inexact_screened_out = 0
        self.verified = 0
        self.proven = 0
        self.screen_s = 0.0
        self.verify_s = 0.0
        #: Whether the last :meth:`__call__` admitted its candidate past the screen.
        self.last_admitted = True
        #: ``ScreenFallback.to_dict()`` once a sweep decided on its fallback.
        self.fallback: Optional[Dict[str, Any]] = None

    def __call__(self, candidate: bytes) -> bool:
        """Shape-2 ``verify``: screened, then the oracle's ``proven`` verdict."""
        self.last_admitted = self.prescreen([candidate])[0]
        return self.last_admitted and self.verify_admitted(candidate)

    def prescreen(self, candidates: Sequence[bytes]) -> List[bool]:
        """Admit or drop a batch; identical candidates are screened once."""
        started = time.monotonic()
        result = self._screen(candidates, count=True)
        kept = sum(result)
        self.admitted += kept
        self.screened_out += len(result) - kept
        if kept < len(result):
            self.inexact_screened_out += sum(
                not ok and not exact for ok, exact in zip(result, self._exact_flags(candidates)))
        self.screen_s += time.monotonic() - started
        return result

    def fallback_rejects(self, candidates: Sequence[bytes]) -> List[bool]:
        """Per candidate: dropped by a non-exact screen (the fallback re-tests these), uncounted."""
        return [not kept and not exact
                for kept, exact in zip(self._screen(candidates, count=False),
                                       self._exact_flags(candidates))]

    def _exact_flags(self, candidates: Sequence[bytes]) -> List[bool]:
        names: Dict[int, str] = {}
        for c in candidates:
            if len(c) not in names:
                names[len(c)] = screen_name(self._adapter.kind, self._adapter.built, len(c))
        return [names[len(c)] in EXACT_SCREENS for c in candidates]

    def _screen(self, candidates: Sequence[bytes], *, count: bool) -> List[bool]:
        by_length: Dict[int, List[bytes]] = defaultdict(list)
        for candidate in dict.fromkeys(bytes(c) for c in candidates):
            by_length[len(candidate)].append(candidate)
        admitted: Dict[bytes, bool] = {}
        for length, group in by_length.items():
            name = screen_name(self._adapter.kind, self._adapter.built, length)
            if count:
                self._screens[name] += len(group)
            admitted.update(zip(group, screen(name, self._index, group)))
        return [admitted[bytes(c)] for c in candidates]

    def verify_admitted(self, candidate: bytes) -> bool:
        """The oracle's verdict for an admitted candidate (memoized per candidate bytes)."""
        key = bytes(candidate)
        if key not in self._verdicts:
            self._bind()
            started = time.monotonic()
            self._verdicts[key] = bool(self._adapter.verify(key))
            self.verify_s += time.monotonic() - started
            self.verified += 1
            self.proven += self._verdicts[key]
            natural = _natural_key(self._adapter, key) if self._verdicts[key] else None
            if natural is not None:
                self._natural[key] = natural
        return self._verdicts[key]

    def is_memoized(self, candidate: bytes) -> bool:
        """Whether the oracle already judged *candidate* (a repeat costs no call)."""
        return bytes(candidate) in self._verdicts

    def canonical_key(self, candidate: bytes) -> Optional[bytes]:
        """The natural key bytes of a verified copy (``engine.key_identity``), else ``None``."""
        return self._natural.get(bytes(candidate))

    def _bind(self) -> None:
        if not self._bound:
            # Imported here: it loads the format registry, which importing the
            # brute-force engine (and so the builtin oracle module) must not.
            from memdiver.engine.oracle_memory import oracle_context

            self._adapter.bind_memory_context(oracle_context(runs=[(0, self._data)]))
            self._bound = True

    def stats(self) -> Dict[str, Any]:
        """The ``memory_context`` record of ``hits.json`` (counts and seconds)."""
        return {
            "oracle": self._adapter.kind,
            "memory_bytes": len(self._data),
            "screens": dict(sorted(self._screens.items())),
            "admitted": self.admitted,
            "screened_out": self.screened_out,
            **({"inexact_screened_out": self.inexact_screened_out}
               if self.inexact_screened_out else {}),
            "verified": self.verified,
            "proven": self.proven,
            "screen_s": round(self.screen_s, 3),
            "verify_s": round(self.verify_s, 3),
            **({"screen_fallback": dict(self.fallback)} if self.fallback is not None else {}),
        }


def _natural_key(adapter: Any, candidate: bytes) -> Optional[bytes]:
    """The adapter's canonicalization of its last verdict, when it differs from *candidate*."""
    hook = getattr(adapter, "canonical_key", None)
    natural = hook(candidate) if callable(hook) else None
    return bytes(natural) if natural and bytes(natural) != candidate else None


def memory_proof_adapter(oracle: OracleFn) -> Optional[Any]:
    """The format adapter behind a loaded oracle that needs a memory context, else None."""
    adapter = getattr(oracle, "__self__", oracle)
    return adapter if getattr(adapter, "needs_memory_context", False) is True else None


def bind_memory_context(oracle: OracleFn, reference_data: bytes) -> OracleFn:
    """Bind the sweep's reference memory to a memory-proof oracle; others pass through."""
    adapter = memory_proof_adapter(oracle)
    if adapter is None:
        return oracle
    return MemoryBoundOracle(adapter, reference_data)


__all__ = ["MemoryBoundOracle", "bind_memory_context", "memory_proof_adapter"]

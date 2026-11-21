"""OpenSSH ``chacha20-poly1305@openssh.com`` keys from keyscan's unverified ChaCha halves.

keyscan (``vol3plugins/linux/secrets/keyscan``) proves a ChaCha20 state by the key-stream
block cached beside it. OpenSSH's OWN ``chacha.c`` (used where the crypto library gives no
ChaCha20, e.g. OpenSSH for Windows) caches none, so its states stay ``unverified`` with the
layout ``openssh-chacha_ctx``: two constant-led states 64 bytes apart, a
``struct chachapoly_ctx { struct chacha_ctx main_ctx, header_ctx; }``. ``chachapoly_new``
keys ``main_ctx`` with bytes 0..31 of the 64-byte cipher key (``K_2``, payload) and
``header_ctx`` with bytes 32..63 (``K_1``, length), so the key the plugins prove is the half
at the LOWER address followed by the half 64 bytes above it.

Each such pair (a few per process) is checked with the memory-only ``packet-residue`` oracle
(protocol ``ssh``, mode P: a packet the 64-byte key authenticated, left in the same memory);
a proven pair is a live key. Nothing else changes: keyscan's own rows, proofs and counters
stay as they are. A bogus pair (the header half of one context and the main half of the next)
simply proves nothing.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

#: keyscan's layout of a constant-led ChaCha state 64 bytes from another one.
OPENSSH_CHACHA_LAYOUT = "openssh-chacha_ctx"
#: ``chacha_ctx`` = 16 constant + 32 key + 16 counter/nonce bytes; the next state follows.
STATE_BYTES = 64
#: The derived algorithm name of a proven pair (chain ``ks:chacha20-poly1305``).
ALGORITHM = "chacha20-poly1305"


@dataclass(frozen=True)
class HalfPair:
    """``main`` (K_2) at ``main_va``, ``header`` (K_1) at ``main_va + 64``."""

    main_va: int
    key: bytes

    @property
    def header_va(self) -> int:
        return self.main_va + STATE_BYTES


def _occurrences(hit: Mapping[str, Any]) -> List[int]:
    return [int(hit["va"])] + [int(va) for va in hit.get("copies") or ()]


def half_pairs(hits: Sequence[Mapping[str, Any]]) -> List[HalfPair]:
    """Every distinct 64-byte key from two unverified ``openssh-chacha_ctx`` halves 64 bytes
    apart (any recorded occurrence of either half), in address order."""
    halves: Dict[int, bytes] = {}
    for hit in hits:
        if (hit.get("algorithm") == "chacha20" and hit.get("proof") != "proven"
                and hit.get("layout") == OPENSSH_CHACHA_LAYOUT and not hit.get("test_vector")):
            for va in _occurrences(hit):
                halves[va] = bytes(hit["key"])
    pairs: Dict[bytes, HalfPair] = {}
    for va in sorted(halves):
        header = halves.get(va + STATE_BYTES)
        if header is not None and halves[va] != header:
            pairs.setdefault(halves[va] + header, HalfPair(va, halves[va] + header))
    return list(pairs.values())


def prove_pairs(runs: Sequence[Tuple[int, bytes]], pairs: Sequence[HalfPair],
                deadline: Optional[float]) -> Tuple[List[Tuple[HalfPair, Any]], Dict[str, Any]]:
    """``([(pair, MemoryVerdict)] proven, report)``: each pair checked by packet residue
    over *runs* until *deadline* (``time.monotonic()``; None = unlimited)."""
    from memdiver.engine import candidate_oracle as co
    from memdiver.engine.oracle_memory import oracle_context

    started = time.monotonic()
    chain = co.residue_chain(co.DEFAULT_RESIDUE_PARAMS)
    oracle = co.build_oracle(chain)
    ctx = oracle_context(runs=list(runs))
    proven: List[Tuple[HalfPair, Any]] = []
    report: Dict[str, Any] = {"pairs": len(pairs), "verified": 0, "proven": 0,
                              "oracle": chain.label, "budget_exhausted": False}
    for pair in pairs:
        if deadline is not None and time.monotonic() >= deadline:
            report["budget_exhausted"] = True
            break
        verdict = co.verify_built(oracle, chain.kind, pair.key, ctx, offset=pair.main_va)
        report["verified"] += 1
        if verdict.proven:
            proven.append((pair, verdict))
    report["proven"] = len(proven)
    report["seconds"] = round(time.monotonic() - started, 3)
    return proven, report


__all__ = ["ALGORITHM", "HalfPair", "OPENSSH_CHACHA_LAYOUT", "half_pairs",
           "prove_pairs"]

"""One verdict per heap block of a reference dump -- allocator-agnostic.

The rule, the verdict table and its LIMITATIONS are documented with the first
user of this logic, :mod:`memdiver.engine.scudo_candidates` (Android Scudo);
:mod:`memdiver.engine.winheap_candidates` (Windows segment / NT heap) applies
the same rule to Windows heap blocks. A block consensus is duck-typed: it
needs ``per_dump_chunks``, ``signatures`` (rows with ``sig``, ``user_vas``,
``content_class`` and ``mean_variance``), ``content`` (a
:class:`~memdiver.engine.heap_block_consensus.ContentAlignment` or ``None``),
``missing`` and ``ambiguous``; a block needs ``sig``, ``user_va`` and ``data``.
"""

from __future__ import annotations

import logging
from collections import Counter
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence

from memdiver.engine.heap_block_consensus import (
    CONTENT_DYNAMIC_RESIDUE,
    CONTENT_INVARIANT,
    CONTENT_SIGNATURE_UNIQUE,
)

logger = logging.getLogger("memdiver.engine.heap_block_verdicts")

__all__ = [
    "VERDICT_SIGNATURE_UNIQUE",
    "VERDICT_SIGNATURE_INVARIANT",
    "VERDICT_DYNAMIC_RESIDUE",
    "VERDICT_CONTENT_INVARIANT",
    "VERDICT_DYNAMIC_CANDIDATE",
    "VERDICT_MISSING",
    "VERDICT_EMPTY",
    "VERDICT_CONTENT_SHARED",
    "VERDICTS",
    "KEEP_VERDICTS",
    "NOT_JUDGED_VERDICTS",
    "ChunkVerdict",
    "classify_blocks",
    "verdict_funnel",
]

# --------------------------------------------------------------------------
# Verdicts. Stable strings: they are written into candidates.json and keyed
# on by tests and downstream tooling, so the wording of prose may improve but
# these may not change.
# --------------------------------------------------------------------------

VERDICT_SIGNATURE_UNIQUE = "signature_unique"
VERDICT_SIGNATURE_INVARIANT = "signature_unique_invariant"
VERDICT_DYNAMIC_RESIDUE = "dynamic_residue"
VERDICT_CONTENT_INVARIANT = "content_invariant"
VERDICT_DYNAMIC_CANDIDATE = "dynamic_candidate"
VERDICT_MISSING = "missing"
VERDICT_EMPTY = "empty"
VERDICT_CONTENT_SHARED = "content_shared"

#: Every verdict, kept ones first -- the order a funnel is reported in.
VERDICTS = (
    VERDICT_SIGNATURE_UNIQUE,
    VERDICT_DYNAMIC_RESIDUE,
    VERDICT_DYNAMIC_CANDIDATE,
    VERDICT_SIGNATURE_INVARIANT,
    VERDICT_CONTENT_INVARIANT,
    VERDICT_CONTENT_SHARED,
    VERDICT_MISSING,
    VERDICT_EMPTY,
)

#: The verdicts whose chunks become ``brute-force`` candidate regions.
KEEP_VERDICTS = frozenset({
    VERDICT_SIGNATURE_UNIQUE,
    VERDICT_DYNAMIC_RESIDUE,
    VERDICT_DYNAMIC_CANDIDATE,
})

#: Dropped because nothing could be compared -- not because it was ruled out.
NOT_JUDGED_VERDICTS = frozenset({VERDICT_MISSING})

#: Paired-row ``content_class`` -> verdict. A signature-unique row splits on
#: its variance (see :func:`_row_verdict`), the other two map directly.
_ROW_VERDICT = {
    CONTENT_DYNAMIC_RESIDUE: VERDICT_DYNAMIC_RESIDUE,
    CONTENT_INVARIANT: VERDICT_CONTENT_INVARIANT,
}


@dataclass(frozen=True)
class ChunkVerdict:
    """One reference chunk and the verdict :func:`classify_chunks` gave it.

    ``row_key`` names the aligned row the chunk was paired in -- the bare
    signature of a signature-unique row, or a ``<sig>#content:<hex>`` /
    ``<sig>#dynamic`` key -- and is ``None`` for an unpaired chunk.
    ``mean_variance`` is that row's mean per-byte variance across the dumps
    (exact, unrounded); an unpaired chunk has no cross-dump variance, so it is
    ``None`` there rather than a misleading 0.
    """

    chunk: Any
    verdict: str
    row_key: Optional[str] = None
    mean_variance: Optional[float] = None

    @property
    def kept(self) -> bool:
        return self.verdict in KEEP_VERDICTS

    @property
    def va(self) -> int:
        return self.chunk.user_va

    @property
    def length(self) -> int:
        return len(self.chunk.data)


def _row_verdict(content_class: str, mean_variance: float) -> str:
    if content_class == CONTENT_SIGNATURE_UNIQUE:
        return (VERDICT_SIGNATURE_UNIQUE if mean_variance > 0
                else VERDICT_SIGNATURE_INVARIANT)
    try:
        return _ROW_VERDICT[content_class]
    except KeyError:
        raise ValueError(f"unknown aligned-row content_class {content_class!r}") from None


def _dynamic_vas(scc: Any, dump_index: int) -> set:
    """User VAs of ``dump_index``'s dynamic candidates, over every signature.

    Read from the ``content_alignment.per_signature[*].dynamic_candidates``
    provenance, so the verdicts and the reported consensus cannot disagree
    about which chunks are dynamic. No content block (nothing was ambiguous)
    means no dynamic candidates.
    """
    out: set[int] = set()
    if scc.content is None:
        return out
    for entry in scc.content.per_signature.values():
        for cand in entry["dynamic_candidates"][dump_index]:
            out.add(int(cand["va"], 16))
    return out


def classify_blocks(
    scc: Any, dump_index: int, *, label: str, needs_content_message: str,
    log: logging.Logger = logger,
) -> List[ChunkVerdict]:
    """Give every chunk of dump ``dump_index`` exactly one verdict.

    Returns one :class:`ChunkVerdict` per chunk in
    ``scc.per_dump_chunks[dump_index]``, in that order -- a partition, so the
    verdict counts always add up to the chunks the reference holds. See the
    module docstring for the rule and its order.

    :raises ValueError: (``needs_content_message``) when ``scc`` was built
        without content alignment and has ambiguous signatures: those were
        then never compared by content, so no chunk of them could honestly be
        called dynamic, invariant or shared. (A content-aligned build with
        nothing ambiguous carries no content block either; it is accepted.)
        Also for a ``dump_index`` outside the build.
    :raises RuntimeError: when a chunk fits no verdict at all -- an
        inconsistent consensus, never a property of the data.
    """
    if scc.content is None and scc.ambiguous:
        raise ValueError(needs_content_message)
    if not 0 <= dump_index < len(scc.per_dump_chunks):
        raise ValueError(
            f"dump_index {dump_index} outside the build's "
            f"{len(scc.per_dump_chunks)} dump(s)")

    rows = {row.user_vas[dump_index]: row for row in scc.signatures}
    dynamic = _dynamic_vas(scc, dump_index)
    missing = set(scc.missing)
    ambiguous = set(scc.ambiguous)

    verdicts: List[ChunkVerdict] = []
    for chunk in scc.per_dump_chunks[dump_index]:
        row = rows.get(chunk.user_va)
        if not chunk.data:
            verdicts.append(ChunkVerdict(chunk, VERDICT_EMPTY))
        elif row is not None:
            verdicts.append(ChunkVerdict(
                chunk, _row_verdict(row.content_class, row.mean_variance),
                row_key=row.sig, mean_variance=float(row.mean_variance)))
        elif chunk.user_va in dynamic:
            verdicts.append(ChunkVerdict(chunk, VERDICT_DYNAMIC_CANDIDATE))
        elif chunk.sig in missing:
            verdicts.append(ChunkVerdict(chunk, VERDICT_MISSING))
        elif chunk.sig in ambiguous:
            # Unpaired, not dynamic: its masked content occurs in at least one
            # other dump (a repeated or partial group) -- not a per-run value.
            verdicts.append(ChunkVerdict(chunk, VERDICT_CONTENT_SHARED))
        else:
            raise RuntimeError(
                f"chunk {chunk.sig} at {chunk.user_va:#x} in dump {dump_index} "
                "is neither paired, dynamic, missing nor ambiguous -- the chunk "
                "consensus is inconsistent")
    log.info("search-reduce[%s]: dump %d: %s", label, dump_index,
                dict(Counter(v.verdict for v in verdicts)))
    return verdicts


def verdict_funnel(verdicts: Sequence[ChunkVerdict]) -> Dict[str, Dict[str, int]]:
    """``{verdict: {"chunks": n, "bytes": b}}`` for every verdict, zeros included.

    Keyed in :data:`VERDICTS` order, so a reader sees the kept buckets first
    and an empty bucket as an explicit zero rather than an absent key.
    """
    out = {v: {"chunks": 0, "bytes": 0} for v in VERDICTS}
    for cv in verdicts:
        out[cv.verdict]["chunks"] += 1
        out[cv.verdict]["bytes"] += cv.length
    return out

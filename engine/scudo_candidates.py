"""Search-space reduction over an Android Scudo heap: one verdict per chunk.

The problem this module exists to remove
----------------------------------------
``search-reduce`` reduces a POSITIONAL consensus: a Welford variance indexed
by slab position, the same region-relative offset in every dump (region keys
take ASLR out, nothing takes out what an allocator does inside a region).
An Android cold boot can move allocations to different regions and slots.
The same offset can then contain unrelated bytes in two captures. A
positional comparison can report high variance across much of the heap.

:func:`~memdiver.engine.scudo_chunk_consensus.build_chunk_consensus` already
puts the dumps' Scudo primary chunks in correspondence by allocator signature
and pointer-masked content instead of by address. This module turns that
consensus into what ``brute-force`` needs: the chunks of ONE reference dump
that can still hold a value that is freshly random in every run -- a key, a
TLS traffic secret -- and the honest bookkeeping of everything that was ruled
out or could not be judged. ``search-reduce`` then cuts the kept chunks down to
key windows by default (:mod:`memdiver.engine.chunk_window_refine`).

The rule: every chunk of the reference gets exactly one verdict
---------------------------------------------------------------
:func:`classify_chunks` partitions the reference's extracted chunks; the
verdicts below are checked in this order and the first that applies wins:

===================================  =========================================  ===============
verdict                              condition                                  kept
===================================  =========================================  ===============
:data:`VERDICT_EMPTY`                no user bytes (``malloc(0)``)              no
:data:`VERDICT_SIGNATURE_UNIQUE`     a signature-unique row, mean variance > 0  **yes**
:data:`VERDICT_SIGNATURE_INVARIANT`  a signature-unique row, variance 0         no
:data:`VERDICT_DYNAMIC_RESIDUE`      a ``<sig>#dynamic`` row                    **yes**
:data:`VERDICT_CONTENT_INVARIANT`    a ``<sig>#content:<hex>`` row              no
:data:`VERDICT_DYNAMIC_CANDIDATE`    masked content occurs in no other dump     **yes**
:data:`VERDICT_MISSING`              signature absent from some dump            no (not judged)
:data:`VERDICT_CONTENT_SHARED`       masked content recurs in another dump      no
===================================  =========================================  ===============

This reduction assumes the target value changes between runs. It drops
signature-unique chunks with zero variance and chunks with recurring
pointer-masked content. What is left is a signature-unique
chunk whose bytes vary at all, the dynamic residue (the one per-run-unique
chunk content alignment could pair) and every dynamic candidate (the per-run-
unique chunks it could not pair). Two details of that rule are deliberate:

* a chunk is listed ONCE. A dynamic-residue chunk is also one of its
  signature's ``dynamic_candidates``; reading both lists would emit it twice, so
  ``brute-force`` would test it twice and report a secret in it as two hits;
* "variance > 0" is the exact float, not the two-decimal value the provenance
  JSON carries, so a chunk in which a single byte differs is never rounded away.

LIMITATIONS (honest, and reported rather than hidden):

* a chunk whose signature is MISSING from some dump was never compared; it is
  neither kept nor ruled out but counted as not judged. One failed run (say,
  one without the TLS connection) therefore removes its signature from the
  candidates of EVERY reference -- the funnel says how many bytes that is;
* only Scudo PRIMARY chunks are seen; secondary (large) allocations, the ART
  heap and stacks are outside the scan (see ``ScudoScanScope``);
* a random 8-byte word that happens to look like a pointer is masked before
  content grouping. For uniform random data that is ~1e-9 per word, and a
  secret needs every word masked to lose its uniqueness;
* the reference dump is part of its own consensus. A held-out reference (not
  in the consensus) is a different experiment.
"""

from __future__ import annotations

import logging
from typing import List

from memdiver.engine.heap_block_verdicts import (
    KEEP_VERDICTS,
    NOT_JUDGED_VERDICTS,
    VERDICT_CONTENT_INVARIANT,
    VERDICT_CONTENT_SHARED,
    VERDICT_DYNAMIC_CANDIDATE,
    VERDICT_DYNAMIC_RESIDUE,
    VERDICT_EMPTY,
    VERDICT_MISSING,
    VERDICT_SIGNATURE_INVARIANT,
    VERDICT_SIGNATURE_UNIQUE,
    VERDICTS,
    ChunkVerdict,
    classify_blocks,
    verdict_funnel,
)
from memdiver.engine.scudo_chunk_consensus import ScudoChunkConsensus

logger = logging.getLogger("memdiver.engine.scudo_candidates")

__all__ = [
    "SCUDO_CANDIDATES_VERSION",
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
    "classify_chunks",
    "verdict_funnel",
]

#: Format version of the Scudo ``candidates.json`` summary, stamped beside the
#: chunk-consensus version it read. It counts changes to this method's output
#: and is independent of the MemDiver package version.
#: 0.2.0: a ``refinement`` block; with window refinement on (the default) the
#: regions are runs of key windows inside the kept chunks (``chunk_va`` /
#: ``chunk_offset`` / ``chunk_length``), cut for ``totals.key_sizes`` -- which
#: therefore no longer only size the window estimate, but decide the windows.
SCUDO_CANDIDATES_VERSION = "0.2.0"

#: The verdict strings, the rule and :class:`ChunkVerdict` are allocator-agnostic
#: and live in :mod:`memdiver.engine.heap_block_verdicts`; they are re-exported
#: here unchanged.


def classify_chunks(
    scc: ScudoChunkConsensus, dump_index: int,
) -> List[ChunkVerdict]:
    """Give every chunk of dump ``dump_index`` exactly one verdict.

    Returns one :class:`ChunkVerdict` per chunk in
    ``scc.per_dump_chunks[dump_index]``, in that order -- a partition, so the
    verdict counts always add up to the chunks the reference holds. See the
    module docstring for the rule and its order.

    :raises ValueError: when ``scc`` was built without content alignment
        (``content_alignment=False``) and has ambiguous signatures: those were
        then never compared by content, so no chunk of them could honestly be
        called dynamic, invariant or shared. (A content-aligned build with
        nothing ambiguous carries no content block either; it is accepted.)
        Also for a ``dump_index`` outside the build.
    :raises RuntimeError: when a chunk fits no verdict at all -- an
        inconsistent consensus, never a property of the data.
    """
    return classify_blocks(
        scc, dump_index, label="scudo", log=logger,
        needs_content_message=(
            "classify_chunks needs a content-aligned chunk consensus "
            "(build_chunk_consensus(..., content_alignment=True)); without it "
            "ambiguous signatures were never compared, so their chunks cannot "
            "be judged"))

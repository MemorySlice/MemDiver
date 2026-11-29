"""Search-space reduction over Windows heaps: one verdict per heap block.

The Windows counterpart of :mod:`memdiver.engine.scudo_candidates`: the dumps'
allocated segment-heap / NT-heap blocks are put in correspondence by block
signature and pointer-masked content
(:func:`~memdiver.engine.winheap_block_consensus.build_winheap_consensus`), and
every block of ONE reference dump then gets exactly one verdict by the same,
allocator-agnostic rule (:func:`memdiver.engine.heap_block_verdicts.classify_blocks`;
the verdict table and its limitations are documented in
:mod:`memdiver.engine.scudo_candidates`). Kept are the signature-unique blocks
that vary at all, the dynamic residue and every dynamic candidate -- the blocks
that can hold a value that is freshly random in every run.

Beyond the Scudo method's limitations:

* heap areas the parser could not decode (an NT-heap LFH subsegment whose
  blocks could not be placed -- no ``RtlpLFHKey`` and no unique per-subsegment
  first-block offset, an opaque segment-heap range, a block of unknown
  allocation state) hold no blocks here; they are reported per reference as
  ``opaque`` (areas and bytes, by reason) -- neither kept nor ruled out;
* freed blocks are outside the method (a freed key is residue, not a live
  allocation); their count is reported in the heap scan;
* a pointer stored encoded (``EncodePointer``) or in a heap-encoded header is
  not recognised by the mask (it sits outside the user bytes or does not look
  like an address), so it only shows up as variance.
"""

from __future__ import annotations

import logging
from typing import List

from memdiver.engine.heap_block_verdicts import ChunkVerdict, classify_blocks
from memdiver.engine.winheap_block_consensus import WinHeapBlockConsensus

logger = logging.getLogger("memdiver.engine.winheap_candidates")

__all__ = ["WINHEAP_CANDIDATES_VERSION", "classify_winheap_blocks"]

#: Format version of the Windows heap ``candidates.json`` summary.
WINHEAP_CANDIDATES_VERSION = "0.1.0"


def classify_winheap_blocks(
    consensus: WinHeapBlockConsensus, dump_index: int,
) -> List[ChunkVerdict]:
    """Give every heap block of dump ``dump_index`` exactly one verdict.

    A partition of ``consensus.per_dump_chunks[dump_index]``, in that order.

    :raises ValueError: when the consensus was built without content alignment
        and has ambiguous signatures, or for a ``dump_index`` outside the build.
    """
    return classify_blocks(
        consensus, dump_index, label="winheap", log=logger,
        needs_content_message=(
            "classify_winheap_blocks needs a content-aligned block consensus "
            "(build_winheap_consensus(..., content_alignment=True)); without it "
            "ambiguous signatures were never compared, so their blocks cannot "
            "be judged"))

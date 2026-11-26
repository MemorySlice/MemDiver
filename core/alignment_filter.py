"""Filter candidate offsets using an assumed alignment and block density.

The alignment and size describe the search model. A retained block
has enough candidate offsets to pass the density check.
"""

import logging
from bisect import bisect_left
from typing import Set

logger = logging.getLogger("memdiver.core.alignment_filter")


def alignment_filter(
    candidates: Set[int],
    block_size: int = 32,
    alignment: int = 16,
    density_threshold: float = 0.75,
) -> Set[int]:
    """Keep input offsets that fall within a qualifying aligned block.

    Inspect blocks of *block_size* bytes at *alignment* byte intervals.
    A block qualifies when its count of candidate bytes reaches
    ``int(block_size * density_threshold)``. Starting offsets come from
    the alignment grid across the supplied candidates.
    """
    if not candidates or block_size <= 0 or alignment <= 0:
        return set()

    # Build sorted list for efficient windowed scanning
    sorted_offsets = sorted(candidates)
    min_offset = sorted_offsets[0]
    max_offset = sorted_offsets[-1]

    # Collect all alignment-boundary block starts that could contain candidates
    first_start = (min_offset // alignment) * alignment
    last_start = (max_offset // alignment) * alignment

    # Evaluate each aligned window of block_size bytes
    result: Set[int] = set()
    min_count = int(block_size * density_threshold)
    block_start = first_start
    while block_start <= last_start:
        block_end = block_start + block_size
        lo = bisect_left(sorted_offsets, block_start)
        hi = bisect_left(sorted_offsets, block_end)
        count = hi - lo
        if count >= min_count:
            result.update(sorted_offsets[lo:hi])
            logger.debug(
                "Kept block at 0x%04x: %d/%d bytes (%.0f%%)",
                block_start, count, block_size,
                100 * count / block_size,
            )
        block_start += alignment

    return result

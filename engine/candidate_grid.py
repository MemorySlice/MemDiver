"""Enumerate or count candidate windows at aligned byte offsets.

Use the same grid for candidate evaluation and count estimates.
Start at the first stride boundary inside each region.
"""

from __future__ import annotations

from typing import Iterator, Sequence, Tuple


def iter_region_grid(
    r_start: int,
    r_end: int,
    key_sizes: Sequence[int],
    stride: int,
    dump_len: int,
) -> Iterator[Tuple[int, int]]:
    """Yield ``(offset, size)`` grid pairs for a single ``[r_start, r_end)`` region.

    Offsets start at the first multiple of ``stride`` >= ``r_start`` and step
    by ``stride``. A ``(offset, size)`` pair is yielded only when the window
    ``[offset, offset + size)`` fits entirely within both the region end and
    the overall ``dump_len``.
    """
    first_offset = ((r_start + stride - 1) // stride) * stride
    for offset in range(first_offset, r_end, stride):
        for size in key_sizes:
            end = offset + size
            if end > r_end or end > dump_len:
                continue
            yield offset, size


def count_region_grid(
    r_start: int,
    r_end: int,
    key_sizes: Sequence[int],
    stride: int,
    dump_len: int,
) -> int:
    """Count the windows that :func:`iter_region_grid` would yield.

    Calculate the count from the boundaries for each key size
    without visiting each window.
    """
    first_offset = ((r_start + stride - 1) // stride) * stride
    if first_offset >= r_end:
        return 0
    limit = min(r_end, dump_len)
    total = 0
    for size in key_sizes:
        # ``iter_region_grid`` yields ``offset`` while ``offset < r_end`` and
        # ``offset + size <= min(r_end, dump_len)``; both bounds apply.
        last_offset = min(limit - size, r_end - 1)
        if last_offset < first_offset:
            continue
        total += (last_offset - first_offset) // stride + 1
    return total

"""Calculate entropy for sliding byte windows.

Use a running fixed-point sum for the estimate. Each shift changes
the counts of only the outgoing and incoming byte values. Near a
threshold or tied maximum, callers can use the exact calculation.
It sums byte terms in the same order as the histogram calculation.
"""

import math
from typing import Optional

import numpy as np

from memdiver.core.entropy import entropy_term_lut

#: Guaranteed bound on ``|estimate - entropy_from_freq_batch|`` (bits/byte).
#: The actual error is below ~1e-12 (fixed-point rounding <= 2**-41 plus a few
#: hundred float ulps of the reference); the margin is ~1000x.
ESTIMATE_TOLERANCE = 1e-9

#: Fractional bits of the fixed-point ``c * log2(c)`` table.
_MAX_FRACTION_BITS = 44
#: Fewer fractional bits than this would endanger :data:`ESTIMATE_TOLERANCE`.
_MIN_FRACTION_BITS = 40
#: Headroom below 2**63 for the running fixed-point sums.
_INT64_BITS = 62

# Slot columns per byte position in the combined radix sort (see below).
_QUERY_BEFORE_WINDOW_END = 0
_QUERY_BEFORE_WINDOW_START = 1
_ELEMENT = 2
_SLOTS = 3


def fixed_point_bits(window: int) -> Optional[int]:
    """Return the supported fixed-point precision for *window*, or ``None``."""
    if window <= 0:
        return None
    magnitude = window * math.log2(window) + 1.0
    bits = min(_MAX_FRACTION_BITS, _INT64_BITS - math.ceil(math.log2(magnitude)))
    return bits if bits >= _MIN_FRACTION_BITS else None


def supports_estimate(window: int) -> bool:
    """Check whether :func:`sliding_entropy_estimate` meets its tolerance for *window*."""
    return fixed_point_bits(window) is not None


def _fixed_point_table(window: int, bits: int) -> np.ndarray:
    """``round(c * log2(c) * 2**bits)`` for ``c`` in ``0..window`` (int64)."""
    scale = float(1 << bits)
    return np.array([0] + [round(c * math.log2(c) * scale) for c in range(1, window + 1)],
                    dtype=np.int64)


def sliding_entropy_estimate(values: np.ndarray, window: int) -> np.ndarray:
    """Estimate entropy for each window with a step of one byte.

    Results differ from the histogram calculation by at most
    :data:`ESTIMATE_TOLERANCE` bits per byte. Return an empty array for a
    short input. Raise ``ValueError`` for an unsupported window size.
    """
    values = np.ascontiguousarray(values, dtype=np.uint8)
    bits = fixed_point_bits(window)
    if bits is None:
        raise ValueError(f"window {window} too large for the fixed-point estimate")
    num_windows = values.shape[0] - window + 1
    if num_windows <= 0:
        return np.empty(0, dtype=np.float64)
    table = _fixed_point_table(window, bits)
    sums = np.empty(num_windows, dtype=np.int64)
    sums[0] = table[np.bincount(values[:window], minlength=256)].sum()
    if num_windows > 1:
        outgoing, incoming = _sliding_counts(values, window, num_windows - 1)
        increments = np.diff(table)  # increments[k - 1] = table[k] - table[k - 1]
        deltas = increments[incoming - 1]
        deltas -= increments[outgoing - 1]
        np.cumsum(deltas, out=deltas)
        np.add(deltas, sums[0], out=sums[1:])
    return math.log2(window) - sums * (1.0 / (window * float(1 << bits)))


def _sliding_counts(values: np.ndarray, window: int, steps: int):
    """Per slide ``i`` in ``[0, steps)``: the two counts its delta needs.

    ``outgoing[i]`` = occurrences of ``values[i]`` in ``[i, i + window)``;
    ``incoming[i]`` = occurrences of ``values[j]`` in ``(j - window, j]`` for
    ``j = i + window``. Both are "elements of my byte value before position
    y" differences: every position contributes an element slot and two query
    slots (``before i + window`` carrying ``values[i]``, ``before
    j - window + 1`` carrying ``values[j]``), query slots ordered before the
    element slot of the same position. After a stable radix argsort by byte
    value, the elements preceding a slot are a prefix count; the difference
    of two such counts within one value group is the wanted occurrence count.
    """
    length = values.shape[0]
    slots = np.zeros((length, _SLOTS), dtype=np.uint8)
    slots[:, _ELEMENT] = values
    # query "before position y" for window start i = y - window
    slots[window:window + steps, _QUERY_BEFORE_WINDOW_END] = values[:steps]
    # query "before position y" for window end j = y + window - 1
    slots[1:1 + steps, _QUERY_BEFORE_WINDOW_START] = values[window:window + steps]
    order = np.argsort(slots.ravel(), kind="stable")
    element_flags = np.zeros(order.shape[0], dtype=np.int64)
    element_flags[_ELEMENT::_SLOTS] = 1
    # Elements up to and including each sorted slot: for a query slot that
    # is "elements before it"; for an element slot, one more (itself).
    through = element_flags[order]
    np.cumsum(through, out=through)
    counts = np.empty(order.shape[0], dtype=np.int64)
    counts[order] = through
    counts = counts.reshape(length, _SLOTS)
    outgoing = (counts[window:window + steps, _QUERY_BEFORE_WINDOW_END] + 1
                - counts[:steps, _ELEMENT])
    incoming = (counts[window:window + steps, _ELEMENT]
                - counts[1:1 + steps, _QUERY_BEFORE_WINDOW_START])
    return outgoing, incoming


def entropy_from_window_rows(rows: np.ndarray, total: int) -> np.ndarray:
    """Calculate entropy for each row of *total* bytes.

    Sum the nonzero histogram terms in ascending byte order to reproduce
    the floating-point result of ``entropy_from_freq_batch``.
    """
    rows = np.asarray(rows, dtype=np.uint8)
    count = rows.shape[0]
    if total == 0 or count == 0:
        return np.zeros(count, dtype=np.float64)
    ordered = np.sort(rows, axis=1)
    run_start = np.ones(ordered.shape, dtype=bool)
    run_start[:, 1:] = ordered[:, 1:] != ordered[:, :-1]
    run_end = np.ones(ordered.shape, dtype=bool)
    run_end[:, :-1] = run_start[:, 1:]
    column = np.arange(total, dtype=np.int64)
    start_column = np.maximum.accumulate(np.where(run_start, column, 0), axis=1)
    terms = np.where(run_end, entropy_term_lut(total)[column - start_column + 1], 0.0)
    columns = np.ascontiguousarray(terms.T)
    sums = columns[0].copy()
    for term in columns[1:]:  # sequential, like the reference's cumsum
        sums += term
    return -sums + 0.0

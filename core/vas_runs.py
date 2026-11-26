"""Map captured virtual-address ranges to packed-view offsets."""

from __future__ import annotations

from typing import Any, Iterator, Tuple


def vas_runs(source: Any) -> Iterator[Tuple[int, int, int]]:
    """Yield captured runs in packed-view order.

    Each tuple contains a virtual start address, byte length, and
    offset in the packed view. Use the source's run table when
    available. Otherwise derive the offsets by adding the lengths
    from its range iterator.
    """
    tabulate = getattr(source, "captured_runs", None)
    if callable(tabulate):
        # The source can hand over its run table directly. Walking
        # ``iter_ranges`` for it instead COPIES every captured byte in the
        # container to keep three integers per run.
        yield from tabulate()
        return
    is_msl = getattr(source, "format_name", "") == "msl"
    flat = 0
    for first, second, _third in source.iter_ranges():
        va = int(first)
        run = int(second) if is_msl else int(second) - va
        if run <= 0:
            continue
        yield (va, run, flat)
        flat += run


def vas_run_table(source: Any) -> Tuple[Tuple[int, int, int], ...]:
    """Materialize the captured-run table for reuse across lookups."""
    return tuple(vas_runs(source))

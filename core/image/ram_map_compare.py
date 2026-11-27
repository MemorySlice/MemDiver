"""Compare analyst-selected coordinates across two physical captures."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from memdiver.core.image.ram_map import PAGE


@dataclass(frozen=True)
class Fragment:
    """Relate a captured interval to its offset in the selected comparison range."""

    offset: int
    physical: int
    length: int


def fragments(projected, start: int, coordinate: str) -> list[Fragment]:
    """Keep only unambiguous projections for a comparison."""
    entries = {}
    for entry in projected["fragments"]:
        key = (int(entry[coordinate], 16) - start, entry["length"])
        entries.setdefault(key, set()).add(int(entry["physical"], 16))
    return [Fragment(offset, next(iter(addresses)), length)
            for (offset, length), addresses in sorted(entries.items()) if len(addresses) == 1]


def physical_fragments(runs, start: int, length: int) -> list[Fragment]:
    """Include any captured bytes inside the selected range, even partial frames."""
    end = start + length
    result = []
    for run in runs:
        lo, hi = max(run.start, start), min(run.end, end)
        if lo < hi:
            result.append(Fragment(lo - start, lo, hi - lo))
    return result


def observed_frames(db, start: int, length: int) -> set[int]:
    return {row[0] for row in db.execute("""
        SELECT DISTINCT pfn FROM mappings WHERE pfn >= ? AND pfn <= ?
    """, [start // PAGE, (start + length - 1) // PAGE]).fetchall()}


def compare_fragments(length: int, before: list[Fragment], after: list[Fragment],
                      read_before: Callable, read_after: Callable,
                      mapped_before: set[int] | None, mapped_after: set[int] | None):
    """Compare only shared captured coverage, preserving one-sided coverage."""
    boundaries = {0, length}
    for fragment in before + after:
        boundaries.add(fragment.offset)
        boundaries.add(fragment.offset + fragment.length)
        page = (fragment.physical // PAGE + 1) * PAGE
        while page < fragment.physical + fragment.length:
            boundaries.add(fragment.offset + page - fragment.physical)
            page += PAGE

    def locate(runs, begin, end):
        for item in runs:
            if item.offset <= begin and end <= item.offset + item.length:
                return item.physical + begin - item.offset
        return None

    def observed(physical, mapped):
        return None if physical is None or mapped is None else physical // PAGE in mapped

    totals = {"equal": 0, "changed": 0, "before_only": 0, "after_only": 0,
              "unavailable": 0}
    rows = []
    ends = sorted(boundaries)
    for begin, end in zip(ends, ends[1:]):
        count = end - begin
        left = locate(before, begin, end)
        right = locate(after, begin, end)
        left_bytes = read_before(left, count) if left is not None else None
        right_bytes = read_after(right, count) if right is not None else None
        if left_bytes is None:
            state = "unavailable" if right_bytes is None else "after_only"
        elif right_bytes is None:
            state = "before_only"
        else:
            changed = sum(a != b for a, b in zip(left_bytes, right_bytes, strict=True))
            state = "changed" if changed else "equal"
            totals["changed"] += changed
            totals["equal"] += count - changed
        if state not in ("equal", "changed"):
            totals[state] += count
        rows.append({
            "offset": begin,
            "length": count,
            "before_physical": hex(left) if left is not None else None,
            "after_physical": hex(right) if right is not None else None,
            "before_mapped": observed(left, mapped_before),
            "after_mapped": observed(right, mapped_after),
            "state": state,
        })
    return {"counts": totals, "rows": rows}

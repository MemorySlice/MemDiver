"""Locate current case annotation entries in a selected physical interval."""
from __future__ import annotations

from memdiver.core.image.ram_map import PAGE
from memdiver.core.location import AddressSpace


def _matching_location(db, location, start, end, length):
    finish = min(1 << 64, location.value + length)
    if location.value >= finish:
        return None
    if location.space is AddressSpace.PHYSICAL:
        lo, hi = max(start, location.value), min(end, finish)
        return (lo, hi, None) if lo < hi else None
    if location.space is not AddressSpace.PROCESS_VA or db is None:
        return None
    row = db.execute("""
        WITH candidates AS (
            SELECT va::UHUGEINT AS va, pfn::UHUGEINT * 4096 AS physical FROM mappings
            JOIN aliases ON aliases.owner = mappings.pid
            WHERE aliases.pid = ? AND va BETWEEN ? AND ? AND pfn BETWEEN ? AND ?
        ), matches AS (
            SELECT greatest(physical + greatest(va, ?::UHUGEINT) - va, lo::UHUGEINT, ?::UHUGEINT) AS beginning,
                   least(physical + least(va + 4096, ?::UHUGEINT) - va, hi::UHUGEINT, ?::UHUGEINT) AS ending,
                   va, physical
            FROM candidates JOIN captured_bytes ON lo < physical + 4096 AND hi > physical
        )
        SELECT beginning, ending, va + beginning - physical
        FROM matches WHERE beginning < ending ORDER BY beginning, va LIMIT 1
    """, [location.pid, location.value // PAGE * PAGE, (finish - 1) // PAGE * PAGE,
          start // PAGE, (end - 1) // PAGE, location.value, start, finish, end]).fetchone()
    return row


def matching_annotations(entries, capture_id, start, end, db=None, offset=0, limit=30):
    """Return bounded summaries with one matching span per annotation."""
    rows = []
    for entry in reversed(entries):
        for location in entry.locations:
            if location.capture_id not in (None, capture_id):
                continue
            span = _matching_location(db, location, start, end, entry.length or 1)
            if span is None:
                continue
            if offset:
                offset -= 1
                break
            lo, hi, va = span
            rows.append({
                "id": entry.id,
                "kind": entry.kind,
                "label": entry.label,
                "physical": hex(lo),
                "length": min(hi - lo, 1024 * 1024),
                "pid": location.pid if va is not None else None,
                "virtual": hex(va) if va is not None else None,
            })
            break
        if len(rows) > limit:
            return {"entries": rows[:limit], "more": True}
    return {"entries": rows, "more": False}

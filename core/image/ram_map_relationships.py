"""Exact frame intersections among captured process address spaces."""
from __future__ import annotations

from memdiver.core.service_errors import invalid_input


def _address_space(db, pid):
    row = db.execute("""
        SELECT spaces.pid, name, state FROM spaces
        WHERE spaces.pid = coalesce((SELECT owner FROM aliases WHERE pid = ? LIMIT 1), ?)
    """, [pid, pid]).fetchone()
    if row is None:
        raise invalid_input(f"PID {pid} is not in the mapping index.", "ram_map_unknown_pid")
    owner, name, state = row
    return {"pid": pid, "owner": owner, "name": name, "state": state}


def overlap(db, left_pid, right_pid):
    left = _address_space(db, left_pid)
    right = _address_space(db, right_pid)
    owners = [left["owner"], right["owner"]]
    counts = dict(db.execute("""
        SELECT pid, resident_frames FROM totals WHERE pid IN (?, ?)
    """, owners).fetchall())
    common = db.execute("""
        WITH shared AS (
            SELECT pfn FROM frames WHERE pid = ?
            INTERSECT SELECT pfn FROM frames WHERE pid = ?
        ), evidence AS (
            SELECT pfn, pid, list_sort(list(DISTINCT struct_pack(
                label := kind, permissions := permissions))) AS mappings
            FROM mappings SEMI JOIN shared USING (pfn)
            WHERE pid IN (?, ?) GROUP BY pfn, pid
        ), groups AS (
            SELECT a.mappings AS left_mappings, b.mappings AS right_mappings,
                   count(*) AS frames, min(pfn) AS example_pfn
            FROM evidence a JOIN evidence b USING (pfn)
            WHERE a.pid = ? AND b.pid = ?
            GROUP BY ALL
        )
        SELECT left_mappings, right_mappings, frames, example_pfn, sum(frames) OVER ()
        FROM groups ORDER BY len(list_intersect(
            list_transform(list_filter(left_mappings, lambda entry: starts_with(entry.label, '/')),
                           lambda entry: entry.label),
            list_transform(list_filter(right_mappings, lambda entry: starts_with(entry.label, '/')),
                           lambda entry: entry.label)
        )) > 0 DESC, frames DESC, example_pfn LIMIT 26
    """, owners * 3).fetchall()
    return {
        "left": {**left, "frames": counts.get(owners[0], 0)},
        "right": {**right, "frames": counts.get(owners[1], 0)},
        "shared_frames": int(common[0][4]) if common else 0,
        "same_address_space": owners[0] == owners[1],
        "more_groups": len(common) > 25,
        "groups": [{"left": lhs, "right": rhs, "frames": frames, "example_pfn": pfn}
                   for lhs, rhs, frames, pfn, _ in common[:25]],
    }

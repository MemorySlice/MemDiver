"""Case-local index of captured frames and observed user mappings."""
from __future__ import annotations

import errno
import hashlib
import json
import os
import threading
from collections import OrderedDict
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from time import sleep

import duckdb

from memdiver.core.image.adapters import PhysicalAdapter, _iter_vmas
from memdiver.core.image.context import file_sha256, get_image_context
from memdiver.core.image.context import image_context_for as _context_for
from memdiver.core.image.view_descriptor import read_view_descriptor, require_address_space
from memdiver.core.service_errors import invalid_input

PAGE = 4096
OVERVIEW_CELLS = 64


_DIGESTS: "OrderedDict[tuple, str]" = OrderedDict()
_DIGESTS_LOCK = threading.Lock()
_DIGESTS_MAX = 64


def _digest(path):
    """SHA-256 memoised in-process by (resolved path, size, mtime, inode).

    Every RAM-map GET verifies the image and profile digests. The on-disk hash
    index can miss (another home dir, a clobbered index), and a miss must not
    re-hash a multi-GB image inline per request. A changed file has a new key.
    """
    resolved = Path(path).resolve()
    stat = resolved.stat()
    key = (str(resolved), stat.st_size, stat.st_mtime_ns, stat.st_ino)
    with _DIGESTS_LOCK:
        if key in _DIGESTS:
            _DIGESTS.move_to_end(key)
            return _DIGESTS[key]
    digest = file_sha256(resolved)
    with _DIGESTS_LOCK:
        _DIGESTS[key] = digest
        while len(_DIGESTS) > _DIGESTS_MAX:
            _DIGESTS.popitem(last=False)
    return digest


def _read_descriptor(view_path):
    """``(path, descriptor)`` of a view the RAM map can read (an image view has no address space)."""
    path, descriptor = read_view_descriptor(view_path)
    require_address_space(descriptor)
    return path, descriptor


def index_path(view_path, case_dir):
    path, descriptor = _read_descriptor(view_path)
    if _digest(descriptor.image_path(path)) != descriptor.image_sha256:
        raise invalid_input("The image changed after this view was created.", "view_capture_mismatch")
    isf = descriptor.isf_path(path)
    digest = _digest(isf) if isf else None
    if descriptor.profile and descriptor.profile.sha256 and digest != descriptor.profile.sha256:
        raise invalid_input("The profile changed after this view was created.", "view_profile_mismatch")
    identity = json.dumps([4, descriptor.image_sha256, digest, str(descriptor.paging)])
    key = hashlib.sha256(identity.encode()).hexdigest()
    target = case_dir / "ram-map" / f"{key}.duckdb"
    if target.is_symlink() or target.with_suffix(".lock").is_symlink():
        raise invalid_input("The RAM map index is redirected.", "ram_map_workspace")
    return path, descriptor, target


@contextmanager
def open_index(view_path, case_dir):
    _, _, target = index_path(view_path, case_dir)
    if not target.is_file():
        raise invalid_input("Build the RAM map index first.", "ram_map_missing")
    with duckdb.connect(str(target), read_only=True) as db:
        yield db


def coverage(view_path):
    path, descriptor = _read_descriptor(view_path)
    context = get_image_context(descriptor.image_path(path), descriptor.image_sha256)
    return {
        "capture_id": descriptor.capture_id,
        "profiled": descriptor.profile is not None,
        "runs": [[hex(lo), hex(hi)] for lo, hi in _merged(
            (run.start, run.end) for run in PhysicalAdapter(context).runs())],
    }


def _merged(spans):
    """Merge overlapping or adjacent half-open intervals."""
    merged = []
    for lo, hi in sorted(spans):
        if lo >= hi:
            continue
        if merged and lo <= merged[-1][1]:
            merged[-1] = merged[-1][0], max(merged[-1][1], hi)
        else:
            merged.append((lo, hi))
    return merged


def _flush(db, rows):
    if rows:
        db.execute("""
            INSERT INTO mappings SELECT unnest(?::INTEGER[]), unnest(?::UBIGINT[]),
                unnest(?::UBIGINT[]), unnest(?::VARCHAR[]), unnest(?::VARCHAR[]),
                unnest(?::BIGINT[])
        """, list(map(list, zip(*rows))))
        rows.clear()


def _try_build_lock(handle):
    """Acquire a nonblocking worker lock, released when the handle closes."""
    if os.name == "nt":
        import msvcrt

        try:
            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError as exc:
            if exc.errno not in (errno.EACCES, errno.EAGAIN, errno.EDEADLK):
                raise
            return False
    else:
        import fcntl

        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return False
    return True


def build(view_path, case_dir, progress, cancel):
    path, descriptor, target = index_path(view_path, case_dir)
    if target.is_file():
        return {"ready": True}
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.with_suffix(".lock").open("a") as lock:
        while not target.is_file():
            _check_cancel(cancel)
            if not _try_build_lock(lock):
                progress(0, "Waiting for the active RAM map build")
                sleep(0.25)
                continue
            if not target.is_file():
                _build_index(path, descriptor, target, progress, cancel)
            break
    return {"ready": True}


def _check_cancel(cancel):
    if cancel():
        raise invalid_input("RAM map build cancelled.", "cancelled")


def _build_index(path, descriptor, target, progress, cancel):
    from memdiver.vol3plugins.memdiver.frames import member_frames
    from volatility3.framework.exceptions import InvalidAddressException
    from volatility3.plugins.linux.pslist import PsList

    context = _context_for(descriptor, path)
    if not context.has_kernel:
        raise invalid_input("Resolve a Linux kernel profile before indexing mappings.", "profile_required")

    with TemporaryDirectory(dir=target.parent) as directory:
        temporary = os.path.join(directory, "index.duckdb")
        with duckdb.connect(temporary) as db:
            db.execute("CREATE TABLE spaces(pid INTEGER, name VARCHAR, state VARCHAR)")
            db.execute("CREATE TABLE aliases(owner INTEGER, pid INTEGER)")
            db.execute("CREATE TABLE walk_notes(pid INTEGER, reason VARCHAR)")
            db.execute("CREATE TABLE mappings(pid INTEGER, va UBIGINT, pfn UBIGINT, kind VARCHAR, permissions VARCHAR, leaf BIGINT)")
            db.execute("CREATE TABLE captured(lo UBIGINT, hi UBIGINT)")
            db.execute("CREATE TABLE captured_bytes(lo UHUGEINT, hi UHUGEINT)")
            runs = _merged((run.start, run.end) for run in PhysicalAdapter(context).runs())
            for lo, hi in runs:
                db.execute("INSERT INTO captured_bytes VALUES (?, ?)", [lo, hi])
                low, high = (lo + PAGE - 1) // PAGE, hi // PAGE
                if high > low:
                    db.execute("INSERT INTO captured VALUES (?, ?)", [low, high])
            tasks = list(PsList.list_tasks(context.context, context.kernel.name))
            owners = {}
            for index, task in enumerate(tasks):
                _check_cancel(cancel)
                pid = int(task.pid)
                try:
                    name = str(task.comm.cast("string", max_length=16, errors="replace"))
                except InvalidAddressException:
                    name = f"PID {pid}"
                rows = []
                reason = None

                def mark_incomplete():
                    nonlocal reason
                    reason = "incomplete_page_table_walk"

                try:
                    mm = int(task.mm)
                    if not mm:
                        continue
                    owner = owners.setdefault(mm, pid)
                    db.execute("INSERT INTO aliases VALUES (?, ?)", [owner, pid])
                    if owner != pid:
                        continue
                    progress(index / max(1, len(tasks)), f"Indexing {name} ({pid})")
                    layer_name = task.add_process_layer()
                    if layer_name is None:
                        db.execute("INSERT INTO spaces VALUES (?, ?, 'partial')", [pid, name])
                        db.execute("INSERT INTO walk_notes VALUES (?, 'process_layer_unavailable')", [pid])
                        continue
                    layer = context.context.layers[layer_name]
                    walked = member_frames(layer, _iter_vmas(context, task), mark_incomplete)
                    for scanned, (vma, frame) in enumerate(walked):
                        if scanned % 4096 == 0:
                            _check_cancel(cancel)
                        if frame.pfn is not None:
                            rows.append((pid, frame.va, frame.pfn, vma.name, vma.protection, frame.page_size))
                        if len(rows) >= 4096:
                            _check_cancel(cancel)
                            _flush(db, rows)
                except InvalidAddressException:
                    reason = "unreadable_process_metadata"
                _flush(db, rows)
                state = "partial" if reason else "observed"
                db.execute("INSERT INTO spaces VALUES (?, ?, ?)", [pid, name, state])
                if reason:
                    db.execute("INSERT INTO walk_notes VALUES (?, ?)", [pid, reason])
            db.execute("""
                CREATE TABLE frames AS
                SELECT DISTINCT pid, pfn FROM mappings
                WHERE EXISTS (SELECT 1 FROM captured WHERE pfn >= lo AND pfn < hi)
                ORDER BY pfn, pid
            """)
            db.execute("""
                CREATE TABLE totals AS
                WITH counts AS (SELECT pfn, count(*) AS mappers FROM frames GROUP BY pfn)
                SELECT pid, count(*) AS resident_frames, count(*) FILTER (WHERE mappers = 1)
                    AS single_mapper_frames, sum(1.0 / mappers) AS proportional_frames
                FROM frames JOIN counts USING (pfn) GROUP BY pid
            """)
            end_frame = (max((hi for _, hi in runs), default=0) + PAGE - 1) // PAGE
            width = max(1, (end_frame + OVERVIEW_CELLS - 1) // OVERVIEW_CELLS)
            _check_cancel(cancel)
            materialize_overview(db, width)
        _check_cancel(cancel)
        if index_path(str(path), target.parent.parent)[2] != target:
            raise invalid_input("The image inputs changed during indexing.", "ram_map_inputs_changed")
        os.replace(temporary, target)


def materialize_overview(db, width):
    """Persist the default grid so reopening a large image avoids a full scan."""
    db.execute("CREATE TABLE overview_layout AS SELECT ?::UBIGINT AS width", [width])
    db.execute("""
        CREATE TABLE overview_rows AS
        WITH counted AS (
            SELECT pid, pfn, count(*) OVER (PARTITION BY pfn) AS mappers FROM frames
        )
        SELECT pid, pfn // ? AS cell, count(*) AS mapped_count,
               count(*) FILTER (WHERE mappers = 1) AS single_count
        FROM counted GROUP BY pid, cell
    """, [width])
    db.execute("""
        CREATE TABLE overview_union AS
        SELECT pfn // ? AS cell, count(DISTINCT pfn) AS mapped_count FROM frames GROUP BY cell
    """, [width])


def _overview_available(db, start, width, buckets):
    if start != 0 or buckets != OVERVIEW_CELLS:
        return False
    available = db.execute("""
        SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_name = 'overview_layout')
    """).fetchone()[0]
    return available and db.execute("SELECT width FROM overview_layout").fetchone()[0] == width


def viewport(db, start, width, buckets, offset, search, sharing="all"):
    spaces = db.execute("""
        SELECT pid, name, state, coalesce(resident_frames, 0),
               coalesce(single_mapper_frames, 0), coalesce(proportional_frames, 0)
        FROM spaces LEFT JOIN totals USING (pid)
        WHERE contains(lower(name), lower(?)) OR contains(cast(pid AS VARCHAR), ?)
        ORDER BY proportional_frames DESC NULLS LAST, pid
        LIMIT 40 OFFSET ?
    """, [search, search, offset]).fetchall()
    end = start + buckets * width
    captured = db.execute("SELECT lo, hi FROM captured WHERE hi > ? AND lo < ?", [start, end]).fetchall()
    coverage_counts = [
        sum(max(0, min(high, cell + width) - max(low, cell)) for low, high in captured)
        for cell in range(start, end, width)
    ]
    ids = [row[0] for row in spaces]
    if _overview_available(db, start, width, buckets):
        counts = db.execute("""
            SELECT pid, cell, count FROM (
                SELECT pid, cell, CASE ?
                    WHEN 'single' THEN single_count
                    WHEN 'multiple' THEN mapped_count - single_count
                    ELSE mapped_count END AS count
                FROM overview_rows WHERE pid IN (SELECT unnest(?::INTEGER[]))
            ) WHERE count > 0
        """, [sharing, ids]).fetchall()
        union = db.execute("SELECT cell, mapped_count FROM overview_union").fetchall()
    else:
        if sharing == "all":
            counts = db.execute("""
                SELECT pid, (pfn - ?) // ? AS cell, count(*) FROM frames
                WHERE pfn >= ? AND pfn < ? AND pid IN (SELECT unnest(?::INTEGER[]))
                GROUP BY pid, cell
            """, [start, width, start, end, ids]).fetchall()
        else:
            counts = db.execute("""
                WITH visible AS (
                    SELECT pid, pfn, count(*) OVER (PARTITION BY pfn) AS mappers
                    FROM frames WHERE pfn >= ? AND pfn < ?
                )
                SELECT pid, (pfn - ?) // ? AS cell, count(*) FROM visible
                WHERE pid IN (SELECT unnest(?::INTEGER[])) AND (mappers = 1) = ?
                GROUP BY pid, cell
            """, [start, end, start, width, ids, sharing == "single"]).fetchall()
        union = db.execute("""
            SELECT (pfn - ?) // ? AS cell, count(DISTINCT pfn) FROM frames
            WHERE pfn >= ? AND pfn < ? GROUP BY cell
        """, [start, width, start, end]).fetchall()
    partial = db.execute("SELECT count(*) FROM spaces WHERE state = 'partial'").fetchone()[0]
    notes = db.execute("""
        SELECT pid, reason FROM walk_notes WHERE pid IN (SELECT unnest(?::INTEGER[]))
    """, [ids]).fetchall()
    return {"spaces": spaces, "captured": coverage_counts, "counts": counts, "union": union,
            "partial_spaces": partial, "walk_notes": notes}


def inspect(db, pfn, offset=0):
    mappings = db.execute("""
        SELECT aliases.pid, va, kind, permissions, leaf FROM mappings
        JOIN aliases ON aliases.owner = mappings.pid
        WHERE pfn = ? ORDER BY aliases.pid, va LIMIT 101 OFFSET ?
    """, [pfn, offset]).fetchall()
    return {
        "physical": hex(pfn * PAGE),
        "more": len(mappings) > 100,
        "mappings": [[pid, hex(va), kind, perms, leaf]
                     for pid, va, kind, perms, leaf in mappings[:100]],
    }


def project(db, pid, start, length):
    """Resolve a bounded virtual range to captured physical fragments."""
    end = start + length
    rows = db.execute("""
        WITH selected AS (
            SELECT DISTINCT va, pfn::UHUGEINT * 4096 AS physical
            FROM mappings JOIN aliases ON aliases.owner = mappings.pid
            WHERE aliases.pid = ? AND va >= ? AND va <= ?
        )
        SELECT va, physical, greatest(lo, physical), least(hi, physical + 4096)
        FROM selected JOIN captured_bytes ON lo < physical + 4096 AND hi > physical
        ORDER BY va, physical, lo
    """, [pid, start // PAGE * PAGE, (end - 1) // PAGE * PAGE]).fetchall()
    fragments = []
    covered = []
    for va, physical, captured_lo, captured_hi in rows:
        lo = max(start, va + captured_lo - physical)
        hi = min(end, va + captured_hi - physical)
        if lo >= hi:
            continue
        covered.append((lo, hi))
        fragments.append({"virtual": hex(lo), "physical": hex(physical + lo - va),
                          "length": hi - lo})
    return {"fragments": fragments, "covered_bytes": sum(hi - lo for lo, hi in _merged(covered)),
            "requested_bytes": length}


def physical_fragments(db, start, length):
    end = start + length
    runs = db.execute("""
        SELECT greatest(lo, ?), least(hi, ?) FROM captured_bytes
        WHERE lo < ? AND hi > ? ORDER BY lo
    """, [start, end, end, start]).fetchall()
    fragments = []
    for lo, hi in runs:
        while lo < hi:
            page_end = min((lo // PAGE + 1) * PAGE, hi)
            fragments.append({"physical": hex(lo), "length": page_end - lo})
            lo = page_end
    return {"fragments": fragments, "covered_bytes": sum(item["length"] for item in fragments),
            "requested_bytes": length}


def page_bytes(view_path, pfn):
    path, descriptor = _read_descriptor(view_path)
    context = get_image_context(descriptor.image_path(path), descriptor.image_sha256)
    adapter = PhysicalAdapter(context)
    start = pfn * PAGE
    segments = []
    for run_lo, run_hi in _merged((run.start, run.end) for run in adapter.runs()):
        lo, hi = max(start, run_lo), min(start + PAGE, run_hi)
        if hi > lo:
            segments.append({"address": hex(lo), "bytes": adapter.read(lo, hi - lo).hex()})
    return segments


def finding_attribution(db, projected, pid):
    """Mark which captured fragments are observed in the selected address space."""
    if pid is None:
        return projected
    pfns = sorted({int(part["physical"], 16) // PAGE for item in projected for part in item["fragments"]})
    observed = {pfn for (pfn,) in db.execute("""
        SELECT DISTINCT pfn FROM mappings
        WHERE pid = (SELECT owner FROM aliases WHERE pid = ? LIMIT 1)
          AND pfn IN (SELECT unnest(?::UBIGINT[]))
    """, [pid, pfns]).fetchall()}
    return [{**item, "fragments": [
        {**part, "mapped": int(part["physical"], 16) // PAGE in observed}
        for part in item["fragments"]
    ]} for item in projected]

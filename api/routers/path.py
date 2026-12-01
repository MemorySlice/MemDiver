"""Inspect server paths and discover capture inputs."""

from __future__ import annotations

import logging
import os
from collections import deque
from itertools import islice
from pathlib import Path
from typing import Literal

from fastapi import APIRouter, Query
from pydantic import BaseModel, Field

from memdiver.api.path_policy import admit_read_path, clamp_parent, default_browse_root
from memdiver.core.discovery import RunDiscovery
from memdiver.core.image.staging import is_image_archive

logger = logging.getLogger("memdiver.api.routers.path")

router = APIRouter()

_DUMP_EXTENSIONS = {".dump", ".msl"}
_MEMORY_EXTENSIONS = _DUMP_EXTENSIONS | {".raw", ".bin", ".core", ".dmp", ".lime", ".avml", ".mem", ".img", ".vmem", ".vmcore", ".mdview"}
_MAX_CHILDREN = 5000


@router.get("/info")
def path_info(path: str, detect_memory_kind: bool = False):
    """Detect whether a path is a file or directory and gather metadata."""
    p = Path(path)
    if not p.exists():
        return {
            "exists": False,
            "is_file": False,
            "is_directory": False,
            "file_size": 0,
            "extension": "",
            "has_keylog": False,
            "dump_count": 0,
            "detected_mode": "unknown",
        }

    is_file = p.is_file()
    is_dir = p.is_dir()

    result = {
        "exists": True,
        "is_file": is_file,
        "is_directory": is_dir,
        "file_size": p.stat().st_size if is_file else 0,
        "extension": p.suffix.lower() if is_file else "",
        "has_keylog": False,
        "dump_count": 0,
        "detected_mode": "unknown",
    }

    if is_file:
        result["detected_mode"] = "single_file"
        result["mtime_ns"] = str(p.stat().st_mtime_ns)
        if detect_memory_kind:
            with p.open("rb") as handle:
                header = handle.read(8)
            if header == b"MEMSLICE":
                result.update(memory_kind="dump", memory_format="msl")
            elif header[:4] in (b"LiME", b"EMiL") or p.suffix.lower() == ".lime" or is_image_archive(p):
                result["memory_kind"] = "image"
            elif header.startswith(b"MDMP") or p.suffix.lower() == ".msl":
                result["memory_kind"] = "dump"
            else:
                result["memory_kind"] = "ambiguous"
        return result

    if is_dir:
        if detect_memory_kind:
            from memdiver.core.image.capture_folder import capture_images

            images, truncated = capture_images(p)
            result["image_count"] = len(images)
            result["image_count_truncated"] = truncated
        dump_count = 0
        has_keylog = False
        has_run_dirs = False
        has_nested_run_dirs = False

        # Single pass over children (capped to prevent unbounded scan)
        for child in islice(p.iterdir(), _MAX_CHILDREN):
            if child.is_file():
                if child.suffix.lower() in _DUMP_EXTENSIONS:
                    dump_count += 1
                if child.name == "keylog.csv":
                    has_keylog = True
            elif child.is_dir():
                if "_run_" in child.name:
                    has_run_dirs = True
                for grandchild in islice(child.iterdir(), _MAX_CHILDREN):
                    if grandchild.is_file():
                        if grandchild.suffix.lower() in _DUMP_EXTENSIONS:
                            dump_count += 1
                        if grandchild.name == "keylog.csv":
                            has_keylog = True
                    elif grandchild.is_dir() and "_run_" in grandchild.name:
                        has_nested_run_dirs = True

        result["has_keylog"] = has_keylog
        result["dump_count"] = dump_count

        if has_run_dirs:
            result["detected_mode"] = "run_directory"
        elif has_nested_run_dirs:
            result["detected_mode"] = "dataset"
        elif dump_count > 0:
            result["detected_mode"] = "run_directory"
        else:
            result["detected_mode"] = "dataset"

    return result


_BROWSE_MAX_ENTRIES = 500


@router.get("/browse")
def browse_directory(
    path: str | None = None,
    all_files: bool = False,
    memory_files: bool = False,
    sort_by: Literal["name", "size", "modified"] = "name",
    sort_order: Literal["asc", "desc"] = "asc",
):
    """List directory entries for the file browser.

    By default, include recognized dump files. Set ``memory_files``
    to include other supported capture formats and archives, or
    ``all_files`` to include every file. The entry count is capped.
    """
    # Without a path the browser opens on $HOME -- or, when the opt-in
    # read-path sandbox is on and $HOME is outside it, on the first allowed
    # root (see api/path_policy.py). An explicit ``path`` has already been
    # admitted by the router-level policy dependency.
    p = Path(path) if path else default_browse_root()

    if not p.exists():
        return {"error": "Path does not exist", "entries": []}

    if not p.is_dir():
        return {"error": "Path is not a directory", "entries": []}

    current = str(p.resolve())
    # ``parent`` is null at the filesystem root AND at a sandbox boundary, so
    # the FileBrowser's "up" control stops where the policy would refuse.
    parent = clamp_parent(p)

    extensions = _MEMORY_EXTENSIONS if memory_files else _DUMP_EXTENSIONS
    dirs: list[dict] = []
    files: list[dict] = []
    try:
        for child in p.iterdir():
            try:
                if child.is_dir():
                    dirs.append({
                        "name": child.name,
                        "path": str(child.resolve()),
                        "is_dir": True,
                        "size": 0,
                        "modified_at": child.stat().st_mtime,
                        "extension": "",
                    })
                elif child.is_file() and (all_files or child.suffix.lower() in extensions or (memory_files and is_image_archive(child))):
                    metadata = child.stat()
                    files.append({
                        "name": child.name,
                        "path": str(child.resolve()),
                        "is_dir": False,
                        "size": metadata.st_size,
                        "modified_at": metadata.st_mtime,
                        "extension": child.suffix.lower(),
                    })
            except (PermissionError, FileNotFoundError):
                continue
    except PermissionError:
        return {"error": "Permission denied", "entries": []}

    descending = sort_order == "desc"
    for group in (dirs, files):
        group.sort(key=lambda e: (e["name"].lower(), e["name"]),
                   reverse=sort_by == "name" and descending)
    if sort_by == "size":
        files.sort(key=lambda e: e["size"], reverse=descending)
    elif sort_by == "modified":
        for group in (dirs, files):
            group.sort(key=lambda e: e["modified_at"], reverse=descending)
    entries = (dirs + files)[:_BROWSE_MAX_ENTRIES]

    return {"current": current, "parent": parent, "entries": entries}


# ---------------------------------------------------------------------------
# GET /api/path/discover-dumps
# ---------------------------------------------------------------------------

# Neither sibling endpoint can answer "what dumps live under this corpus root".
# ``/info`` and ``/browse`` are single-level, and ``/api/dataset/runs`` is
# depth <= 1, while a corpus keeps its runs three to four levels down. Hence a
# recursive walk -- which is only safe with hard bounds, because it is pointed
# at research datasets holding multi-GB dumps.

# Results returned in one response. Shares ``_BROWSE_MAX_ENTRIES`` because it
# feeds the same kind of UI list, so the two surfaces stay comparable.
_DISCOVER_MAX_RESULTS = _BROWSE_MAX_ENTRIES

# Files stat'ed, and directories entered, during the walk. Both are multiples of
# the per-directory ``_MAX_CHILDREN`` rather than invented numbers: a recursive
# sweep legitimately crosses many directories, so its budget is that of a single
# directory scaled up. The multipliers are sized so a real corpus (the local one
# is ~19k dumps, each run carrying a handful of sidecars) finishes rather than
# truncates, while a wrong turn into something like ``node_modules`` still stops
# in well under a second. Tripping either budget reports ``truncated`` -- a
# partial answer the analyst can see is partial beats a request that never
# returns.
_DISCOVER_MAX_FILES = _MAX_CHILDREN * 20

_DISCOVER_MAX_DIRS = _MAX_CHILDREN * 10


def _requested_kinds(kinds: list[str] | None) -> set[str]:
    """Read dump kinds from repeated or comma-separated query values."""
    if kinds is None:
        return set()
    out = {
        part.strip().lower()
        for raw in kinds
        for part in raw.split(",")
        if part.strip()
    }
    return out


def _walk_dump_files(root: Path, recursive: bool) -> tuple[list[dict], bool]:
    """Walk the directory for dump files within the discovery limits.

    Do not follow child directory symlinks. Report whether a walk
    limit stopped enumeration.
    """
    entries: list[dict] = []
    capped = False
    files_seen = 0
    dirs_seen = 0

    # A directory can be reached twice through a bind mount or a directory
    # hardlink even with ``followlinks`` off, which would walk forever. Keying
    # on the real (device, inode) pair makes re-entry impossible.
    visited: set[tuple[int, int]] = set()
    queue: deque[Path] = deque([root])

    while queue:
        current = queue.popleft()
        try:
            key = current.stat()
        except OSError:
            continue
        ident = (key.st_dev, key.st_ino)
        if ident in visited:
            continue
        visited.add(ident)

        dirs_seen += 1
        if dirs_seen > _DISCOVER_MAX_DIRS:
            capped = True
            break

        try:
            with os.scandir(current) as it:
                for entry in it:
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            # Dot-directories hold caches and VCS metadata, never
                            # corpus runs, and are where an unbounded walk goes
                            # to die.
                            if recursive and not entry.name.startswith("."):
                                queue.append(Path(entry.path))
                            continue
                        if not entry.is_file(follow_symlinks=False):
                            # Symlinks to files carry no loop risk, but a dump
                            # reached twice under two names would be counted
                            # twice, which the consensus view reads as two dumps.
                            continue
                    except OSError:
                        continue

                    files_seen += 1
                    if files_seen > _DISCOVER_MAX_FILES:
                        capped = True
                        break

                    candidate = Path(entry.path)
                    # The single admission rule, shared with discovery. It is
                    # pure filename parsing, so no dump contents are read.
                    dump = RunDiscovery.dump_file_for(candidate)
                    if dump is None:
                        continue
                    try:
                        stat = entry.stat()
                        size = stat.st_size
                        mtime_ns = str(stat.st_mtime_ns)
                    except OSError:
                        size = 0
                        mtime_ns = None
                    entries.append({
                        "path": str(candidate),
                        "kind": dump.kind,
                        "size": size,
                        "run": candidate.parent.name,
                        "mtime_ns": mtime_ns,
                    })
        except (PermissionError, OSError):
            # An unreadable directory is skipped, not fatal: a corpus often
            # sits beside system directories the server cannot enter.
            pass

        if capped:
            break

    return entries, capped


@router.get("/discover-dumps")
def discover_dumps(
    path: str,
    kinds: list[str] | None = Query(default=None),
    recursive: bool = True,
    limit: int = _DISCOVER_MAX_RESULTS,
):
    """Find and count dump files below a directory.

    Filter returned entries by kind. The counts by kind describe
    all discovered entries. The result reports a capped walk or
    result list with ``truncated``. Invalid paths return an error body.
    """
    empty = {"dumps": [], "total": 0, "truncated": False, "counts_by_kind": {}}

    p = Path(path) if path else default_browse_root()
    if not p.exists():
        return {"error": "Path does not exist", **empty}
    if not p.is_dir():
        return {"error": "Path is not a directory", **empty}

    discovered, capped = _walk_dump_files(p, recursive)

    # Counted over EVERYTHING discovered, before the kinds filter: the UI paints
    # these as "msl(31) gcore(8) gdb_raw(8)" checkboxes, so filtering first would
    # make the counts of the unselected kinds disappear.
    counts_by_kind: dict[str, int] = {}
    for entry in discovered:
        counts_by_kind[entry["kind"]] = counts_by_kind.get(entry["kind"], 0) + 1

    wanted = _requested_kinds(kinds) or {"msl"}
    selected = [e for e in discovered if e["kind"] in wanted]

    # Sorted BEFORE the limit is applied, so a truncated response is still the
    # deterministic prefix of the same list -- the N-dump consensus alignment
    # downstream pairs dumps positionally and would silently mis-pair otherwise.
    selected.sort(key=lambda e: e["path"])

    capacity = max(1, min(limit, _DISCOVER_MAX_RESULTS))
    truncated = capped or len(selected) > capacity

    return {
        "dumps": selected[:capacity],
        "total": len(selected),
        "truncated": truncated,
        "counts_by_kind": counts_by_kind,
    }


class CapturePreflightRequest(BaseModel):
    paths: list[str] = Field(min_length=1, max_length=_DISCOVER_MAX_RESULTS)


@router.post("/capture-preflight")
def capture_preflight(body: CapturePreflightRequest):
    """Check the selected dump files using the same region keys as consensus."""
    from memdiver.core.capture_preflight import check_process_captures

    return check_process_captures([admit_read_path(path) for path in body.paths])

"""Per-run export directories of ``vol3 exec-view``.

A plugin run with ``--export`` writes files (a key log, ``dmsetup`` lines,
``wireguard.json``...) into vol's ``-o`` directory. When the caller names no
``out_dir``, the server gives the run its own directory under
``<memdiver home>/exports/<run id>/`` and lists what the run wrote, so a client
can download the files without knowing a server path. Downloads resolve only
files directly inside one run's directory: no traversal, no symlinks.

Each new run first prunes the older ones: a run directory untouched for
:data:`EXPORT_MAX_AGE_S` goes, and then the oldest go until the rest fit within
:data:`EXPORT_MAX_TOTAL_BYTES`. Only directories named like a generated run id are
ever removed.

Refusals (``CapabilityError`` codes): ``vol3.export.bad_run`` (400, a run id or
file name that is not a plain name) and ``vol3.export.not_found`` (404).
"""

from __future__ import annotations

import re
import shutil
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import quote

from memdiver.core.service_errors import CapabilityError, ErrorCategory

BAD_RUN = "vol3.export.bad_run"
NOT_FOUND = "vol3.export.not_found"
#: Route prefix of the download route (``api/routers/vol3.py``).
DOWNLOAD_PREFIX = "/api/vol3/exports"
_RUN_ID = re.compile(r"^[0-9a-f]{32}$")
#: A run directory older than this is pruned when the next run starts.
EXPORT_MAX_AGE_S = 7 * 24 * 3600
#: The exports of all runs are pruned, oldest first, to stay within this size.
EXPORT_MAX_TOTAL_BYTES = 2 * 1024 ** 3
#: A run directory younger than this is never pruned (safety net beside the active marker).
EXPORT_MIN_AGE_S = 3600
_ACTIVE_SUFFIX = ".active"


def exports_root() -> Path:
    from memdiver.core.constants import memdiver_home

    return memdiver_home() / "exports"


def _run_directories(root: Path) -> List[Path]:
    """The generated-id directories of *root* (never a symlink, never anything else)."""
    return [d for d in root.iterdir()
            if _RUN_ID.match(d.name) and d.is_dir() and not d.is_symlink()]


def _tree_bytes(directory: Path) -> int:
    return sum(p.stat().st_size for p in directory.rglob("*") if p.is_file() and not p.is_symlink())


def _active_marker(directory: Path) -> Path:
    """The marker beside a run directory (not inside it, so it is never listed as an export)."""
    return directory.with_name(directory.name + _ACTIVE_SUFFIX)


def _is_protected(directory: Path, mtime: float, stamp: float) -> bool:
    """A run still being written: young, or flagged active and not abandoned for the max age."""
    if stamp - mtime < EXPORT_MIN_AGE_S:
        return True
    return _active_marker(directory).exists() and stamp - mtime <= EXPORT_MAX_AGE_S


def finish_export_run(directory: Path) -> None:
    """Mark a run done, so a later prune may remove its directory."""
    _active_marker(directory).unlink(missing_ok=True)


def prune_exports(now: Optional[float] = None) -> None:
    """Remove run directories past :data:`EXPORT_MAX_AGE_S`, then the oldest above the size cap.

    Runs still active (see :func:`new_export_run`) and runs younger than
    :data:`EXPORT_MIN_AGE_S` are never removed. Best effort: a directory that
    cannot be read or removed is left alone.
    """
    root = exports_root()
    if not root.is_dir():
        return
    stamp = time.time() if now is None else now
    runs = sorted(((d.stat().st_mtime, d) for d in _run_directories(root)), key=lambda r: r[0])
    kept = []
    for mtime, directory in runs:
        if stamp - mtime > EXPORT_MAX_AGE_S and not _is_protected(directory, mtime, stamp):
            shutil.rmtree(directory, ignore_errors=True)
            _active_marker(directory).unlink(missing_ok=True)
        else:
            kept.append((mtime, directory))
    total = sum(_tree_bytes(d) for _, d in kept)
    for mtime, directory in kept:
        if total <= EXPORT_MAX_TOTAL_BYTES:
            break
        if _is_protected(directory, mtime, stamp):
            continue
        total -= _tree_bytes(directory)
        shutil.rmtree(directory, ignore_errors=True)


def new_export_run() -> "tuple[str, Path]":
    """``(run id, directory)`` of a fresh, empty export directory.

    Older runs are pruned first (:func:`prune_exports`), so the new one is never removed.
    The run is marked active until :func:`finish_export_run`, so another run's
    prune cannot delete it while ``vol`` writes into it.
    """
    try:
        prune_exports()
    except OSError:
        pass  # pruning is housekeeping; it never blocks a run
    run_id = uuid.uuid4().hex
    directory = exports_root() / run_id
    directory.mkdir(parents=True, exist_ok=False)
    _active_marker(directory).touch()
    return run_id, directory


def _exported_files(directory: Path) -> List[Path]:
    return sorted(p for p in directory.iterdir() if p.is_file() and not p.is_symlink())


def _listing(run_id: str, path: Path) -> Dict[str, Any]:
    return {"name": path.name, "size": path.stat().st_size,
            "download_url": f"{DOWNLOAD_PREFIX}/{run_id}/{quote(path.name, safe='')}"}


def list_exports(run_id: str, directory: Path) -> List[Dict[str, Any]]:
    """``[{name, size, download_url}]`` of the files a run wrote into *directory*."""
    try:
        return [_listing(run_id, p) for p in _exported_files(directory)]
    except FileNotFoundError:  # the directory was removed under the run
        return []


def discard_if_empty(directory: Path) -> None:
    """Remove a run directory that received no file (nothing to download)."""
    try:
        empty = not _exported_files(directory)
    except FileNotFoundError:
        return
    if empty:
        shutil.rmtree(directory, ignore_errors=True)


def _refusal(message: str, code: str, category: ErrorCategory) -> CapabilityError:
    return CapabilityError(message, category=category, code=code)


def resolve_export(run_id: str, name: str) -> Path:
    """The file *name* of export run *run_id*, or a refusal.

    The run id must be a generated id, the name a plain file name, and the file a
    regular file (not a symlink) whose real parent is the run's own directory.
    """
    if not _RUN_ID.match(run_id or ""):
        raise _refusal("not an export run id", BAD_RUN, ErrorCategory.INVALID_INPUT)
    if not name or name in (".", "..") or "/" in name or "\\" in name or "\0" in name:
        raise _refusal("not a plain file name", BAD_RUN, ErrorCategory.INVALID_INPUT)
    directory = (exports_root() / run_id).resolve()
    path = directory / name
    if path.is_symlink() or not path.is_file() or path.resolve().parent != directory:
        raise _refusal(f"no export {name!r} in run {run_id}", NOT_FOUND, ErrorCategory.NOT_FOUND)
    return path


__all__ = ["BAD_RUN", "EXPORT_MAX_AGE_S", "EXPORT_MAX_TOTAL_BYTES", "NOT_FOUND",
           "discard_if_empty", "list_exports", "new_export_run", "prune_exports",
           "resolve_export"]

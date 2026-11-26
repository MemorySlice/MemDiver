"""Prune upload files by modification time after a write."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Optional, Tuple

logger = logging.getLogger("memdiver.api.storage_quota")


def prune_dir_to_quota(
    directory: Path,
    quota_bytes: int,
    *,
    keep: Path,
    label: str = "file",
    suffixes: Optional[Tuple[str, ...]] = None,
) -> None:
    """Remove the oldest matching files to reduce the directory's size.

    Count matching files by size and remove them in modification-time
    order. Retain *keep* even if the directory stays over quota.
    Skip concurrently removed files. A nonpositive quota disables
    pruning. Use *suffixes* to select which files to count and remove.
    """
    if quota_bytes <= 0:
        return
    # Snapshot (mtime, size, path) tolerantly: a file vanishing here or below
    # (a concurrent upload/prune) is simply skipped, never fatal.
    stats = []
    for p in directory.iterdir():
        try:
            st = p.stat()
        except FileNotFoundError:
            continue
        if not p.is_file():
            continue
        if suffixes is not None and p.suffix.lower() not in suffixes:
            continue
        stats.append((st.st_mtime, st.st_size, p))
    total = sum(size for _, size, _ in stats)
    for _, size, p in sorted(stats):  # oldest mtime first
        if total <= quota_bytes:
            break
        if p == keep:  # never evict the just-written file
            continue
        try:
            p.unlink()
        except FileNotFoundError:
            continue
        total -= size
        logger.info("pruned oldest %s %s to stay under quota", label, p.name)

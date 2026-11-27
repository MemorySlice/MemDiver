"""Expand compressed memory captures in a bounded staging cache."""

from __future__ import annotations

import gzip
import hashlib
import lzma
import os
import shutil
from contextlib import contextmanager
from pathlib import Path
from typing import Callable, Iterator

from memdiver.core.constants import memdiver_home
from memdiver.core.service_errors import CapabilityError, ErrorCategory

MAX_STAGED_IMAGES = 2
MAX_IMAGE_BYTES = 6 * 1024**3
FREE_SPACE_RESERVE = 1024**3
_CHUNK_BYTES = 8 * 1024**2
_FORMATS = {".xz": lzma.open, ".gz": gzip.open}
_IMAGES = {".lime", ".raw", ".mem", ".vmem", ".avml", ".vmcore", ".img"}


def is_image_archive(path: Path) -> bool:
    return path.suffix.lower() in _FORMATS and Path(path.stem).suffix.lower() in _IMAGES


def _unavailable(message: str, code: str) -> CapabilityError:
    return CapabilityError(message, category=ErrorCategory.PRECONDITION, code=code)


def _identity(path: Path) -> str:
    stat = path.stat()
    value = str((str(path.resolve()), stat.st_size, stat.st_mtime_ns, stat.st_dev, stat.st_ino))
    return hashlib.sha256(value.encode()).hexdigest()


def _evict_one(entries: list[Path], locking) -> bool:
    """Drop the least-recently used entry without an active lease."""
    for entry in entries:
        with entry.with_suffix(".lock").open("a+b") as lock:
            try:
                locking.flock(lock, locking.LOCK_EX | locking.LOCK_NB)
            except BlockingIOError:
                continue
            entry.unlink()
        entries.remove(entry)
        return True
    return False


def _expand(source: Path, partial: Path, ensure_space: Callable[[int], None]) -> None:
    written = 0
    opener = _FORMATS[source.suffix.lower()]
    with opener(source, "rb") as stream, partial.open("wb") as output:
        while data := stream.read(_CHUNK_BYTES):
            written += len(data)
            if written > MAX_IMAGE_BYTES:
                raise _unavailable("Compressed capture exceeds the staging size limit", "image_stage_limit")
            ensure_space(len(data))
            output.write(data)


@contextmanager
def _flock(path: Path, locking, mode: int) -> Iterator[None]:
    """Hold ``flock(mode)`` on ``path`` (per open file: excludes other threads too)."""
    with path.open("a+b") as handle:
        locking.flock(handle, mode)
        yield


def _images(root: Path) -> list[Path]:
    return sorted(root.glob("*.image"), key=lambda path: path.stat().st_mtime_ns)


def _expanding(root: Path, own: Path, locking) -> list[Path]:
    """Partials another request is still expanding; drop the ones a crash left behind.

    A partial exists only while its archive's ``.stage`` lock is held, so a
    partial whose lock is free is stale. Call with the catalog lock held.
    """
    active = []
    for partial in root.glob("*.partial"):
        if partial == own:
            continue
        with partial.with_suffix(".stage").open("a+b") as stage:
            try:
                locking.flock(stage, locking.LOCK_EX | locking.LOCK_NB)
            except BlockingIOError:
                active.append(partial)
                continue
            partial.unlink(missing_ok=True)
    return active


def _make_room(root: Path, size: int, locking) -> None:
    """Evict unleased images until ``size`` bytes fit above the reserve (catalog lock held)."""
    entries = _images(root)
    while shutil.disk_usage(root).free < FREE_SPACE_RESERVE + size:
        if not _evict_one(entries, locking):
            raise _unavailable("Insufficient free space to stage this capture", "image_stage_space")


def _reserve_slot(root: Path, partial: Path, locking) -> None:
    """Claim a staging slot by creating ``partial``; wait for an in-flight stage when full."""
    while True:
        with _flock(root / "catalog.lock", locking, locking.LOCK_EX):
            partial.unlink(missing_ok=True)   # ours, left by a crash: we hold its stage lock
            active, entries = _expanding(root, partial, locking), _images(root)
            while len(entries) + len(active) >= MAX_STAGED_IMAGES:
                if not _evict_one(entries, locking):
                    break
            if len(entries) + len(active) < MAX_STAGED_IMAGES:
                _make_room(root, 1, locking)
                partial.touch(exist_ok=False)
                return
            if not active:
                raise _unavailable("Both staged capture slots are in use", "image_stage_busy")
            busy = active[0].with_suffix(".stage")
        with _flock(busy, locking, locking.LOCK_SH):   # outside the catalog lock
            pass


def _lease_staged(root: Path, staged: Path, lease, locking) -> bool:
    """Take a shared lease on an already staged image (catalog lock held briefly)."""
    with _flock(root / "catalog.lock", locking, locking.LOCK_EX):
        if not staged.is_file():
            return False
        locking.flock(lease, locking.LOCK_SH)
        os.utime(staged)
        return True


def _stage(source: Path, root: Path, staged: Path, lease, locking) -> None:
    """Expand ``source`` into ``staged`` WITHOUT holding the catalog lock while expanding."""
    key = staged.stem
    partial = staged.with_suffix(".partial")

    def ensure_space(size: int) -> None:
        if shutil.disk_usage(root).free < FREE_SPACE_RESERVE + size:
            with _flock(root / "catalog.lock", locking, locking.LOCK_EX):
                _make_room(root, size, locking)

    _reserve_slot(root, partial, locking)
    try:
        _expand(source, partial, ensure_space)
        if _identity(source) != key:
            raise _unavailable("Capture archive changed during staging", "image_stage_changed")
        with _flock(root / "catalog.lock", locking, locking.LOCK_EX):
            partial.replace(staged)
            locking.flock(lease, locking.LOCK_SH)
            os.utime(staged)
    finally:
        partial.unlink(missing_ok=True)


@contextmanager
def staged_image(source: Path) -> Iterator[Path]:
    """Yield a readable image path for the lifetime of the context.

    Pass ordinary files through directly. Expand supported archives
    into the staging cache and hold a shared lease. Expansion requires
    file locking and enough free space for the image and the reserve.

    Locking: a per-archive ``<key>.stage`` lock makes expansion single-flight
    (requests for the SAME capture wait for one expansion); the shared
    ``catalog.lock`` is only held for bookkeeping (slots, eviction, leasing),
    never while decompressing, so other captures are not blocked.
    """
    if not is_image_archive(source):
        yield source
        return
    try:
        import fcntl
    except ImportError as error:
        raise _unavailable("Compressed capture staging requires file locking", "image_stage_unsupported") from error

    root = memdiver_home() / "cache" / "staged-images"
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    key = _identity(source)
    staged = root / f"{key}.image"
    lease = (root / f"{key}.lock").open("a+b")
    try:
        with _flock(root / f"{key}.stage", fcntl, fcntl.LOCK_EX):
            if not _lease_staged(root, staged, lease, fcntl):
                _stage(source, root, staged, lease, fcntl)
        yield staged
    finally:
        lease.close()

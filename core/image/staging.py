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
    with opener(source, "rb") as stream, partial.open("xb") as output:
        while data := stream.read(_CHUNK_BYTES):
            written += len(data)
            if written > MAX_IMAGE_BYTES:
                raise _unavailable("Compressed capture exceeds the staging size limit", "image_stage_limit")
            ensure_space(len(data))
            output.write(data)


@contextmanager
def staged_image(source: Path) -> Iterator[Path]:
    """Yield a readable image path for the lifetime of the context.

    Pass ordinary files through directly. Expand supported archives
    into the staging cache and hold a shared lease. Expansion requires
    file locking and enough free space for the image and the reserve.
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
        with (root / "catalog.lock").open("a+b") as catalog:
            fcntl.flock(catalog, fcntl.LOCK_EX)
            if not staged.is_file():
                for partial in root.glob("*.partial"):
                    partial.unlink()
                entries = sorted(root.glob("*.image"), key=lambda path: path.stat().st_mtime_ns)
                while len(entries) >= MAX_STAGED_IMAGES:
                    if not _evict_one(entries, fcntl):
                        raise _unavailable("Both staged capture slots are in use", "image_stage_busy")

                def ensure_space(size: int) -> None:
                    while shutil.disk_usage(root).free < FREE_SPACE_RESERVE + size:
                        if not _evict_one(entries, fcntl):
                            raise _unavailable("Insufficient free space to stage this capture",
                                               "image_stage_space")

                ensure_space(1)
                partial = staged.with_suffix(".partial")
                try:
                    _expand(source, partial, ensure_space)
                    if _identity(source) != key:
                        raise _unavailable("Capture archive changed during staging", "image_stage_changed")
                    partial.replace(staged)
                finally:
                    partial.unlink(missing_ok=True)
            fcntl.flock(lease, fcntl.LOCK_SH)
            os.utime(staged)
        yield staged
    finally:
        lease.close()

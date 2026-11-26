"""Store and download artifacts written by background tasks.

Each task has a directory and can register named artifacts. The
download path is checked against the store root. Quota cleanup
uses caller-supplied terminal and running task IDs.
"""

from __future__ import annotations

import logging
import os
import shutil
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional

logger = logging.getLogger("memdiver.api.services.artifact_store")

_DEFAULT_QUOTA_BYTES = 5 * 2**30  # 5 GiB


@dataclass
class ArtifactSpec:
    """Describe an artifact name, relative path, media type, size, and optional digest."""

    name: str
    relpath: str
    media_type: str = "application/octet-stream"
    size: int = 0
    sha256: Optional[str] = None
    registered_at: float = field(default_factory=time.time)

    def to_dict(self) -> Dict:
        return asdict(self)


class ArtifactStoreError(Exception):
    """Base class for ArtifactStore validation failures."""


class InvalidArtifactName(ArtifactStoreError):
    """Raised when an artifact name would escape its task directory."""


class ArtifactNotFound(ArtifactStoreError):
    """Raised when the requested artifact does not exist."""


class ArtifactStore:
    def __init__(self, root: Path, max_total_bytes: int = _DEFAULT_QUOTA_BYTES) -> None:
        self._root = Path(root).expanduser()
        self._root.mkdir(parents=True, exist_ok=True)
        os.chmod(self._root, 0o700)
        self._root_real = Path(os.path.realpath(self._root))
        self._max_total = int(max_total_bytes)
        self._specs: Dict[str, List[ArtifactSpec]] = {}

    # ------------------------------------------------------------------
    # task directory lifecycle
    # ------------------------------------------------------------------

    @property
    def root(self) -> Path:
        return self._root

    def task_dir(self, task_id: str) -> Path:
        """Return the task directory and create it with mode 0700 if needed."""
        self._assert_safe_task_id(task_id)
        path = self._root / task_id
        if not path.is_dir():
            path.mkdir(parents=True, exist_ok=True)
            os.chmod(path, 0o700)
        return path

    def delete_task(self, task_id: str) -> None:
        """Remove the task dir and forget any registered specs."""
        self._assert_safe_task_id(task_id)
        path = self._root / task_id
        if path.exists():
            shutil.rmtree(path, ignore_errors=True)
        self._specs.pop(task_id, None)

    def exists(self, task_id: str) -> bool:
        self._assert_safe_task_id(task_id)
        return (self._root / task_id).is_dir()

    # ------------------------------------------------------------------
    # artifact registration
    # ------------------------------------------------------------------

    def register(
        self,
        task_id: str,
        name: str,
        relpath: str,
        *,
        media_type: str = "application/octet-stream",
        sha256: Optional[str] = None,
    ) -> ArtifactSpec:
        """Register metadata for a path in the task directory.

        Record zero size if the path is not a file. The caller supplies
        the digest if it has one.
        """
        self._validate_relpath(task_id, relpath)
        full = self._resolve(task_id, relpath)
        size = full.stat().st_size if full.is_file() else 0
        spec = ArtifactSpec(
            name=name,
            relpath=str(relpath).replace(os.sep, "/"),
            media_type=media_type,
            size=size,
            sha256=sha256,
        )
        self._specs.setdefault(task_id, []).append(spec)
        return spec

    def list(self, task_id: str) -> List[ArtifactSpec]:
        return list(self._specs.get(task_id, []))

    def resolve_write_path(self, task_id: str, relpath: str) -> Path:
        """Validate the relative path and create its parent directories for writing."""
        self._validate_relpath(task_id, relpath)
        target = self._root / task_id / relpath
        target.parent.mkdir(parents=True, exist_ok=True)
        return target

    def open(self, task_id: str, name: str) -> Path:
        """Resolve a registered artifact name to a file within the store."""
        specs = self._specs.get(task_id, [])
        spec = next((s for s in specs if s.name == name), None)
        if spec is None:
            raise ArtifactNotFound(f"task={task_id} name={name}")
        return self._resolve(task_id, spec.relpath, require_file=True)

    # ------------------------------------------------------------------
    # quota-based garbage collection
    # ------------------------------------------------------------------

    def total_bytes(self) -> int:
        total = 0
        for path, _dirs, files in os.walk(self._root):
            for fname in files:
                fp = Path(path) / fname
                try:
                    total += fp.stat().st_size
                except OSError:
                    continue
        return total

    def gc(
        self,
        *,
        terminal_ids: Iterable[str],
        running_ids: Iterable[str],
        atime: Callable[[Path], float] = lambda p: p.stat().st_mtime,
    ) -> List[str]:
        """Apply the quota to terminal task directories in access-time order.

        Exclude running task IDs. Return the IDs removed from the store.
        """
        if self._max_total <= 0:
            return []
        running_set = set(running_ids)
        terminal_set = set(terminal_ids) - running_set
        total = self.total_bytes()
        if total <= self._max_total:
            return []

        # Sort terminals by mtime ascending (oldest first). Missing dirs
        # are treated as infinitely old so they get pruned first.
        def _age(tid: str) -> float:
            p = self._root / tid
            try:
                return atime(p)
            except OSError:
                return 0.0

        candidates = sorted(terminal_set, key=_age)
        removed: List[str] = []
        for tid in candidates:
            if total <= self._max_total:
                break
            task_path = self._root / tid
            if not task_path.exists():
                removed.append(tid)
                self._specs.pop(tid, None)
                continue
            freed = sum(
                f.stat().st_size
                for f in task_path.rglob("*")
                if f.is_file()
            )
            shutil.rmtree(task_path, ignore_errors=True)
            self._specs.pop(tid, None)
            total -= freed
            removed.append(tid)
            logger.info("gc'd task dir %s (freed %d bytes)", tid, freed)
        return removed

    # ------------------------------------------------------------------
    # internals
    # ------------------------------------------------------------------

    def _assert_safe_task_id(self, task_id: str) -> None:
        if not task_id:
            raise InvalidArtifactName("task_id must be non-empty")
        if task_id != Path(task_id).name or os.sep in task_id or "/" in task_id:
            raise InvalidArtifactName(f"unsafe task_id: {task_id!r}")
        if task_id.startswith(".") or task_id in (".", ".."):
            raise InvalidArtifactName(f"unsafe task_id: {task_id!r}")

    def _validate_relpath(self, task_id: str, relpath: str) -> None:
        self._assert_safe_task_id(task_id)
        if not relpath:
            raise InvalidArtifactName("relpath must be non-empty")
        # No absolute paths, no leading separators.
        rel = Path(relpath)
        if rel.is_absolute():
            raise InvalidArtifactName(f"relpath must be relative: {relpath!r}")
        for part in rel.parts:
            if part in ("", ".", ".."):
                raise InvalidArtifactName(f"invalid component in relpath: {relpath!r}")

    def _resolve(self, task_id: str, relpath: str, *, require_file: bool = False) -> Path:
        """Resolve and validate an artifact path.

        Require a valid task ID and relative path, reject a symlink at the
        target, and check that the resolved path is inside the store root.
        Require a regular file when *require_file* is true.
        """
        self._validate_relpath(task_id, relpath)
        base = self._root / task_id
        if not base.exists():
            raise ArtifactNotFound(f"task dir missing: {task_id}")
        target = base / relpath
        if target.is_symlink():
            raise InvalidArtifactName(f"symlinks not allowed: {relpath!r}")
        if require_file:
            resolved = target.resolve(strict=True)
        else:
            resolved = target.resolve(strict=False)
        real_target = Path(os.path.realpath(resolved))
        try:
            real_target.relative_to(self._root_real)
        except ValueError as exc:
            raise InvalidArtifactName(
                f"resolved path {real_target} escapes store root {self._root_real}"
            ) from exc
        if require_file and not real_target.is_file():
            raise ArtifactNotFound(f"not a regular file: {relpath!r}")
        return real_target

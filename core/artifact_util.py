"""Hash, register, and atomically replace analysis artifact files."""

from __future__ import annotations

import hashlib
import logging
import os
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Protocol, runtime_checkable

logger = logging.getLogger("memdiver.core.artifact_util")


@runtime_checkable
class ArtifactRegistrationSink(Protocol):
    """Optional callback for a newly registered artifact record."""

    def artifact_registered(self, spec: Dict[str, Any]) -> None:
        ...  # pragma: no cover - structural protocol


def sha256_streamed(path: Path) -> str:
    """Hash *path* in bounded memory and return its hexadecimal SHA-256 digest."""
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def register_artifact(
    artifacts: List[Dict[str, Any]],
    artifact_dir: Path,
    *,
    name: str,
    relpath: str,
    media_type: str = "application/octet-stream",
) -> Dict[str, Any]:
    """Append an artifact record with its size and SHA-256 digest.

    If the path cannot be sized, use zero. If it is not a file, omit
    the digest value. Notify a registration sink after appending and
    ignore sink exceptions.
    """
    full = artifact_dir / relpath
    try:
        size = full.stat().st_size
    except OSError:
        size = 0
    sha = sha256_streamed(full) if full.is_file() else None
    spec = {
        "name": name,
        "relpath": relpath,
        "media_type": media_type,
        "size": size,
        "sha256": sha,
    }
    artifacts.append(spec)
    # Central artifact-notification point. STRUCTURAL on purpose (the Protocol
    # is ``runtime_checkable``, so this is an attribute check, not a nominal
    # one): ``core`` must not import ``app``/``api``, and the overwhelmingly
    # common caller passes a plain ``list``, which simply does not satisfy it.
    # A sink that raises must never take a run down with it — the artifact IS
    # registered by the time we get here, and a dropped progress event is
    # strictly less bad than a failed pipeline stage.
    if isinstance(artifacts, ArtifactRegistrationSink):
        try:
            artifacts.artifact_registered(spec)
        except Exception:  # pragma: no cover - best effort, never fatal
            logger.debug("artifact_registered sink failed", exc_info=True)
    return spec


def atomic_write_text(
    path: Path,
    text: str,
    *,
    encoding: str = "utf-8",
    mode: Optional[int] = None,
) -> None:
    """Write *text* to a unique temporary sibling and replace *path*.

    The parent directory must exist. Apply *mode* to the temporary file
    before replacement if supplied. Clean up the temporary file on
    failure. With concurrent writes, the last replacement wins.
    This function does not synchronize file data to disk.
    """
    tmp = path.with_name(f"{path.name}.{uuid.uuid4().hex}.tmp")
    try:
        tmp.write_text(text, encoding=encoding)
        if mode is not None:
            os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise

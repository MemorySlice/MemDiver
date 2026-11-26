"""Resolve request-supplied paths and check their containment."""

from __future__ import annotations

from pathlib import Path

# Moved DOWN into core (the MCP guard shares it); re-exported for old imports.
from memdiver.core.path_sandbox import write_denial, write_denial_detail

__all__ = ["ensure_within", "safe_filename", "write_denial", "write_denial_detail"]


def ensure_within(base: Path, candidate: Path) -> Path:
    """Return *candidate* resolved, or raise ``ValueError`` if it escapes *base*.

    *candidate* may be *base* itself or any path nested beneath it. Any value
    that resolves outside *base* — through ``..`` traversal, an absolute path,
    or a symlink pointing elsewhere — is rejected.
    """
    base_resolved = Path(base).resolve()
    cand_resolved = Path(candidate).resolve()
    if cand_resolved != base_resolved and base_resolved not in cand_resolved.parents:
        raise ValueError(f"path {str(candidate)!r} escapes {base_resolved}")
    return cand_resolved


def safe_filename(base: Path, name: str, suffix: str = "") -> Path:
    """Return the resolved direct child named by *name* and *suffix*.

    Require the resolved path to have *base* as its immediate parent.
    The file may be absent. A path that resolves outside the directory
    or to a nested child raises ``ValueError``.
    """
    base_resolved = Path(base).resolve()
    candidate = ensure_within(base_resolved, base_resolved / f"{name}{suffix}")
    if candidate.parent != base_resolved:
        raise ValueError(f"invalid name {name!r}: must be a bare filename")
    return candidate

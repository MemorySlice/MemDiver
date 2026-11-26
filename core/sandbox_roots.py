"""Resolve the read and write roots shared by REST and MCP.

A configured read list enables the read policy. Add the runtime
directories and file-browser favourites to that list. The write
roots are the MemDiver home and the configured upload directory.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Iterator, Optional

from memdiver.core import constants, path_sandbox


def _settings() -> Any:
    """The process settings (the single seam to ``memdiver.api.config``)."""
    from memdiver.api.config import get_settings

    return get_settings()


def _favourite_paths() -> Iterator[str]:
    """The file browser favourites (the single seam to ``memdiver.api.favourites``)."""
    from memdiver.api.favourites import read_favourites

    for fav in read_favourites():
        if fav.get("path"):
            yield fav["path"]


def configured_roots() -> list[str]:
    """The ``MEMDIVER_ALLOWED_ROOTS`` entries (``os.pathsep``-separated)."""
    from memdiver.api.config import split_list_setting

    return split_list_setting(_settings().allowed_roots, sep=os.pathsep)


def dynamic_roots(loaded_dataset_root: Optional[Path] = None) -> Iterator[str]:
    """Yield the roots admitted implicitly alongside the configured ones."""
    settings = _settings()
    if settings.upload_dir is not None:
        yield str(settings.upload_dir)
    if settings.dataset_root:
        yield settings.dataset_root
    if loaded_dataset_root is not None:
        yield str(loaded_dataset_root)
    yield str(constants.memdiver_home())
    yield from _favourite_paths()
    yield from path_sandbox.implicit_roots()


def sandbox_roots(loaded_dataset_root: Optional[Path] = None) -> list[Path]:
    """Every admitted read root, resolved; empty when the policy is off."""
    configured = configured_roots()
    if not configured:
        return []
    return path_sandbox.resolve_roots([*configured, *dynamic_roots(loaded_dataset_root)])


def write_roots() -> list[Path]:
    """Where the server may WRITE on behalf of a client: MemDiver home + upload dir."""
    # Looked up on the module (not imported by name) so a patched home applies.
    roots = [str(constants.memdiver_home())]
    upload_dir = _settings().upload_dir
    if upload_dir is not None:
        roots.append(str(upload_dir))
    return path_sandbox.resolve_roots(roots)

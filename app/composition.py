"""Build the sessions, scanners, and analysis pipelines used by MemDiver surfaces.

Expose the shared dump readers and key handling alongside the builders.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Optional

if TYPE_CHECKING:  # pragma: no cover - typing only, no runtime import cost
    from pathlib import Path

    from memdiver.app.session import ToolSession
    from memdiver.core.discovery import DatasetScanner
    from memdiver.engine.pipeline import AnalysisPipeline
    from memdiver.engine.project_db import ProjectDB

logger = logging.getLogger("memdiver.app.composition")


# ── Single dump-open / key-material import surface (re-exports) ───────
# Downward-only re-exports of the canonical openers. Do NOT reimplement or
# collapse these; the keyed→uncached / unkeyed→LRU-cache invariant is
# load-bearing and lives in the modules below, not here.
from memdiver.app.key_material import (
    has_key_material,
    key_material_kwargs,
    open_dump_source,
    open_msl_reader,
)
from memdiver.app.reader_cache import (
    cached_dump_source,
    cached_msl_reader,
    key_material_scope,
)
from memdiver.core.dump_source import open_dump  # UNCACHED primitive
from memdiver.core.key_material import (
    from_files as key_material_from_files,
    from_hex as key_material_from_hex,
)


# ── The one locked-container guard (shared by every opener's caller) ───
#
# Promoted here from three private copies (``app.tools_pipeline._raise_if_locked``,
# the inline block in ``app.export_service.auto_export_pattern``, and a third
# copy in ``api.routers.architect._read_static_regions``). It sits beside the
# openers above because it is the check every caller of those openers owes its
# user, and it is PUBLIC on purpose: a router reaching for another module's
# private name is worse than the duplication it replaces.


def raise_if_locked(source: object) -> None:
    """Raise ``EncryptedDumpLockedError`` when the source cannot be decrypted."""
    from memdiver.core.service_errors import EncryptedDumpLockedError
    from memdiver.core.service_result import KeyStatus

    key = KeyStatus.from_source(source)
    if not key.decrypted:
        raise EncryptedDumpLockedError(key.hint)


# ── The compressed-capture guard (vol3 exec + vol3 synth) ─────────────

_GZIP_MAGIC = b"\x1f\x8b"


def refuse_compressed_capture(path: "Path", code: str) -> None:
    """Reject a path with a gzip header using the supplied error code.

    Leave an unreadable path for the caller to handle.
    """
    from memdiver.core.service_errors import CapabilityError, ErrorCategory

    try:
        with open(path, "rb") as handle:
            magic = handle.read(2)
    except OSError:
        return
    if magic == _GZIP_MAGIC:
        raise CapabilityError(
            f"compressed capture: decompress first, e.g. gunzip -k {path}",
            category=ErrorCategory.INVALID_INPUT, code=code)


# ── Builders (function-local imports; downward-only) ──────────────────

def build_tool_session() -> "ToolSession":
    """Return a fresh, stateful :class:`ToolSession`.

    Each call constructs a new instance; callers own its lifetime.
    """
    from memdiver.app.session import ToolSession

    return ToolSession()


def build_dataset_scanner(
    root: "Path",
    keylog_filename: str = "keylog.csv",
) -> "DatasetScanner":
    """Return a :class:`DatasetScanner` rooted at ``root``."""
    from memdiver.core.discovery import DatasetScanner

    return DatasetScanner(root, keylog_filename)


def resolve_project_db(db_path: "Optional[Path]" = None) -> "Optional[ProjectDB]":
    """Open the project database if its dependencies are ready.

    Return ``None`` if dependencies are unavailable or opening fails.
    """
    try:
        from memdiver.engine.project_db import (
            ProjectDB,
            check_deps,
            default_db_path,
        )

        if check_deps().get("ready"):
            db = ProjectDB(db_path or default_db_path())
            db.open()
            return db
    except Exception:
        logger.debug(
            "ProjectDB unavailable; continuing without persistence", exc_info=True
        )
    return None


def build_analysis_pipeline(
    *,
    project_db=None,
    auto_persist: "Optional[bool]" = None,
) -> "AnalysisPipeline":
    """Build an analysis pipeline with optional database persistence.

    If *auto_persist* is omitted or ``None``, enable automatic persistence.
    """
    from memdiver.engine.pipeline import AnalysisPipeline

    if auto_persist is None:
        auto_persist = True
    return AnalysisPipeline(project_db=project_db, auto_persist=auto_persist)


__all__ = [
    # builders
    "build_tool_session",
    "build_dataset_scanner",
    "resolve_project_db",
    "build_analysis_pipeline",
    # core-layer openers
    "open_dump",
    "key_material_from_files",
    "key_material_from_hex",
    # the shared locked-container guard
    "raise_if_locked",
    # the shared compressed-capture guard
    "refuse_compressed_capture",
    # app-layer cached openers
    "cached_dump_source",
    "cached_msl_reader",
    "key_material_scope",
    # app-layer explicit-key-material openers
    "open_dump_source",
    "open_msl_reader",
    "key_material_kwargs",
    "has_key_material",
]

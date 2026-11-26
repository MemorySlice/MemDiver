"""FastAPI dependency injection for MemDiver."""

from __future__ import annotations

import logging
from pathlib import Path

from fastapi import HTTPException

from memdiver.api.config import Settings, get_settings
from memdiver.app.composition import build_tool_session
from memdiver.app.session import ToolSession

logger = logging.getLogger("memdiver.api.dependencies")

_tool_session: ToolSession | None = None


def get_tool_session() -> ToolSession:
    """Return a singleton ToolSession for the API lifetime."""
    global _tool_session
    if _tool_session is None:
        _tool_session = build_tool_session()
        logger.info("Created ToolSession singleton")
    return _tool_session


def get_api_settings() -> Settings:
    """Return the cached Settings singleton."""
    return get_settings()


def task_manager_or_503():
    """Return the TaskManager singleton, or raise HTTP 503 if uninitialized."""
    from memdiver.api.services.task_manager import get_task_manager

    try:
        return get_task_manager()
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


#: Machine-readable prefix on the 409 detail string, so the frontend can tell
#: "you have not chosen an upload directory yet" apart from any other conflict
#: without parsing prose. Mirrored in
#: frontend/src/components/settings/upload-dir-error.ts.
UPLOAD_DIR_UNCONFIGURED = "upload_dir_unconfigured"


def upload_dir_or_409() -> Path:
    """Return the configured upload directory and create it when needed.

    If no directory is configured, raise HTTP 409 with the
    ``upload_dir_unconfigured`` token at the start of the detail text.
    The Web client uses that token to open the storage setting.
    """
    from memdiver.api.upload_dir import ensure_ready

    settings = get_settings()
    if settings.upload_dir is None:
        raise HTTPException(
            status_code=409,
            detail=(
                f"{UPLOAD_DIR_UNCONFIGURED}: no upload directory configured; "
                "choose one in Settings -> Storage"
            ),
        )
    return ensure_ready(settings.upload_dir)


def oracle_registry_or_503():
    """Return the OracleRegistry singleton, or raise HTTP 503 if uninitialized."""
    from memdiver.api.services.oracle_registry import get_oracle_registry

    try:
        return get_oracle_registry()
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc

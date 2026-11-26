"""Read and update server-side preferences for uploads and the file browser."""

from __future__ import annotations

import logging

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from memdiver.api.config import env_pinned as _var_env_pinned
from memdiver.api.config import get_settings
from memdiver.api.favourites import (
    add_favourite,
    read_favourites,
    read_last_dir,
    remove_favourite,
    write_last_dir,
)
from memdiver.api.upload_dir import (
    legacy_dir_report,
    migrate_legacy,
    validate_candidate,
    write_user_upload_dir,
)

logger = logging.getLogger("memdiver.api.routers.settings")

router = APIRouter()

ENV_VAR = "MEMDIVER_UPLOAD_DIR"


class UploadDirRequest(BaseModel):
    """Choose an upload directory and whether to migrate legacy files."""

    path: str = Field(..., description="Absolute directory to store uploads in")
    migrate_legacy: bool = Field(
        False, description="Also move files out of the legacy /tmp upload dir"
    )


class FavouriteRequest(BaseModel):
    """Save a favorite directory with an optional label."""

    path: str = Field(..., description="Absolute directory to save as a favourite")
    label: str | None = Field(
        None, description="Display name; defaults to the directory's own name"
    )


class LastDirRequest(BaseModel):
    """Save the last directory visited in the file browser."""

    path: str = Field(..., description="Directory the file browser was last used in")


def _env_pinned() -> bool:
    """Check if the server environment sets the upload directory."""
    return _var_env_pinned(ENV_VAR)


def _status() -> dict:
    """Build the current upload-dir status payload."""
    settings = get_settings()
    configured = settings.upload_dir is not None
    env_pinned = _env_pinned()
    if not configured:
        source = None
    elif env_pinned:
        source = "env"
    else:
        source = "user_config"
    payload: dict = {
        "configured": configured,
        "path": str(settings.upload_dir) if configured else None,
        "source": source,
        "env_pinned": env_pinned,
        "quota_bytes": settings.pcap_quota_bytes,
    }
    legacy = legacy_dir_report()
    if legacy is not None:
        payload["legacy"] = legacy
    return payload


@router.get("/upload-dir")
def get_upload_dir() -> dict:
    """Report the configured upload directory, if any, and the quota."""
    return _status()


@router.post("/upload-dir")
def set_upload_dir(req: UploadDirRequest) -> dict:
    """Validate and save the upload directory.

    Optionally migrate legacy files before saving the preference. Update
    the live settings after saving. Return HTTP 409 if an environment
    setting controls the directory.
    """
    if _env_pinned():
        raise HTTPException(
            status_code=409,
            detail=(
                f"upload_dir is pinned by {ENV_VAR}; "
                "unset it to configure the directory from the UI"
            ),
        )

    try:
        resolved = validate_candidate(req.path)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    migrated = 0
    skipped = 0
    if req.migrate_legacy:
        migrated, skipped = migrate_legacy(resolved)

    write_user_upload_dir(resolved)

    # Mutate the cached Settings IN PLACE — never get_settings.cache_clear().
    # get_settings() is @lru_cache(maxsize=1) and ApiTokenAuthMiddleware (built
    # once in create_app) plus the startup ArtifactStore hold a reference to
    # this exact instance; rebuilding would strand them on a stale object.
    # Settings has validate_assignment off, so plain assignment is enough.
    get_settings().upload_dir = resolved
    logger.info("upload_dir configured to %s", resolved)

    status = _status()
    status["migrated"] = migrated
    status["skipped"] = skipped
    return status


# ---------------------------------------------------------------------------
# File browser: favourite directories and the last place it was
# ---------------------------------------------------------------------------
#
# Every mutation answers with the WHOLE list rather than with the entry it
# touched. The client then has nothing to merge — it adopts what the server
# says — so two browser tabs cannot drift into two different lists.


@router.get("/favourites")
def get_favourites() -> dict:
    """List the saved favourite directories."""
    return {"favourites": read_favourites()}


@router.post("/favourites")
def save_favourite(req: FavouriteRequest) -> dict:
    """Save a directory as a favourite, or relabel one already saved."""
    try:
        favourites = add_favourite(req.path, req.label)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"favourites": favourites}


@router.delete("/favourites")
def delete_favourite(path: str) -> dict:
    """Remove a favorite even if its directory is no longer available."""
    return {"favourites": remove_favourite(path)}


@router.get("/last-dir")
def get_last_dir() -> dict:
    """Report the directory the file browser should reopen on."""
    return {"path": read_last_dir()}


@router.put("/last-dir")
def put_last_dir(req: LastDirRequest) -> dict:
    """Remember where the file browser was last used."""
    try:
        return {"path": write_last_dir(req.path)}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

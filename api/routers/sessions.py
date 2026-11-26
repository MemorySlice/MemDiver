"""List, save, load, copy, and delete analysis sessions."""

from __future__ import annotations

import logging
import subprocess  # nosec B404
import sys
from pathlib import Path
from dataclasses import asdict
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, field_validator

from memdiver import __version__ as _MEMDIVER_VERSION
from memdiver.api.config import Settings
from memdiver.api.dependencies import get_api_settings
from memdiver.api.services import session_service
from memdiver.engine.capture_session import CaptureFolderSession
from memdiver.engine.session_store import SessionStore

logger = logging.getLogger("memdiver.api.routers.sessions")

router = APIRouter()


class SessionDumpEntry(BaseModel):
    """Store the dump path, name, size, and format in a snapshot.

    Drop other fields, including decryption material and tag status.
    """

    model_config = ConfigDict(extra="ignore")

    path: str = ""
    name: str = ""
    size: int = 0
    format: str = ""


class SessionPayload(BaseModel):
    """Full session state sent from the frontend on save."""

    # Optional on the wire for backward compat; the server stamps the
    # authoritative schema_version into the persisted SessionSnapshot. Accepting
    # it lets forward-dated clients round-trip a version tag through the API.
    schema_version: Optional[int] = None

    session_name: str = ""
    input_mode: str = ""
    input_path: str = ""
    dataset_root: str = ""
    keylog_filename: str = ""
    template_name: str = ""
    protocol_name: str = ""
    protocol_version: str = ""
    scenario: str = ""
    selected_libraries: List[str] = []
    selected_phase: str = ""
    algorithm: str = ""
    mode: str = "verification"
    max_runs: int = 10
    normalize_phases: bool = False
    single_file_format: str = ""
    ground_truth_mode: str = "auto"
    selected_algorithms: List[str] = []
    analysis_result: Optional[Dict[str, Any]] = None
    bookmarks: List[Dict[str, Any]] = []
    investigation_offset: Optional[int] = None

    # --- Multi-dump workspace (schema v2) -----------------------------------
    # Mirrors the additive SessionSnapshot fields. All optional on the wire so
    # a pre-v2 client (or a wizard-only save with no dumps yet) still POSTs
    # successfully.
    dumps: List[SessionDumpEntry] = []
    active_dump_path: str = ""
    selected_dump_paths: List[str] = []
    collapsed_dump_paths: List[str] = []
    origin_dump_path: str = ""
    main_view: str = "single"
    aslr_normalize: bool = False
    dump_weights: Dict[str, float] = {}
    excluded_dump_paths: List[str] = []
    solo_dump_path: str = ""
    rail_collapsed: bool = False
    #: Analysis-time region view filter: ``"heap,stack"`` / ``to_note()``
    #: string / ``null``. Validated with ``parse_selection`` and normalised to
    #: the persisted ``to_note()`` form (``"all"`` -> ``null``).
    region_filter: Optional[str] = None
    capture_folder: Optional[CaptureFolderSession] = None

    @field_validator("region_filter", mode="before")
    @classmethod
    def _check_region_filter(cls, value: Any) -> Any:
        from memdiver.api.models import validate_region_filter
        return validate_region_filter(value)

    @field_validator(
        "session_name",
        "input_mode",
        "input_path",
        "dataset_root",
        "keylog_filename",
        "template_name",
        "protocol_name",
        "protocol_version",
        "scenario",
        "selected_phase",
        "algorithm",
        "single_file_format",
        "active_dump_path",
        "origin_dump_path",
        "solo_dump_path",
        mode="before",
    )
    @classmethod
    def _null_means_empty(cls, value: Any) -> Any:
        """Normalize a null value in an optional string field to an empty string."""
        return "" if value is None else value


def _admit_session_paths(state: Dict[str, Any]) -> None:
    """Check paths in the session payload when the read sandbox is active."""
    from memdiver.api import path_policy

    if not path_policy.policy_enabled():
        return
    for value in session_service.session_path_values(state):
        path_policy.admit_read_path(value)


@router.get("/")
def list_sessions(settings: Settings = Depends(get_api_settings)):
    """List available saved sessions with basic metadata."""
    return {"sessions": session_service.list_sessions(settings.session_dir)}


@router.get("/{name}")
def load_session(
    name: str,
    settings: Settings = Depends(get_api_settings),
):
    """Load a session by stem name."""
    try:
        snapshot = session_service.load_session(name, settings.session_dir)
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail=f"Session not found: {name}")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    state = asdict(snapshot)
    _admit_session_paths(state)
    return state


@router.post("/")
def save_session(
    payload: SessionPayload,
    settings: Settings = Depends(get_api_settings),
):
    """Validate session paths and save the supported workspace state."""
    _admit_session_paths(payload.model_dump())
    try:
        saved = session_service.save_session(
            payload.model_dump(),
            settings.session_dir,
            memdiver_version=_MEMDIVER_VERSION,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    logger.info("Session saved: %s", saved)
    return {
        "path": str(saved),
        "name": payload.session_name or saved.stem,
        "status": "ok",
    }


@router.post("/{name}/opened")
def record_session_opened(name: str, settings: Settings = Depends(get_api_settings)):
    """Record a successful workspace restore without rewriting the snapshot."""
    try:
        session_service.record_session_opened(name, settings.session_dir)
        return {"status": "ok"}
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


class SessionCopy(BaseModel):
    name: str
    rename: bool = False


@router.post("/{name}/copy")
def copy_session(name: str, payload: SessionCopy, settings: Settings = Depends(get_api_settings)):
    try:
        session_service.copy_session(name, payload.name.strip(), settings.session_dir, rename=payload.rename)
    except FileExistsError as exc:
        raise HTTPException(status_code=409, detail="A session already uses that name") from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail="Session not found") from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"status": "ok"}


@router.post("/{name}/reveal")
def reveal_session(name: str, request: Request, settings: Settings = Depends(get_api_settings)):
    local = {"localhost", "127.0.0.1", "::1"}
    if (sys.platform != "darwin" or not request.client or request.client.host not in local
            or request.url.hostname not in local
            or request.headers.get("content-type") != "application/json"):
        raise HTTPException(status_code=403, detail="Finder is available on a local Mac")
    try:
        snapshot = session_service.load_session(name, settings.session_dir)
        _admit_session_paths(asdict(snapshot))
        path = Path(snapshot.input_path).resolve()
        if not snapshot.input_path or not path.exists():
            raise FileNotFoundError
        # Reveal one validated absolute path with the fixed macOS executable.
        subprocess.run(  # nosec B603
            ["/usr/bin/open", "-R", str(path)], shell=False, check=True, timeout=5
        )
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail="Session input not found") from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except (subprocess.SubprocessError, OSError) as exc:
        raise HTTPException(status_code=503, detail="Finder could not reveal the session input") from exc
    return {"status": "ok"}


@router.delete("/{name}")
def delete_session(
    name: str,
    settings: Settings = Depends(get_api_settings),
):
    """Delete a saved session by stem name."""
    try:
        session_service.delete_session(name, settings.session_dir)
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail=f"Session not found: {name}")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    logger.info("Deleted session: %s", name)
    return {"deleted": name, "status": "ok"}

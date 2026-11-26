"""Build, save, load, and manage server-side session snapshots."""

from __future__ import annotations

import datetime
import logging
import os
from dataclasses import replace
from tempfile import TemporaryDirectory
from collections.abc import Mapping as _MappingABC
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional

from memdiver.api.path_safety import safe_filename
from memdiver.engine.capture_session import CaptureFolderSession
from memdiver.engine.session_store import _EXT as _SESSION_EXT
from memdiver.engine.session_store import SessionSnapshot, SessionStore, session_open_marker

logger = logging.getLogger("memdiver.api.services.session_service")

# The ONLY keys a persisted dump entry may carry. This is a whitelist, and it
# is a security control rather than a tidiness one: the frontend's DumpEntry
# also holds a `keyMaterial` block (passphrase / key_hex / kem_key_hex) of
# PLAINTEXT recovered secrets, and session files are unprotected gzipped JSON
# under ~/.memdiver/sessions/.
#
# `api.routers.sessions.SessionDumpEntry` already filters the HTTP path. This
# second, independent filter covers every DIRECT caller of the service — the
# Marimo notebook, the library API, tests — which never passes through
# Pydantic. Two guards, because one guard that someone can route around is
# not a guard.
_DUMP_ENTRY_DEFAULTS: Dict[str, Any] = {
    "path": "",
    "name": "",
    "size": 0,
    "format": "",
}


def _sanitize_dumps(dumps: Any) -> List[Dict[str, Any]]:
    """Keep only dump path, name, size, and format.

    Supply defaults for missing fields and skip non-mapping entries.
    """
    if not isinstance(dumps, (list, tuple)):
        return []
    sanitized: List[Dict[str, Any]] = []
    for entry in dumps:
        if not isinstance(entry, _MappingABC):
            continue
        sanitized.append({
            key: entry.get(key, default)
            for key, default in _DUMP_ENTRY_DEFAULTS.items()
        })
    return sanitized



def payload_to_snapshot(
    payload: Mapping[str, Any],
    *,
    memdiver_version: str = "",
) -> SessionSnapshot:
    """Build a session snapshot from supported payload fields.

    Normalize capture-folder state and the region filter. Save only
    the supported dump fields. Use the server schema and MemDiver
    version. Preserve the creation time if supplied.
    """
    fields = SessionSnapshot.__dataclass_fields__
    data = {k: v for k, v in payload.items() if k in fields}
    data["dumps"] = _sanitize_dumps(data.get("dumps"))
    if data.get("capture_folder") is not None:
        data["capture_folder"] = CaptureFolderSession.model_validate(data["capture_folder"]).model_dump()
    # Same normalisation the HTTP model applies, for direct callers; raises
    # ValueError (-> 400 in the router) on an unknown category name.
    from memdiver.core.region_view_filter import region_filter_note
    data["region_filter"] = region_filter_note(data.get("region_filter"))
    data.setdefault("created_at", datetime.datetime.now().isoformat())
    data["memdiver_version"] = memdiver_version
    # Server stamps the schema version regardless of what the client sent.
    data.pop("schema_version", None)
    snapshot = SessionSnapshot(**data)
    return snapshot


def save_session(
    payload: Mapping[str, Any],
    directory: Path,
    *,
    memdiver_version: str = "",
) -> Path:
    """Save a session snapshot and return the written path."""
    snapshot = payload_to_snapshot(payload, memdiver_version=memdiver_version)
    stem = snapshot.session_name or "session"
    # Contain the client-supplied session name to a bare filename inside the
    # session directory — reject path separators / traversal (ValueError).
    path = safe_filename(directory, stem, _SESSION_EXT)
    return SessionStore.save(snapshot, path)


def load_session(name: str, directory: Path) -> SessionSnapshot:
    """Load a session by file stem. Raise ``FileNotFoundError`` if absent."""
    path = safe_filename(directory, name, _SESSION_EXT)
    if not path.is_file():
        raise FileNotFoundError(f"Session not found: {name}")
    return SessionStore.load(path)


def copy_session(name: str, new_name: str, directory: Path, *, rename: bool) -> None:
    """Save a copy under a new name without replacing an existing session.

    If *rename* is true, remove the old file after publishing the
    new one and move its last-opened marker if present.
    """
    if not new_name.strip() or new_name in {".", ".."} or any(char in new_name for char in "/\\"):
        raise ValueError("Enter a valid session name")
    source = safe_filename(directory, name, _SESSION_EXT)
    destination = safe_filename(directory, new_name, _SESSION_EXT)
    snapshot = replace(load_session(name, directory), session_name=new_name)
    with TemporaryDirectory(dir=directory) as staging:
        staged = SessionStore.save(snapshot, Path(staging) / f"session{_SESSION_EXT}")
        os.link(staged, destination)
        if rename:
            try:
                source.unlink()
            except OSError:
                destination.unlink()
                raise
            try:
                session_open_marker(source).replace(session_open_marker(destination))
            except FileNotFoundError:
                pass
            except OSError:
                logger.warning("Could not move the last-opened marker for %s", name, exc_info=True)


def record_session_opened(name: str, directory: Path) -> None:
    """Update the last-opened marker for an existing session file.

    Raise ``FileNotFoundError`` if the named session does not exist.
    """
    path = safe_filename(directory, name, _SESSION_EXT)
    if not path.is_file():
        raise FileNotFoundError(f"Session not found: {name}")
    marker = session_open_marker(path)
    try:
        os.utime(marker, follow_symlinks=False)
    except FileNotFoundError:
        try:
            marker.touch(exist_ok=False)
        except FileExistsError:
            pass


def delete_session(name: str, directory: Path) -> None:
    """Delete a session by stem name.

    Raises:
        FileNotFoundError: if no matching session file exists.
        ValueError: if *name* is not a bare filename (path traversal attempt).
    """
    # Validate containment before SessionStore.delete builds the path itself.
    safe_filename(directory, name, _SESSION_EXT)
    SessionStore.delete(name, directory)


def list_sessions(directory: Optional[Path] = None) -> list:
    """List session metadata from the supplied directory or the default store."""
    return SessionStore.list_sessions(directory)


_SESSION_PATH_FIELDS = (
    "input_path", "dataset_root", "active_dump_path", "origin_dump_path",
    "solo_dump_path",
)
_SESSION_PATH_LIST_FIELDS = (
    "selected_dump_paths", "collapsed_dump_paths", "excluded_dump_paths",
)


def session_path_values(state: Mapping[str, Any]) -> List[str]:
    """Collect the nonblank filesystem paths in a saved session payload."""
    found: List[str] = []
    for field in _SESSION_PATH_FIELDS:
        value = state.get(field)
        if isinstance(value, str) and value.strip():
            found.append(value)
    for field in _SESSION_PATH_LIST_FIELDS:
        for value in state.get(field) or []:
            if isinstance(value, str) and value.strip():
                found.append(value)
    for entry in state.get("dumps") or []:
        value = entry.get("path") if isinstance(entry, _MappingABC) else None
        if isinstance(value, str) and value.strip():
            found.append(value)
    weights = state.get("dump_weights")
    if isinstance(weights, _MappingABC):
        found.extend(k for k in weights if isinstance(k, str) and k.strip())
    if state.get("capture_folder") is not None:
        found.extend(CaptureFolderSession.model_validate(state["capture_folder"]).filesystem_paths())
    return found

"""Store favorite directories and the last visited directory in user preferences."""

from __future__ import annotations

import logging
import time
from pathlib import Path

from memdiver.api.user_prefs import read_pref, write_pref

logger = logging.getLogger("memdiver.api.favourites")

#: Prefs key holding the list of favourite directories.
FAVOURITES_KEY = "favourite_dirs"

#: Prefs key holding the directory the browser should reopen on.
LAST_DIR_KEY = "last_browsed_dir"

#: Upper bound on the list. Not a product limit anyone will meet by hand — it
#: is there because this list shares a file with unrelated settings, and a
#: looping client must not be able to grow that file without end.
MAX_FAVOURITES = 100


def default_label(path: Path) -> str:
    """Use the final path component as a default label, or ``/`` at the root."""
    return path.name or "/"


def validate_favourite(raw: str) -> Path:
    """Resolve an absolute or home-relative directory path.

    Raise ``ValueError`` for a blank path, a missing path, or a path that
    does not identify a directory.
    """
    if not raw or not raw.strip():
        raise ValueError("no path given")
    raw = raw.strip()
    if not raw.startswith(("/", "~")):
        raise ValueError(f"{raw!r} is not an absolute path")

    resolved = Path(raw).expanduser().resolve()
    if not resolved.exists():
        raise ValueError(f"{resolved} does not exist")
    if not resolved.is_dir():
        raise ValueError(f"{resolved} is not a directory")
    return resolved


def _clean(entry: object) -> dict | None:
    """Normalize a favorite entry, or return ``None`` for an invalid entry."""
    if not isinstance(entry, dict):
        return None
    path = entry.get("path")
    if not isinstance(path, str) or not path.strip():
        return None
    label = entry.get("label")
    added_at = entry.get("added_at")
    return {
        "path": path,
        "label": label if isinstance(label, str) and label.strip() else default_label(Path(path)),
        "added_at": added_at if isinstance(added_at, (int, float)) else 0,
    }


def read_favourites() -> list[dict]:
    """Return the stored favourites, dropping anything malformed."""
    raw = read_pref(FAVOURITES_KEY, [])
    if not isinstance(raw, list):
        return []
    return [cleaned for cleaned in (_clean(entry) for entry in raw) if cleaned]


def add_favourite(raw_path: str, label: str | None = None) -> list[dict]:
    """Save a directory or update the label on the matching resolved path.

    Keep the original creation time when updating a label. Return the
    updated list.
    """
    resolved = validate_favourite(raw_path)
    stored = str(resolved)
    chosen = label.strip() if label and label.strip() else default_label(resolved)

    favourites = read_favourites()
    for entry in favourites:
        if entry["path"] == stored:
            # Keep `added_at`: relabelling is not re-adding.
            entry["label"] = chosen
            break
    else:
        if len(favourites) >= MAX_FAVOURITES:
            raise ValueError(
                f"cannot save more than {MAX_FAVOURITES} favourites; "
                "remove one before adding another"
            )
        favourites.append(
            {"path": stored, "label": chosen, "added_at": int(time.time())}
        )

    write_pref(FAVOURITES_KEY, favourites)
    return favourites


def remove_favourite(raw_path: str) -> list[dict]:
    """Remove entries that match the supplied or resolved path.

    The directory can already have been removed from disk. Return the
    updated list.
    """
    candidates = {raw_path.strip()}
    try:
        candidates.add(str(Path(raw_path).expanduser().resolve()))
    except (OSError, RuntimeError):  # pragma: no cover - defensive
        pass

    favourites = [e for e in read_favourites() if e["path"] not in candidates]
    write_pref(FAVOURITES_KEY, favourites)
    return favourites


def read_last_dir() -> str | None:
    """Return the directory the browser should reopen on, if one is known."""
    raw = read_pref(LAST_DIR_KEY)
    if not isinstance(raw, str) or not raw.strip():
        return None
    return raw


def write_last_dir(raw_path: str) -> str:
    """Validate and save the last visited directory. Return its resolved path."""
    resolved = validate_favourite(raw_path)
    write_pref(LAST_DIR_KEY, str(resolved))
    return str(resolved)

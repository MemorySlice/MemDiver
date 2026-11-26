"""Read and update settings in the server's user preference file.

Write updates to a sibling temporary file and replace the preferences
file after the write. The existing file remains available until
replacement.
"""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from typing import Any

logger = logging.getLogger("memdiver.api.user_prefs")


def user_config_path() -> Path:
    """Return the user-local prefs file every setting here is stored in."""
    from memdiver.core.constants import memdiver_home

    return memdiver_home() / "config.json"


def read_prefs() -> dict:
    """Return the parsed user prefs file, or ``{}`` when absent/unreadable."""
    path = user_config_path()
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text())
    except (json.JSONDecodeError, OSError) as exc:
        logger.warning("Failed to read %s: %s", path, exc)
        return {}
    return data if isinstance(data, dict) else {}


def read_pref(key: str, default: Any = None) -> Any:
    """Return the value stored under *key*, or *default* when it is absent."""
    return read_prefs().get(key, default)


def write_pref(key: str, value: Any) -> None:
    """Replace the preferences file with an updated copy.

    Read the existing settings, update one key, and write the
    result to a temporary file. Set its permissions to ``0o600``
    before replacing the stored file. This operation provides
    atomic replacement, while concurrent updates require coordination.
    """
    target = user_config_path()
    prefs = read_prefs()
    prefs[key] = value
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(prefs, indent=2))
    os.chmod(tmp, 0o600)
    tmp.replace(target)
    logger.info("Persisted %s to %s", key, target)

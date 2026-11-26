"""Store and validate the configured directory for user-supplied oracles.

The API requires an explicit configuration before it accepts oracle
writes. MemDiver can execute Python oracle files from this directory.
"""

from __future__ import annotations

import logging
import os
import stat
from pathlib import Path

from memdiver.api.upload_dir import validate_candidate as _validate_general
from memdiver.api.user_prefs import read_pref, user_config_path, write_pref

logger = logging.getLogger("memdiver.api.oracle_dir")

#: Key under which the chosen directory is stored in the user prefs file.
USER_CONFIG_KEY = "oracle_dir"


def default_oracle_dir() -> Path:
    """Return the default oracle directory under MemDiver's user directory."""
    from memdiver.core.constants import memdiver_home

    return memdiver_home() / "oracles"


# ---------------------------------------------------------------------------
# User-config persistence
# ---------------------------------------------------------------------------


def read_user_oracle_dir() -> Path | None:
    """Read the oracle directory from user preferences.

    Return ``None`` if the preference is absent or invalid.
    """
    raw = read_pref(USER_CONFIG_KEY)
    if not isinstance(raw, str) or not raw.strip():
        return None
    return Path(raw)


def write_user_oracle_dir(path: Path) -> None:
    """Save *path* as the oracle directory in user preferences."""
    write_pref(USER_CONFIG_KEY, str(path))
    logger.info("Persisted oracle_dir=%s to %s", path, user_config_path())


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------


def validate_candidate(raw: str) -> Path:
    """Resolve and prepare a directory for user-supplied oracles.

    Apply the shared directory rules and test writability. Set owner-only
    permissions and check that group and other users cannot write to the
    directory. Raise ``ValueError`` if validation fails.
    """
    resolved = _validate_general(raw, "oracle directory")

    # upload_dir.validate_candidate already calls ensure_ready() (mkdir +
    # chmod 0o700), so this is normally a no-op. It is repeated anyway because
    # the guarantee, not the call site, is what this function promises: an
    # inherited-permissions surprise here is a load-time refusal later.
    try:
        os.chmod(resolved, 0o700)
    except OSError as exc:
        raise ValueError(
            f"cannot set owner-only permissions on {resolved}: "
            f"{exc.strerror or exc}"
        ) from exc

    try:
        mode = resolved.stat().st_mode
    except OSError as exc:
        raise ValueError(
            f"cannot inspect {resolved}: {exc.strerror or exc}"
        ) from exc

    if mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise ValueError(
            f"{resolved} stays group/world-writable (mode="
            f"{stat.filemode(mode)}) even after chmod 0o700; oracles cannot be "
            "loaded from a directory other local users can write to — choose a "
            "location on a filesystem that honours POSIX permissions"
        )

    return resolved

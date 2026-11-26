"""Configure the upload directory and migrate files from the legacy location.

The server saves the directory in user preferences. Uploads that
require this setting return HTTP 409 until it is configured.
"""

from __future__ import annotations

import logging
import os
import shutil
import sys
import tempfile
from pathlib import Path

from memdiver.api.user_prefs import read_pref, read_prefs, user_config_path, write_pref

logger = logging.getLogger("memdiver.api.upload_dir")

#: Key under which the chosen directory is stored in the user prefs file.
USER_CONFIG_KEY = "upload_dir"

#: Directories a chosen upload dir may never be, contain, or live inside.
#: Writing here either breaks the OS or needs privileges the tool must not use.
_SYSTEM_DIRS = (
    "/bin", "/sbin", "/usr", "/lib", "/lib64", "/etc", "/boot", "/dev",
    "/proc", "/sys", "/System", "/Library", "/Applications",
)


def legacy_dir() -> Path:
    """Return the former upload directory used for migration."""
    return Path("/tmp/memdiver_uploads")  # nosec B108


def _temp_roots() -> tuple[Path, ...]:
    """Return the resolved temporary roots excluded from upload locations."""
    roots = [tempfile.gettempdir(), "/tmp", "/var/tmp"]  # nosec B108
    return tuple(dict.fromkeys(Path(r).resolve() for r in roots))


# ---------------------------------------------------------------------------
# User-config persistence
# ---------------------------------------------------------------------------


#: Kept as this module's own name for the prefs reader. The primitives moved to
#: :mod:`memdiver.api.user_prefs` when the file browser's favourites became a
#: second setting in the same file; the alias keeps every existing caller and
#: test that reaches for ``upload_dir._read_prefs`` working unchanged.
_read_prefs = read_prefs


def read_user_upload_dir() -> Path | None:
    """Read the saved upload directory, or return ``None`` if unavailable."""
    raw = read_pref(USER_CONFIG_KEY)
    if not isinstance(raw, str) or not raw.strip():
        return None
    return Path(raw)


def write_user_upload_dir(path: Path) -> None:
    """Save *path* as the upload directory in user preferences."""
    write_pref(USER_CONFIG_KEY, str(path))
    logger.info("Persisted upload_dir=%s to %s", path, user_config_path())


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------

#: Default noun for refusal messages. Overridable so a sibling setting can
#: reuse these rules without misnaming what the user chose.
_DEFAULT_LABEL = "upload directory"


def _reject_system_locations(resolved: Path, label: str = _DEFAULT_LABEL) -> None:
    """Reject the filesystem root and paths that overlap configured system locations."""
    if resolved == Path(resolved.anchor):
        raise ValueError(f"the filesystem root is not a valid {label}")
    for raw in _SYSTEM_DIRS:
        for d in {Path(raw), Path(raw).resolve()}:
            if resolved == d or d in resolved.parents:
                raise ValueError(
                    f"{resolved} is inside the system directory {d} — "
                    "choose a location in your own files"
                )
            if resolved in d.parents:
                raise ValueError(
                    f"{resolved} contains the system directory {d} — "
                    "choose a more specific location"
                )


def validate_candidate(raw: str, label: str = _DEFAULT_LABEL) -> Path:
    """Resolve a requested directory and prepare it for writes.

    Expand a home-directory prefix and resolve symlinks. Reject
    disallowed locations and paths that identify non-directories.
    Check writability by creating a temporary file. Validation failures
    raise ``ValueError``.
    """
    if not raw or not raw.strip():
        raise ValueError("no path given")
    raw = raw.strip()
    if not raw.startswith(("/", "~")):
        raise ValueError(f"{raw!r} is not an absolute path")

    resolved = Path(raw).expanduser().resolve()

    _reject_system_locations(resolved, label)

    for root in _temp_roots():
        if resolved == root or root in resolved.parents:
            raise ValueError(
                f"{resolved} is inside the temporary directory {root}; "
                "temp directories are world-writable and cleared on reboot — "
                "choose a persistent, private location"
            )

    prefix = Path(sys.prefix).resolve()
    if resolved == prefix or prefix in resolved.parents:
        raise ValueError(
            f"{resolved} is inside the Python installation at {prefix}; "
            "writing there could hijack module imports"
        )

    home = Path.home().resolve()
    if resolved == home:
        raise ValueError(
            f"your home directory itself is not a valid {label} — "
            "choose a subdirectory of it"
        )

    if resolved.exists() and not resolved.is_dir():
        raise ValueError(f"{resolved} exists and is not a directory")

    # Writability is PROVEN, never inferred: os.access(W_OK) lies under POSIX
    # ACLs, read-only mounts and macOS SIP.
    try:
        ensure_ready(resolved)
        with tempfile.NamedTemporaryFile(dir=resolved, delete=True):
            pass
    except OSError as exc:
        raise ValueError(
            f"cannot write to {resolved}: {exc.strerror or exc}"
        ) from exc

    return resolved


def ensure_ready(path: Path) -> Path:
    """Create the directory if needed and apply mode 0700."""
    path.mkdir(parents=True, mode=0o700, exist_ok=True)
    # mkdir()'s mode is masked by the process umask and ignored entirely when
    # the directory already exists; chmod makes 0o700 a guarantee.
    os.chmod(path, 0o700)
    return path


# ---------------------------------------------------------------------------
# Legacy /tmp migration
# ---------------------------------------------------------------------------


def legacy_dir_report() -> dict | None:
    """Report the legacy upload directory when it exists and contains entries."""
    legacy = legacy_dir()
    try:
        if os.path.islink(legacy):
            logger.warning("legacy upload dir %s is a symlink; ignoring", legacy)
            return None
        if not legacy.is_dir():
            return None
        entries = list(os.scandir(legacy))
    except OSError as exc:
        logger.warning("cannot inspect legacy upload dir %s: %s", legacy, exc)
        return None
    if not entries:
        return None

    total = 0
    count = 0
    for entry in entries:
        count += 1
        try:
            total += entry.stat(follow_symlinks=False).st_size
        except OSError:
            continue
    try:
        owned = os.lstat(legacy).st_uid == os.getuid()
    except OSError:
        owned = False
    return {
        "path": str(legacy),
        "file_count": count,
        "total_bytes": total,
        "owned_by_us": owned,
    }


def migrate_legacy(dest: Path) -> tuple[int, int]:
    """Move eligible legacy entries into the destination directory.

    Require the legacy directory to belong to the current user.
    Skip symbolic link entries, name collisions, and failed moves.
    Return the migrated and skipped counts. Remove the legacy
    directory if it is empty.
    """
    legacy = legacy_dir()
    if os.path.islink(legacy):
        logger.warning("refusing to migrate: %s is a symlink", legacy)
        return (0, 0)
    try:
        if os.lstat(legacy).st_uid != os.getuid():
            logger.warning("refusing to migrate: %s is not owned by us", legacy)
            return (0, 0)
        entries = list(os.scandir(legacy))
    except OSError as exc:
        logger.warning("refusing to migrate %s: %s", legacy, exc)
        return (0, 0)

    ensure_ready(dest)
    migrated = 0
    skipped = 0
    for entry in entries:
        src = Path(entry.path)
        if entry.is_symlink():
            logger.warning("skipping symlink %s during migration", src)
            skipped += 1
            continue
        target = dest / src.name
        if target.exists():
            logger.warning("skipping %s: %s already exists", src, target)
            skipped += 1
            continue
        try:
            shutil.move(str(src), str(target))
        except (OSError, shutil.Error) as exc:
            logger.warning("failed to migrate %s: %s", src, exc)
            skipped += 1
            continue
        migrated += 1

    try:
        legacy.rmdir()
        logger.info("removed emptied legacy upload dir %s", legacy)
    except OSError:
        # Not empty (skipped entries) or not removable — both fine.
        pass
    return (migrated, skipped)

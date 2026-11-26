"""Locate the built web interface and detect a missing or older bundle.

``memdiver web`` serves the prebuilt frontend. The freshness check can
report when the local source is newer than the served build.
"""

from __future__ import annotations

import os
import time
from pathlib import Path

#: Env override for the served bundle, matching the ``Settings`` env prefix.
#: Used by packaged or relocated deployments where the source-tree-relative
#: default does not apply.
DIST_ENV_VAR = "MEMDIVER_FRONTEND_DIST"

#: The command that rebuilds the bundle, quoted in every message below.
BUILD_COMMAND = "npm run build --workspace frontend"
_DEV_HINT = "  For live frontend updates, run npm run dev and open http://127.0.0.1:5173.\n"


def _package_root() -> Path:
    """The ``memdiver`` package root — ``frontend/`` sits beside the modules."""
    return Path(__file__).parent.parent


def frontend_dist_path() -> Path:
    """Return the directory the web UI is served from."""
    override = os.environ.get(DIST_ENV_VAR)
    if override:
        return Path(override)
    return _package_root() / "frontend" / "dist"


def frontend_src_path() -> Path:
    """Return the frontend source tree. Absent in a packaged install."""
    return _package_root() / "frontend" / "src"


def newest_file(root: Path) -> tuple[Path, float] | None:
    """Return the newest file below *root* and its modification time.

    Return ``None`` if no file is found. Skip entries that cannot be read
    during the search.
    """
    newest: tuple[Path, float] | None = None
    for path in root.rglob("*"):
        try:
            if not path.is_file():
                continue
            mtime = path.stat().st_mtime
        except OSError:
            # A symlink to nowhere, or a file that vanished mid-walk. Skipping
            # it is right: this is advisory, and a broken entry says nothing
            # about whether the build is current.
            continue
        if newest is None or mtime > newest[1]:
            newest = (path, mtime)
    return newest


def _stamp(mtime: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(mtime))


def _display(path: Path) -> str:
    """Path relative to the package root when possible, else absolute."""
    try:
        return str(path.relative_to(_package_root()))
    except ValueError:
        return str(path)


def frontend_build_warning() -> str | None:
    """Report a missing bundle or one older than the local frontend inputs.

    Return ``None`` when the bundle is current, the source tree is absent,
    or ``MEMDIVER_FRONTEND_DIST`` points to another bundle.
    """
    if os.environ.get(DIST_ENV_VAR):
        return None

    src = frontend_src_path()
    if not src.is_dir():
        return None

    dist = frontend_dist_path()
    index = dist / "index.html"
    if not index.is_file():
        restart = "" if dist.is_dir() else "  Restart MemDiver after creating the build directory.\n"
        return (
            f"WARNING: no built web UI found at {_display(index)}.\n"
            f"  Build it with {BUILD_COMMAND}.\n"
            + restart + _DEV_HINT
        )

    frontend = src.parent
    roots = (src, frontend / "public")
    inputs = [entry for root in roots if (entry := newest_file(root)) is not None]
    for path in (
        frontend / "index.html", frontend / "vite.config.ts", frontend / "package.json",
        frontend.parent / "package.json", frontend.parent / "package-lock.json",
        *frontend.glob("tsconfig*.json"),
    ):
        if path.is_file():
            inputs.append((path, path.stat().st_mtime))
    newest_dist = index.stat().st_mtime
    if not inputs:
        return None
    newest_src = max(inputs, key=lambda entry: entry[1])
    if newest_src[1] <= newest_dist:
        return None

    return (
        "WARNING: the built web UI is OLDER than the frontend source.\n"
        "  You will be served the PREVIOUS build. Nothing on screen says so —\n"
        "  every change made since that build simply will not be there.\n"
        "\n"
        f"    newest source   {_stamp(newest_src[1])}  {_display(newest_src[0])}\n"
        f"    built UI        {_stamp(newest_dist)}  {_display(index)}\n"
        "\n"
        "  To apply your changes:\n"
        f"    1. {BUILD_COMMAND}\n"
        "    2. Reload the page normally. Restarting the server is unnecessary.\n"
        + _DEV_HINT
    )

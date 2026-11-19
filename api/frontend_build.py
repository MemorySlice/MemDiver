"""Where the built web UI lives, and whether it is older than the source.

``memdiver web`` serves the PREBUILT bundle in ``frontend/dist``; it does not
compile anything. Vite's dev server is a separate thing that only the frontend
test suite and ``npm run dev`` ever start. The consequence is a trap with no
symptom: edit ``frontend/src``, restart the server, and you are handed the
previous build — same URL, no error, no warning, nothing in the log. The change
simply is not there, and the natural conclusion is that the code is broken.

So the server says so. :func:`frontend_build_warning` is the one check, and it
is deliberately a plain function returning text rather than a log call, so the
caller decides where it goes and the whole thing is testable without capturing
log records.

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
    """Return the most recently modified file under *root*, or ``None``.

    ``None`` covers both "no such directory" and "no files in it" — neither is
    something to compare against, and neither is an error worth raising during
    startup.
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
    """Return what the user needs to be told about the built UI, or ``None``.

    Silent in the two cases where there is nothing actionable to say: a
    packaged install with no source tree, and a bundle relocated by
    ``MEMDIVER_FRONTEND_DIST`` (an operator who set that knows where their
    build comes from, and this repo's ``frontend/src`` is not what produced it).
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

"""Apply the API read-path policy to client-supplied paths.

Set ``MEMDIVER_ALLOWED_ROOTS`` to enable the policy. Paths must resolve
inside a configured root or a root admitted by the application. The
request dependency checks recognized fields in query parameters and
JSON. The file browser also checks its default directory and parent
navigation.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, Iterator

from fastapi import Request

from memdiver.api import read_roots
from memdiver.core import path_sandbox

logger = logging.getLogger("memdiver.api.path_policy")

#: Request field names (query params or JSON keys, at any nesting depth) that
#: carry a filesystem path the server will READ.
#: The key tables and tree walking live in the framework-free
#: :mod:`memdiver.core.path_sandbox` (shared with the MCP server); re-exported
#: here under the historical names. ``model_path``, ``needles`` (``{dump_path:
#: hex}``) and ``related`` (``{name: {dump_path: hex}}``) are covered there.
READ_PATH_KEYS = path_sandbox.READ_PATH_KEYS
_PATH_MAPPING_KEYS = path_sandbox.PATH_MAPPING_KEYS
_NAME_OR_PATH_KEYS = path_sandbox.NAME_OR_PATH_KEYS
_is_path_shaped = path_sandbox.is_path_shaped
_iter_path_values = path_sandbox.iter_path_values
_within = path_sandbox.within


def _configured_roots() -> list[str]:
    return read_roots.configured_roots()


def policy_enabled() -> bool:
    """Return True when the opt-in read-path sandbox is switched on."""
    return bool(_configured_roots())


def _loaded_dataset_root() -> Path | None:
    try:
        from memdiver.api.dependencies import get_tool_session

        return get_tool_session().dataset_root
    except Exception:  # pragma: no cover  # nosec B110 - session not initialised
        return None


def _dynamic_roots() -> Iterator[str]:
    """Yield the roots admitted implicitly alongside the configured ones."""
    yield from read_roots.dynamic_roots(_loaded_dataset_root())


def allowed_roots() -> list[Path]:
    """Return resolved configured and implicit roots.

    Return an empty list when the policy is disabled.
    """
    return read_roots.sandbox_roots(_loaded_dataset_root())


def is_admitted(path: str | Path) -> bool:
    """Return True if *path* may be read under the current policy."""
    roots = allowed_roots()
    if not roots:
        return True
    resolved = Path(path).expanduser().resolve(strict=False)
    return _within(resolved, roots)


def admit_read_path(path: str | Path) -> Path:
    """Return the readable path, or raise a path-denial error.

    When the policy is enabled, resolve the path before checking containment.
    When disabled, expand the home-directory prefix and preserve relative
    paths.
    """
    return path_sandbox.admit(path, allowed_roots())


def default_browse_root() -> Path:
    """Where the file browser opens without a path: ``$HOME`` or the 1st root."""
    home = Path.home()
    roots = allowed_roots()
    if not roots or _within(home.resolve(), roots):
        return home
    return roots[0]


def clamp_parent(current: Path) -> str | None:
    """Return the browse ``parent`` for *current*, or None at a sandbox edge."""
    resolved = current.resolve()
    parent = resolved.parent
    if parent == resolved:
        return None
    if not is_admitted(parent):
        return None
    return str(parent)


async def _json_body(request: Request) -> Any:
    content_type = request.headers.get("content-type", "")
    if "json" not in content_type.lower():
        return None
    body = await request.body()
    if not body:
        return None
    try:
        return await request.json()
    except ValueError:
        return None  # malformed JSON: FastAPI's own validation reports it


async def enforce_request_read_paths(request: Request) -> None:
    """Check path-bearing query parameters and JSON fields.

    A denied path raises a capability error with HTTP 403. Skip checks
    when the read policy is disabled.
    """
    if not policy_enabled():
        return
    for key, value in request.query_params.multi_items():
        if key in READ_PATH_KEYS and value.strip() and _is_path_shaped(key, value):
            admit_read_path(value)
    for value in _iter_path_values(await _json_body(request), False):
        admit_read_path(value)

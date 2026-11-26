"""Serve bundled Markdown pages to the web interface.

``GET /api/docs/{doc_path}`` returns the requested path and Markdown as
JSON. The route uses the API token guard when it is configured. FastAPI
serves its Swagger UI at ``/docs``.

If a page is missing or unreadable, the response includes its published
documentation URL.
"""

from __future__ import annotations

import logging
from pathlib import Path

from fastapi import APIRouter, HTTPException

logger = logging.getLogger("memdiver.api.routers.docs")

router = APIRouter()

#: ``<package root>/docs``. This file is ``<package root>/api/routers/docs.py``,
#: so three ``.parent`` hops — one more than ``api/main.py``'s two, which
#: resolves the same directory from ``<package root>/api/main.py``.
DOCS_ROOT = Path(__file__).parent.parent.parent / "docs"

#: Where the same markdown is published as HTML. ``<path>.md`` maps to
#: ``<path>.html`` there.
PUBLISHED_DOCS_URL = "https://memoryslice.github.io/MemDiver/"

#: The only extension served. Not a whitelist of *safety* (the resolve-and-
#: contain check below is what makes traversal impossible) but of *intent*:
#: this endpoint publishes prose, never code, config or fixtures.
_ALLOWED_SUFFIX = ".md"


def _published_url_for(doc_path: str) -> str:
    """Convert a path relative to the docs directory to a published page URL."""
    if doc_path.endswith(_ALLOWED_SUFFIX):
        doc_path = doc_path[: -len(_ALLOWED_SUFFIX)] + ".html"
    return PUBLISHED_DOCS_URL + doc_path.lstrip("/")


def resolve_doc(doc_path: str, root: Path | None = None) -> Path:
    """Resolve a relative Markdown path below *root*.

    Raise HTTP 400 if the path is empty, has an invalid extension, is absolute,
    contains a parent segment, or resolves outside *root*. Use the bundled
    docs directory if *root* is omitted.
    """
    root = (root or DOCS_ROOT).resolve()

    if not doc_path or not doc_path.strip():
        raise HTTPException(status_code=400, detail="Empty documentation path.")
    if not doc_path.endswith(_ALLOWED_SUFFIX):
        raise HTTPException(
            status_code=400,
            detail=f"Only '{_ALLOWED_SUFFIX}' documentation files are served.",
        )

    candidate = Path(doc_path)
    if candidate.is_absolute() or candidate.drive or candidate.root:
        raise HTTPException(
            status_code=400, detail="Absolute documentation paths are not served."
        )
    if any(part == ".." for part in candidate.parts):
        raise HTTPException(
            status_code=400, detail="Relative traversal is not permitted."
        )

    resolved = (root / candidate).resolve()
    if resolved != root and root not in resolved.parents:
        logger.warning("rejected out-of-tree documentation path: %r", doc_path)
        raise HTTPException(
            status_code=400, detail="Documentation path escapes the docs root."
        )
    return resolved


@router.get("/{doc_path:path}")
def read_doc(doc_path: str):
    """Return the requested UTF-8 Markdown page and its path.

    Return HTTP 404 with a published URL if the file is missing or unreadable.
    """
    resolved = resolve_doc(doc_path)
    if not resolved.is_file():
        raise HTTPException(
            status_code=404,
            detail={
                "message": f"Documentation page not found: {doc_path}",
                "path": doc_path,
                "docs_url": _published_url_for(doc_path),
            },
        )
    try:
        content = resolved.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        logger.warning("failed to read documentation page %s: %s", resolved, exc)
        raise HTTPException(
            status_code=404,
            detail={
                "message": f"Documentation page is unreadable: {doc_path}",
                "path": doc_path,
                "docs_url": _published_url_for(doc_path),
            },
        ) from exc
    return {"path": doc_path, "content": content}

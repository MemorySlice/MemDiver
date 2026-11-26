"""Read variance and reference artifacts within one analysis run.

Map variance read-only and release the mapping when the context
closes. A run can cache reference bytes using the resolved path,
modification time, and size. The outer scope controls the cache lifetime.
"""

from __future__ import annotations

import contextlib
import contextvars
import os
from pathlib import Path
from typing import Callable, Dict, Iterator, Optional, Tuple

import numpy as np

# Active per-run cache, or None when no scope is open. Keyed by
# (resolved_path, st_mtime_ns, st_size) so a rewrite within a live scope is
# never served stale.
_REFERENCE_CACHE_VAR: "contextvars.ContextVar[Optional[Dict[Tuple[str, int, int], bytes]]]" = (
    contextvars.ContextVar("memdiver_reference_cache", default=None)
)


@contextlib.contextmanager
def mmapped_variance(path: str) -> Iterator[np.ndarray]:
    """Yield a read-only variance array and close its mapping on exit.

    Read or copy the data inside the context. Array views refer to
    the mapping and cannot be read after it closes.
    """
    arr = np.load(path, mmap_mode="r")
    try:
        yield arr
    finally:
        mm = getattr(arr, "_mmap", None)
        if mm is not None:
            mm.close()


@contextlib.contextmanager
def reference_cache_scope() -> Iterator[None]:
    """Open a run-scoped reference-bytes cache; reset (drop) it on exit.

    Nesting reuses the outer scope (an inner ``with`` neither shadows nor clears
    it and does not reset it on exit), so wrapping ``run_pipeline`` is idempotent.
    On exit the ContextVar is reset to its prior value, dereferencing the cached
    blob so a reused worker never retains a previous run's bytes.
    """
    if _REFERENCE_CACHE_VAR.get() is not None:
        yield
        return
    token = _REFERENCE_CACHE_VAR.set({})
    try:
        yield
    finally:
        _REFERENCE_CACHE_VAR.reset(token)


def cache_reference_bytes(path: str, loader: Callable[[], bytes]) -> bytes:
    """Return reference bytes, served from the active run scope when possible.

    With no scope active this is exactly ``loader()`` -- no caching, no stat call.
    With a scope active the bytes are keyed by ``(resolved_path, mtime_ns, size)``:
    a hit returns the shared blob; a miss calls ``loader()`` and stores it. The
    stat key means a rewritten reference (different mtime/size) is reloaded, never
    served stale.
    """
    cache = _REFERENCE_CACHE_VAR.get()
    if cache is None:
        return loader()
    resolved = str(Path(path).resolve())
    try:
        st = os.stat(resolved)
    except OSError:
        # Missing/racing file -- let the loader surface the real error.
        return loader()
    key = (resolved, st.st_mtime_ns, st.st_size)
    hit = cache.get(key)
    if hit is not None:
        return hit
    data = loader()
    cache[key] = data
    return data

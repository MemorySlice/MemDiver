"""Serialise Volatility 3's libmagic calls across threads (the SIGTRAP fix).

vol3's ``ResourceAccessor.open`` (every ``FileLayer`` over an image, every ISF
load) sniffs the file with ``magic.detect_from_fobj``. With python-magic that
is ``magic.compat``, which runs every caller through TWO module-global
``magic_t`` handles (``mime_magic`` / ``none_magic``) and no lock. libmagic
handles are not thread-safe, so two web requests building a context at once
(``GET /api/image/probe`` runs in Starlette's thread pool) corrupt libmagic's
heap: measured as garbage type strings (a ``UnicodeDecodeError`` -> HTTP 500)
and, within one round of 16 concurrent probes on the 4 GB v2b image, as
``BUG IN CLIENT OF LIBMALLOC: memory corruption of free block`` -> SIGTRAP,
which kills the whole backend.

:func:`install_magic_lock` wraps the module-level ``detect_from_*`` functions
(looked up as ``magic.detect_from_fobj`` at call time by vol3) with ONE
process-wide lock. A detection reads a few KiB, so serialising it costs nothing
measurable. Idempotent; a no-op when no ``magic`` module is importable.
"""

from __future__ import annotations

import functools
import threading
from typing import Any, Callable

#: The one lock every libmagic detection in this process goes through.
MAGIC_LOCK = threading.RLock()
_DETECTORS = ("detect_from_fobj", "detect_from_filename", "detect_from_content")
_GUARD_MARK = "__memdiver_magic_locked__"
_install_lock = threading.Lock()


def _locked(fn: Callable[..., Any]) -> Callable[..., Any]:
    @functools.wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        with MAGIC_LOCK:
            return fn(*args, **kwargs)
    setattr(wrapper, _GUARD_MARK, True)
    return wrapper


def guard_module(module: Any) -> None:
    """Wrap ``module``'s ``detect_from_*`` functions (those present) with :data:`MAGIC_LOCK`."""
    for name in _DETECTORS:
        fn = getattr(module, name, None)
        if callable(fn) and not getattr(fn, _GUARD_MARK, False):
            setattr(module, name, _locked(fn))


def install_magic_lock() -> None:
    """Guard the ``magic`` module vol3 imports (call before building any vol3 context)."""
    try:
        import magic
    except ImportError:   # vol3 then falls back to its own non-magic path
        return
    with _install_lock:
        guard_module(magic)
        compat = getattr(magic, "compat", None)   # python-magic's shared-handle layer
        if compat is not None:
            guard_module(compat)

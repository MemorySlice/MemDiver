"""Serialize file-type detection through a shared libmagic lock.

Volatility can reach the same libmagic handle from several threads.
Guard the detector functions so one call uses the handle at a time.
This avoids the concurrent access that caused corrupted results
and process failures in the image probe.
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
    """Install the lock before creating Volatility 3 contexts.

    Guard both the top-level module and its compatibility functions
    when present. Repeated calls preserve an existing guard.
    """
    try:
        import magic
    except ImportError:   # vol3 then falls back to its own non-magic path
        return
    with _install_lock:
        guard_module(magic)
        compat = getattr(magic, "compat", None)   # python-magic's shared-handle layer
        if compat is not None:
            guard_module(compat)

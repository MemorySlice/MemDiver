"""Create Volatility 3 contexts after installing the shared libmagic lock."""

from __future__ import annotations

from typing import Any


def new_vol3_context() -> Any:
    """A fresh, empty ``volatility3.framework.contexts.Context`` with the libmagic lock installed."""
    from volatility3.framework import contexts

    from memdiver.core.image.vol3_magic_guard import install_magic_lock
    install_magic_lock()   # vol3 file opens share libmagic handles: never concurrently
    return contexts.Context()

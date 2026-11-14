"""The one factory for new Volatility 3 contexts (installs the libmagic guard first).

Every ``contexts.Context()`` MemDiver builds goes through :func:`new_vol3_context`,
so no vol3 context -- and so no ``FileLayer`` / ISF open that sniffs with libmagic --
can be created before :func:`~memdiver.core.image.vol3_magic_guard.install_magic_lock`
has run (see that module for the SIGTRAP it prevents).
"""

from __future__ import annotations

from typing import Any


def new_vol3_context() -> Any:
    """A fresh, empty ``volatility3.framework.contexts.Context`` with the libmagic lock installed."""
    from volatility3.framework import contexts

    from memdiver.core.image.vol3_magic_guard import install_magic_lock
    install_magic_lock()   # vol3 file opens share libmagic handles: never concurrently
    return contexts.Context()

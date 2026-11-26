"""Share a server session and the region filter resolver with registered tools."""

from dataclasses import dataclass
from typing import TYPE_CHECKING, Callable, Optional

if TYPE_CHECKING:
    from memdiver.app.session import ToolSession


@dataclass(frozen=True)
class ToolContext:
    """What ``create_server`` hands every ``register(mcp, ctx)``.

    ``session`` is the one stateful :class:`ToolSession` of this server;
    ``session_region_filter`` resolves a tool's explicit ``region_filter``
    against the session's (explicit wins, ``"all"`` = none).
    """

    session: "ToolSession"
    session_region_filter: Callable[[Optional[str]], Optional[str]]

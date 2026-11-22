"""MCP server for MemDiver — thin wrappers over tools.py.

The tool wrappers themselves live in :mod:`memdiver.mcp_server.tool_families`.
"""

import logging
from typing import Any, Dict, Optional

logger = logging.getLogger("memdiver.mcp_server")

#: Allocator lists a tool docstring names by placeholder; filled from the heap
#: allocator registry when the tool is registered, so the prose an agent reads
#: can never miss an allocator (tests/test_heap_allocator_vocab_parity.py).
ALLOCATORS_MARK = "@ALLOCATORS@"
ALLOCATOR_CHOICES_MARK = "@ALLOCATOR_CHOICES@"
USER_DATA_ALLOCATORS_MARK = "@USER_DATA_ALLOCATORS@"


def fill_allocator_prose(doc: Optional[str]) -> Optional[str]:
    """*doc* with each allocator-list placeholder replaced by the registry's list."""
    if not doc or "@" not in doc:
        return doc
    from memdiver.app.vocabulary import PIPELINE_ALLOCATOR_CHOICES
    from memdiver.heap.registry import describe_allocators, user_data_kinds

    *named, last = (f'"{name}"' for name in PIPELINE_ALLOCATOR_CHOICES)
    return (doc.replace(ALLOCATORS_MARK, describe_allocators())
            .replace(ALLOCATOR_CHOICES_MARK, f'{", ".join(named)} or {last}')
            .replace(USER_DATA_ALLOCATORS_MARK, ", ".join(user_data_kinds())))


def _resolve_key_material_by_path(
    raw: Optional[Dict[str, Any]],
) -> Optional[Dict[str, Any]]:
    """``{path: {key_file|passphrase|kem_key_file}}`` -> ``{path: open_dump kw}``.

    Per-dump on purpose: an aligned window routinely spans a corpus that mixes
    plaintext captures with containers encrypted under DIFFERENT keys, and one
    flat key triple for the whole call would silently try dump A's key on dump
    B. Entries naming no material at all are dropped so the producer sees a
    mapping with only real keys in it.
    """
    if not raw:
        return None
    from memdiver.app.key_material import has_key_material, key_material_kwargs

    resolved = {}
    for path, spec in raw.items():
        spec = spec or {}
        km = key_material_kwargs(
            spec.get("key_file"), spec.get("passphrase"), spec.get("kem_key_file"),
        )
        if has_key_material(km):
            resolved[str(path)] = km
    return resolved or None


def create_server():
    """Create and configure the MemDiver MCP server.

    The 133 tools live in :mod:`memdiver.mcp_server.tool_families` (one module
    per family); they are registered below in the order they always had.
    """
    from mcp.server.mcpserver import MCPServer

    from memdiver import __version__

    from memdiver.app.composition import build_tool_session

    from mcp.server.mcpserver import ResourceSecurity  # noqa: F401  (resource moved to resources.py)

    from .presenters import LEGACY_ERROR_BODY_TOOLS, present_mcp_tool
    from .tool_families import ToolContext, register_tool_families

    mcp = MCPServer(
        "memdiver",
        instructions="Memory dump forensic analysis platform for cryptographic key identification",
        version=__version__,
    )
    _session = build_tool_session()

    # ONE central read-sandbox hook (policy ON only; see mcp_server/path_guard.py):
    # every tool registered below has its path arguments checked against
    # MEMDIVER_ALLOWED_ROOTS exactly as the REST API does. Policy OFF: no-op.
    from .path_guard import guard_tool

    from .result_budget import budget_from_env, budget_tool

    _result_budget = budget_from_env()  # MEMDIVER_MCP_RESULT_BUDGET; 0 = off
    _register_tool = mcp.add_tool

    def _add_guarded_tool(fn, *a, **k):
        # Order (innermost first): present (JSON-encode the body's ServiceResult /
        # dict and render a raised CapabilityError ONCE, here), then the path
        # guard, then the opt-in result budget on its result. Tool bodies just
        # ``return`` their result or raise; none encodes or catches errors itself.
        name = k.get("name") or fn.__name__
        fn.__doc__ = fill_allocator_prose(fn.__doc__)
        presented = present_mcp_tool(fn, legacy_error_body=name in LEGACY_ERROR_BODY_TOOLS)
        return _register_tool(
            budget_tool(guard_tool(presented, _session), _result_budget), *a, **k)

    mcp.add_tool = _add_guarded_tool

    def _session_region_filter(region_filter: Optional[str]) -> Optional[str]:
        """Explicit ``region_filter`` wins (``"all"`` = none); else the session's."""
        return _session.region_filter if region_filter is None else region_filter

    register_tool_families(mcp, ToolContext(
        session=_session, session_region_filter=_session_region_filter,
    ))

    from .prompts import register_prompts
    from .resources import register_resources

    register_prompts(mcp)
    register_resources(mcp, _session)

    return mcp


def main(transport: str = "stdio", port: int = 8080) -> None:
    """Entry point for the MCP server.

    For ``transport == "sse"``, ``port`` selects the SSE listener port
    (bound to 127.0.0.1). Any other transport runs over stdio and the port
    argument is ignored.
    """
    from memdiver.core.log import setup_logging
    setup_logging(level="WARNING")

    server = create_server()
    if transport == "sse":
        # mcp 2.x: MCPServer.run() takes the SSE listener's host/port as
        # keywords (they are no longer constructor settings). Loopback only.
        server.run(transport="sse", host="127.0.0.1", port=port)
    else:
        server.run(transport="stdio")

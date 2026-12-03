"""Convert MemDiver results and errors to MCP responses.

Tools can return structured results or already serialized JSON.
Locked captures include the tag status and the MCP key argument names.
The original inspect tools use the flat coded error body.
"""

from __future__ import annotations

import functools
import inspect
import json
from typing import Any, Callable

from memdiver.core.service_errors import CapabilityError
from memdiver.core.service_result import ServiceResult

#: The ORIGINAL inspect-family tools (``tools_inspect`` / ``tools_xref``
#: producers). Their hard-error body is the legacy flat
#: ``CapabilityError.to_error_body()`` (message + details merged at top level),
#: pinned by tests and the ``memdiver://`` resources; every OTHER tool renders
#: the structured :func:`mcp_error_payload` shape a path-guard denial also uses.
LEGACY_ERROR_BODY_TOOLS = frozenset({
    "read_hex", "read_hex_raw", "get_entropy", "analyze_region",
    "extract_strings", "detect_format", "get_session_info", "vas_regions",
    "get_processes", "get_modules", "get_handles", "get_connections",
    "get_module_index", "get_import_provenance", "get_blocks", "resolve_va",
    "search_bytes", "get_page_states", "get_cross_references",
    "identify_structure",
})

# MCP-surface remedy for a locked encrypted dump. Agents call the inspect tools
# with these PARAMETER names, so the guidance names the parameters rather than
# the CLI's dash-flags. Kept here in the MCP surface — never in core.
_KEY_PARAMS_HINT = "pass key_file / passphrase / kem_key_file"


def mcp_error_funnel(fn):
    """Wrap a synchronous tool to render capability errors as structured JSON."""

    @functools.wraps(fn)
    def wrapper(*a, **k):
        try:
            return fn(*a, **k)
        except CapabilityError as e:
            return json.dumps(mcp_error_payload(e), default=str)

    return wrapper


#: Detail keys hoisted to the top level of the funnel payload so an agent can
#: read them without digging (the memory-budget guard's estimate vs budget,
#: mirroring the REST 507 body).
_HOISTED_DETAIL_KEYS = ("estimate_bytes", "budget_bytes")


def mcp_error_payload(err: CapabilityError) -> dict:
    """Return the error message, code, category, and any details.

    Copy memory estimate and budget values to the top level when present.
    """
    payload = err.to_dict()
    if err.details:
        payload["details"] = dict(err.details)
        for key in _HOISTED_DETAIL_KEYS:
            if key in err.details:
                payload[key] = err.details[key]
    return payload


def present_inspect_mcp(result) -> dict:
    """Return the result payload or a locked-capture diagnostic."""
    key = result.status.key
    if not key.decrypted:
        message = key.hint if key.backend_blocked else f"{key.hint}; {_KEY_PARAMS_HINT}"
        return {"error": message, "tag_status": key.tag_status.value}
    return result.payload


def present_inspect_mcp_call(produce) -> dict:
    """Run a producer and return its payload or a flat coded error body."""
    try:
        return present_inspect_mcp(produce())
    except CapabilityError as e:
        return e.to_coded_error_body()


def _render_tool_result(result: Any) -> str:
    """Serialize the result to JSON. A string passes through unchanged."""
    if isinstance(result, str):
        return result
    if isinstance(result, ServiceResult):
        result = present_inspect_mcp(result)
    return json.dumps(result)


def present_mcp_tool(fn: Callable, *, legacy_error_body: bool = False) -> Callable:
    """Wrap a tool to present its result and capability errors.

    Use a structured error by default. Set *legacy_error_body* to use
    the flat body with merged details and an error code when available.
    """
    error_body = CapabilityError.to_coded_error_body if legacy_error_body else mcp_error_payload

    if inspect.iscoroutinefunction(fn):
        @functools.wraps(fn)
        async def async_wrapper(*a, **k):
            try:
                result = await fn(*a, **k)
            except CapabilityError as e:
                return json.dumps(error_body(e), default=str)
            return _render_tool_result(result)

        return async_wrapper

    @functools.wraps(fn)
    def wrapper(*a, **k):
        try:
            result = fn(*a, **k)
        except CapabilityError as e:
            return json.dumps(error_body(e), default=str)
        return _render_tool_result(result)

    return wrapper

"""Validate discovery options supplied by REST and MCP clients."""

from __future__ import annotations

from typing import Any, Dict, Mapping, Optional

from memdiver.core.service_errors import CapabilityError, ErrorCategory

#: ``synth_options`` keys a REST / MCP caller may set.
REMOTE_SYNTH_OPTION_KEYS = frozenset({"case_dir", "symbol_dirs", "verify_on", "context"})
#: Most dumps one discover request may name (the same bound as a synthesize request).
DISCOVER_MAX_DUMPS = 16


def checked_synth_options(options: Optional[Mapping[str, Any]]) -> Dict[str, Any]:
    """Copy the supplied options and enforce the REST and MCP allowlist.

    Convert the selected verification sources to a tuple when present.
    Reject an option outside the allowed set with ``CapabilityError``.
    """
    given = dict(options or {})
    refused = sorted(set(given) - REMOTE_SYNTH_OPTION_KEYS)
    if refused:
        raise CapabilityError(
            f"synth_options {refused} are not accepted on this surface (allowed: "
            f"{sorted(REMOTE_SYNTH_OPTION_KEYS)}; use the CLI for the rest)",
            category=ErrorCategory.INVALID_INPUT, code="discover.synth_option_refused")
    if "verify_on" in given:
        given["verify_on"] = tuple(given["verify_on"])
    return given


def check_discover_dumps(dump_paths: Optional[Any]) -> None:
    """Refuse more than :data:`DISCOVER_MAX_DUMPS` dumps."""
    if dump_paths and len(dump_paths) > DISCOVER_MAX_DUMPS:
        raise CapabilityError(
            f"at most {DISCOVER_MAX_DUMPS} dumps per discover request",
            category=ErrorCategory.INVALID_INPUT, code="discover.too_many_dumps")


__all__ = ["DISCOVER_MAX_DUMPS", "REMOTE_SYNTH_OPTION_KEYS", "check_discover_dumps",
           "checked_synth_options"]

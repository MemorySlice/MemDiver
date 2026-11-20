"""Surface-side guards of ``analysis.discover`` (REST job + MCP tool).

The producer's ``synth_options`` are forwarded to ``synthesize_vol3_plugin``; a remote
caller (REST / MCP) may only pass the harmless subset below. ``vol_bin`` / ``vol_python``
(an executable the server would run) and ``plugin_dirs`` are code-exec parameters whose
tool-policy check keys off a top-level parameter name, so they are refused here.
The CLI and the library keep the producer's full ``synth_options``.
"""

from __future__ import annotations

from typing import Any, Dict, Mapping, Optional

from memdiver.core.service_errors import CapabilityError, ErrorCategory

#: ``synth_options`` keys a REST / MCP caller may set.
REMOTE_SYNTH_OPTION_KEYS = frozenset({"case_dir", "symbol_dirs", "verify_on", "context"})
#: Most dumps one discover request may name (the same bound as a synthesize request).
DISCOVER_MAX_DUMPS = 16


def checked_synth_options(options: Optional[Mapping[str, Any]]) -> Dict[str, Any]:
    """*options* if every key is remote-safe; ``verify_on`` becomes a tuple."""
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

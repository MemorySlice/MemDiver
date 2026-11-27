"""Inventory a capture and verify one candidate key against it from the CLI.

The terminal twins of ``POST /api/pcaps/inspect-protocols`` and
``POST /api/pcaps/verify`` (the ``pcap.protocols`` / ``pcap.verify_candidate``
capabilities). The candidate key never travels as an argv value -- argv lands
in shell history and the process list -- so it is read, hex-encoded, from a
file (``--key-file``) or stdin (``--key-stdin`` / ``--key-file -``). No
message this module prints ever contains the key.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict

from memdiver.core.service_errors import CapabilityError, ErrorCategory

from ._shared import _write_output

#: ``--key-file`` value that means "read the key from stdin".
STDIN_MARKER = "-"


def _cmd_inspect_pcap_protocols(args: argparse.Namespace) -> int:
    """Print the capture's dissected protocols, sessions and adapters as JSON."""
    from memdiver.app.tools_pcap_capture import capture_protocols_result

    result = capture_protocols_result(args.pcap, args.protocol, args.decode_as)
    _write_output(result.payload, args.output)
    return 0


def _cmd_verify_pcap_candidate(args: argparse.Namespace) -> int:
    """Verify one candidate key against the capture and print the verdict as JSON.

    The verdict (``key_verified`` / ``no_match`` / ``unavailable`` with a
    reason) is the payload, so the exit status is 0 whenever one was produced.
    """
    from memdiver.app.tools_pcap_capture import capture_verify_result

    candidate_hex = read_candidate_hex(args)
    result = capture_verify_result(
        args.pcap, args.protocol, args.key_type, candidate_hex,
        frames=args.frame or (), metadata=_metadata_from(args.metadata),
        decode_as=args.decode_as, resource_type=args.resource_type,
        use_tshark=args.use_tshark,
    )
    _write_output(result.payload, args.output)
    return 0


def read_candidate_hex(args: argparse.Namespace) -> str:
    """Return the candidate key as normalised lowercase hex.

    Raise an ``INVALID_INPUT`` :class:`CapabilityError` (exit 2) for an
    unreadable source or a value that is not whole hex bytes. The message
    names the source, never its content.
    """
    from_stdin = args.key_stdin or args.key_file == STDIN_MARKER
    source = "stdin" if from_stdin else f"key file {args.key_file}"
    try:
        text = sys.stdin.read() if from_stdin else Path(args.key_file).read_text()
    except OSError as exc:
        raise _invalid(f"cannot read the candidate key from {source}: "
                       f"{exc.strerror or type(exc).__name__}") from None
    except UnicodeDecodeError:  # its str() would quote a key byte
        raise _invalid(f"the candidate key from {source} must be hex text") from None
    try:
        candidate = bytes.fromhex(text.strip())
    except ValueError:
        candidate = b""
    if not candidate:
        raise _invalid(f"the candidate key from {source} must be hexadecimal bytes")
    return candidate.hex()


def _metadata_from(raw: str | None) -> Dict[str, Any]:
    """Parse ``--metadata`` (a JSON object); absent means no metadata."""
    if not raw:
        return {}
    try:
        metadata = json.loads(raw)
    except ValueError:
        metadata = None
    if not isinstance(metadata, dict):
        raise _invalid("--metadata must be a JSON object")
    return metadata


def _invalid(message: str) -> CapabilityError:
    return CapabilityError(message, category=ErrorCategory.INVALID_INPUT)


__all__ = ["_cmd_inspect_pcap_protocols", "_cmd_verify_pcap_candidate",
           "read_candidate_hex"]

"""Explicit capture producers: protocol inventory and one-candidate verification.

The app-layer face of :mod:`memdiver.engine.resources.pcap_adapters` (the
registered capture-adapter table), so a surface routes to a registered
capability instead of calling the engine directly:

* :func:`capture_protocols_result` (``pcap.protocols``) -- which protocols a
  capture dissects to, the sessions each adapter can see and what an explicit
  verification of them would need;
* :func:`capture_verify_result` (``pcap.verify_candidate``) -- verify ONE
  operator-selected candidate against the capture. The verdict is the adapter's
  frame evidence only (``status`` / ``frame`` / ``evidence`` / ``reason``).

Neither producer raises for an unusable capture or candidate: the adapters
already answer that with a ``verification_unavailable`` row carrying the
reason, and a candidate that is not hexadecimal is answered the same way, so
the caller always gets the one result shape.
"""

from __future__ import annotations

from dataclasses import asdict
from pathlib import Path
from typing import Any, Dict, Iterable, Optional

from memdiver.core.service_result import ServiceResult

#: Hex digits a candidate may carry (1 .. 16 KiB of key material).
_MIN_CANDIDATE_HEX = 2
_MAX_CANDIDATE_HEX = 32768


def capture_protocols_result(pcap_path: str, protocol: str = "",
                             decode_as: str = "") -> ServiceResult:
    """Inventory of ``pcap_path``: dissected protocols, sessions, adapters.

    ``protocol`` narrows the session listing to one registered adapter;
    ``decode_as`` applies that adapter's Decode-As rule (a non-standard port).
    """
    from memdiver.engine.resources.pcap_adapters import inspect_capture

    return ServiceResult.ok(
        inspect_capture(Path(pcap_path).expanduser(), protocol, decode_as))


def capture_verify_result(
    pcap_path: str, protocol: str, key_type: str, candidate_hex: str, *,
    frames: Iterable[int] = (), metadata: Optional[Dict[str, Any]] = None,
    decode_as: str = "", resource_type: str = "", use_tshark: bool = False,
) -> ServiceResult:
    """Verify one candidate (``candidate_hex``) of ``key_type`` against the capture.

    ``frames`` restricts the check to selected frame numbers; ``resource_type``
    runs an installed custom resource over them instead of the adapter;
    ``use_tshark`` lets tshark decrypt where the adapter supports it.
    """
    from memdiver.engine.resources.pcap_adapters import (
        UNAVAILABLE, CaptureResult, verify_capture)

    candidate = _candidate_bytes(candidate_hex)
    if candidate is None:
        return ServiceResult.ok(asdict(CaptureResult(
            UNAVAILABLE, protocol, reason="candidate must be hexadecimal")))
    return ServiceResult.ok(asdict(verify_capture(
        Path(pcap_path).expanduser(), protocol, key_type, candidate,
        frames=set(frames), metadata=metadata or {}, decode_as=decode_as,
        resource_type=resource_type, use_tshark=use_tshark)))


def _candidate_bytes(candidate_hex: str) -> Optional[bytes]:
    """The candidate's bytes, or ``None`` when it is not usable hex."""
    if not _MIN_CANDIDATE_HEX <= len(candidate_hex) <= _MAX_CANDIDATE_HEX:
        return None
    try:
        return bytes.fromhex(candidate_hex) or None
    except ValueError:
        return None


__all__ = ["capture_protocols_result", "capture_verify_result"]

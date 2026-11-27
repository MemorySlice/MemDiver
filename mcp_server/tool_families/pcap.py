"""Expose packet capture inspection and candidate verification through MCP."""

import json
from typing import Any, Dict, List, Optional

from memdiver.app import tools_pcap_capture
from memdiver.core.service_errors import CapabilityError, ErrorCategory

from .. import tools_pipeline
from ._context import ToolContext

#: The REST ``VerifyCaptureRequest`` bounds on ``frames``, held on MCP too.
MAX_FRAMES = 256
MAX_FRAME_NUMBER = 2**32 - 1


def _checked_frames(frames: Optional[List[int]]) -> List[int]:
    """``frames`` as given, or an INVALID_INPUT error outside the REST bounds."""
    frames = list(frames or ())
    if len(frames) > MAX_FRAMES or any(
            not 1 <= frame <= MAX_FRAME_NUMBER for frame in frames):
        raise CapabilityError(
            f"frames must be at most {MAX_FRAMES} frame numbers, each >= 1",
            category=ErrorCategory.INVALID_INPUT)
    return frames


def register(mcp, ctx: ToolContext) -> None:
    """Register the packet capture inspection and verification tools."""
    @mcp.tool()
    def inspect_pcap(
        pcap_path: str,
        pcap_max_records: Optional[int] = None,
        pcap_max_challenges: Optional[int] = None,
        include_fields: bool = False,
        detect_protocols: bool = False,
    ) -> str:
        """Summarise the TLS sessions in a capture (the pcap arm/validate step).

        Parses ``pcap_path``'s handshakes and returns, per session, the
        client/server random, negotiated cipher suite + version, and the
        per-direction application-data record counts — the facts the pcap
        verification oracle keys off. Reads only parsed state (no key
        derivation, no decryption). Requires the ``pcap`` extra (dpkt).

        Pass the same ``pcap_max_records`` / ``pcap_max_challenges`` the
        ``brute_force`` run will use, so the reported ``caps`` and the
        ``records_truncated`` / ``challenges_truncated`` flags describe the caps
        actually in force rather than the resource defaults. Leave both unset
        for the defaults. A cap below 1 is rejected: it would verify nothing and
        so could only turn a real key into an unexplained "0 confirmed".

        Set ``include_fields`` to also get the byte-addressed view of each
        handshake: per session a ``fields`` list (``field_id``, ``value_hex``,
        ``length``, ``source``, wire ``provenance``, ``searchable``) plus
        ``field_notes``, and a top-level ``field_index`` cataloguing the ids the
        capture offers. That is how you find the ``field_id`` to hand to
        ``locate_key``'s ``pcap_field`` form — the way to search dumps for a
        handshake value without transcribing its hex. Read ``searchable`` first:
        a false one matches everywhere, so a hit on it means nothing, and
        ``locate_key`` refuses it. Off by default because it re-reads the
        capture; leave it off when you only want the session facts.

        Set ``detect_protocols`` when ``session_count`` comes back 0 (or a
        ``brute_force`` run refuses the capture): it adds a top-level
        ``protocols`` list saying what the capture actually holds — per protocol
        the ``resource_type`` that would read it, whether anything installed can
        ``decrypt`` it, the connection count, and sample endpoints as
        ``evidence``. That is how you find the ``resource_type`` to pass to
        ``brute_force`` / ``n_sweep``. Never errors: an unreadable or
        unrecognisable capture yields an empty list. Off by default (it costs
        two extra reads of the capture, one of them a UDP pass for QUIC/DTLS).
        """
        return json.dumps(tools_pipeline.inspect_pcap(
            pcap_path=pcap_path,
            pcap_max_records=pcap_max_records,
            pcap_max_challenges=pcap_max_challenges,
            include_fields=include_fields,
            detect_protocols=detect_protocols,
        ))

    @mcp.tool()
    def inspect_pcap_protocols(
        pcap_path: str, protocol: str = "", decode_as: str = "",
    ) -> str:
        """Inventory a capture for the explicit capture verifier (needs tshark).

        Returns ``protocols`` (every dissected protocol name), ``sessions``
        (per registered adapter: each stream and the protected frames a
        key could be checked against), ``sessions_truncated``, and ``adapters`` (each
        registered capture adapter with the ``key_type`` values it verifies).
        ``protocol`` narrows the sessions to one adapter; ``decode_as`` applies
        that adapter's Decode-As rule (a non-standard port). An unreadable
        capture or missing tshark is a ``reason``, not an error. Read-only.
        Use it to pick the ``protocol`` / ``key_type`` / ``frames`` for
        ``verify_pcap_candidate``.
        """
        return tools_pcap_capture.capture_protocols_result(  # type: ignore[return-value]
            pcap_path, protocol, decode_as)

    @mcp.tool()
    def verify_pcap_candidate(
        pcap_path: str, protocol: str, key_type: str, candidate_hex: str,
        frames: Optional[List[int]] = None,
        metadata: Optional[Dict[str, Any]] = None,
        decode_as: str = "", resource_type: str = "", use_tshark: bool = False,
    ) -> str:
        """Verify ONE candidate key against a capture with its protocol's adapter.

        SENSITIVE: ``candidate_hex`` is secret key material (hex). Pass only a
        candidate you mean to test, never repeat it in your replies, and do not
        put it in notes or annotations; the result never echoes it.

        Returns ``status`` (``key_verified`` / ``no_match`` / ``unavailable``),
        ``adapter``, the proving ``frame`` and ``evidence``, and a ``reason``
        when unavailable (including a candidate that is not hex). ``frames``
        (at most 256, each >= 1) restricts the check to those frame numbers
        from ``inspect_pcap_protocols``; ``resource_type`` runs that installed
        resource over the selected frames instead of the adapter; ``use_tshark``
        lets tshark decrypt where the adapter supports it. Read-only: tshark's
        key file is a temporary file removed after the check.
        """
        return tools_pcap_capture.capture_verify_result(  # type: ignore[return-value]
            pcap_path, protocol, key_type, candidate_hex,
            frames=_checked_frames(frames), metadata=metadata, decode_as=decode_as,
            resource_type=resource_type, use_tshark=use_tshark,
        )

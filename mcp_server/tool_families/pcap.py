"""MCP tools: pcap inspection.

Moved verbatim out of ``create_server`` (H12 move-only split); ``register``
defines them in the order ``create_server`` always used.
"""

import json
from typing import Optional

from .. import tools_pipeline
from ._context import ToolContext


def register(mcp, ctx: ToolContext) -> None:
    """Register the MCP tools for: pcap inspection."""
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

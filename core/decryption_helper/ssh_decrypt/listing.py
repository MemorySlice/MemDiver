"""Output text: the private listing and the lines of the per-connection summary."""

from __future__ import annotations

from typing import Dict, Iterable, List, Optional, Tuple

from .io import open_private
from .keys import KeyMaterial
from .messages import message_name, summarize
from .session import DirectionResult, SshConnection
from .wire import DIRECTIONS


def owner_list(owners: Iterable[Tuple[int, str]]) -> str:
    return ", ".join("%d %s" % owner for owner in owners) or "-"


def connection_header(connection: SshConnection) -> List[str]:
    halves, negotiated = connection.halves, connection.negotiated
    lines = ["=" * 100, "Connection %d: %s" % (connection.index, connection.label),
             "  client: %s" % (halves["c2s"].version or "?"),
             "  server: %s" % (halves["s2c"].version or "?")]
    if negotiated is None:
        return lines + ["  " + connection.problem]
    lines.append("  kex: %s  hostkey: %s  strict-kex: %s" % (
        negotiated.kex, negotiated.hostkey, "yes" if negotiated.strict_kex else "no"))
    for direction in DIRECTIONS:
        result = connection.results[direction]
        lines.append("  %s: cipher %s, mac %s%s" % (
            direction, negotiated.cipher[direction], negotiated.mac[direction] or "(implicit)",
            "" if negotiated.compression[direction] in (None, "none")
            else ", compression %s (payloads listed as on the wire)" % negotiated.compression[direction]))
        owners = owner_list(result.material.owners) if result.material else "-"
        lines.append("      key set: pid %s; %s" % (owners, result.method or "-"))
        if result.note:
            lines.append("      " + result.note)
        lines.append("      %d packets decrypted, %d verified; %s" % (
            len(result.packets), result.verified_count, result.status))
    return lines


def packet_lines(connection: SshConnection) -> List[str]:
    packets = [packet for result in connection.results.values() for packet in result.packets]
    packets.sort(key=lambda packet: (packet.time, DIRECTIONS.index(packet.direction), packet.seq))
    start, context, lines = connection.tcp.first_seen, {}, []
    verified_text = {True: "yes", False: "NO", None: "mac:unchecked"}
    for packet in packets:
        number = packet.payload[0]
        name = message_name(number, context)
        lines.append("  %+9.3fs %s seq=%-5d %3d %-26s len=%-6d verified=%-13s %s" % (
            packet.time - start, packet.direction, packet.seq, number, name,
            len(packet.payload), verified_text[packet.verified], summarize(packet.payload, context)))
    return lines


def write_listing(path: str, connections: List[SshConnection]) -> None:
    with open_private(path) as handle:
        for connection in connections:
            handle.write("\n".join(connection_header(connection) + packet_lines(connection)) + "\n\n")


SUMMARY_ROW = "%-4s %-34s %-28s %-30s %-22s %-11s %-11s %s"
SUMMARY_HEADER = ("#", "client -> server", "server software", "cipher", "matched pids",
                  "c2s dec/ver", "s2c dec/ver", "method")


def summary_lines(connection: SshConnection) -> List[str]:
    """The connection's summary row, then the status of each incomplete direction."""
    results = connection.results
    server = connection.halves["s2c"].version.replace("SSH-2.0-", "") or "?"
    if not results:
        return ["%-4d %-34s %-28s %s" % (connection.index, connection.label, server, connection.problem)]
    counts = ["%d/%d" % (len(results[d].packets), results[d].verified_count) for d in DIRECTIONS]
    ciphers = "/".join(sorted({short_cipher(connection.negotiated.cipher[d]) for d in DIRECTIONS}))
    pids = ",".join(str(pid) for pid, _ in connection.matched_pids) or "-"
    row = SUMMARY_ROW % (connection.index, connection.label, server[:28], ciphers, pids,
                         counts[0], counts[1], short_method(results))
    return [row] + ["       %s %s" % (d, results[d].status) for d in DIRECTIONS
                    if not results[d].status.startswith("complete")]


def totals_line(connections: List[SshConnection]) -> str:
    results = [result for connection in connections for result in connection.results.values()]
    return "\nTotal: %d connections, %d decrypted packets, %d with a verified tag/MAC" % (
        len(connections), sum(len(result.packets) for result in results),
        sum(result.verified_count for result in results))


def unused_key_set_lines(materials: List[KeyMaterial]) -> List[str]:
    """Key sets that fit no connection (copies held by both endpoints are merged on load)."""
    unmatched = [material for material in materials if not material.matched]
    return (["Key sets that matched no connection: %d" % len(unmatched)]
            + ["  " + material.describe() for material in unmatched])


def short_cipher(name: Optional[str]) -> str:
    return (name or "?").replace("@openssh.com", "")


def short_method(results: Dict[str, DirectionResult]) -> str:
    methods = {result.short_method for result in results.values() if result.short_method}
    return "; ".join(sorted(methods)) or "-"

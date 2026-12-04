"""Classic pcap reading and TCP reassembly."""

from __future__ import annotations

import bisect
import ipaddress
import struct
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Dict, Iterator, List, Optional, Tuple

from memdiver.core.service_errors import UnsupportedFormatError

PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1e-6),
    b"\xa1\xb2\xc3\xd4": (">", 1e-6),
    b"\x4d\x3c\xb2\xa1": ("<", 1e-9),
    b"\xa1\xb2\x3c\x4d": (">", 1e-9),
}
LINKTYPE_ETHERNET, LINKTYPE_LINUX_SLL, LINKTYPE_LINUX_SLL2 = 1, 113, 276
LINKTYPES_RAW_IP = (12, 14, 101, 228, 229)
ETHERTYPE_IPV4, ETHERTYPE_IPV6 = 0x0800, 0x86DD
ETHERTYPES_VLAN = (0x8100, 0x88A8)
TCP_SYN, TCP_ACK = 0x02, 0x10
HALF_SEQUENCE_SPACE = 1 << 31

Endpoint = Tuple[str, int]


def format_endpoint(endpoint: Endpoint) -> str:
    address, port = endpoint
    return ("[%s]:%d" if ":" in address else "%s:%d") % (address, port)


def read_pcap(path: str) -> Iterator[Tuple[float, int, bytes]]:
    """Yield (timestamp, linktype, frame) for every record of a classic pcap.

    A pcapng file or a file that is not a capture raises
    :class:`~memdiver.core.service_errors.UnsupportedFormatError`.
    """
    with open(path, "rb") as handle:
        data = handle.read()
    if data[:4] == b"\x0a\x0d\x0d\x0a":
        raise UnsupportedFormatError("%s is pcapng: convert it with editcap -F pcap first" % path,
                                     code="pcap.pcapng")
    if data[:4] not in PCAP_MAGICS:
        raise UnsupportedFormatError("%s is not a libpcap capture" % path, code="pcap.not_libpcap")
    endian, tick = PCAP_MAGICS[data[:4]]
    linktype = struct.unpack(endian + "I", data[20:24])[0] & 0x0FFFFFFF
    offset = 24
    while offset + 16 <= len(data):
        seconds, fraction, captured, _ = struct.unpack(endian + "IIII", data[offset:offset + 16])
        offset += 16
        yield seconds + fraction * tick, linktype, data[offset:offset + captured]
        offset += captured


def network_layer(linktype: int, frame: bytes) -> Optional[Tuple[int, bytes]]:
    """Return (ethertype, IP packet) for the supported link types."""
    if linktype == LINKTYPE_ETHERNET:
        ethertype, offset = struct.unpack(">H", frame[12:14])[0], 14
        while ethertype in ETHERTYPES_VLAN:
            ethertype, offset = struct.unpack(">H", frame[offset + 2:offset + 4])[0], offset + 4
        return ethertype, frame[offset:]
    if linktype == LINKTYPE_LINUX_SLL:
        return struct.unpack(">H", frame[14:16])[0], frame[16:]
    if linktype == LINKTYPE_LINUX_SLL2:
        return struct.unpack(">H", frame[0:2])[0], frame[20:]
    if linktype in LINKTYPES_RAW_IP and frame:
        return {4: ETHERTYPE_IPV4, 6: ETHERTYPE_IPV6}.get(frame[0] >> 4, 0), frame
    return None


def tcp_layer(ethertype: int, packet: bytes) -> Optional[Tuple[str, str, bytes]]:
    """Return (source IP, destination IP, TCP segment) of an unfragmented packet."""
    if ethertype == ETHERTYPE_IPV4:
        header_length = (packet[0] & 0x0F) * 4
        total_length, fragment = struct.unpack(">H2xH", packet[2:8])
        if packet[9] != 6 or fragment & 0x3FFF:
            return None
        end = total_length or len(packet)
        return (str(ipaddress.ip_address(packet[12:16])),
                str(ipaddress.ip_address(packet[16:20])), packet[header_length:end])
    if ethertype == ETHERTYPE_IPV6:
        payload_length, next_header = struct.unpack(">HB", packet[4:7])
        body = packet[40:40 + payload_length]
        while next_header in (0, 43, 60) and len(body) >= 8:
            next_header, body = body[0], body[(body[1] + 1) * 8:]
        if next_header != 6:
            return None
        return (str(ipaddress.ip_address(packet[8:24])),
                str(ipaddress.ip_address(packet[24:40])), body)
    return None


@dataclass
class TcpSegment:
    time: float
    source: Endpoint
    destination: Endpoint
    seq: int
    flags: int
    payload: bytes


def decode_frame(time: float, linktype: int, frame: bytes) -> Optional[TcpSegment]:
    try:
        network = network_layer(linktype, frame)
        transport = tcp_layer(*network) if network else None
        if transport is None:
            return None
        source_ip, destination_ip, tcp = transport
        sport, dport, seq, _, offset_flags = struct.unpack(">HHIIH", tcp[:14])
    except (struct.error, IndexError, ValueError):
        return None
    payload = tcp[(offset_flags >> 12) * 4:]
    return TcpSegment(time, (source_ip, sport), (destination_ip, dport), seq,
                      offset_flags & 0x3F, payload)


@dataclass
class ReassembledStream:
    data: bytes
    marks: List[Tuple[int, float]]  # (stream offset, capture time) per contributing segment
    hole: bool

    def time_at(self, offset: int) -> float:
        index = bisect.bisect_right(self.marks, (offset, float("inf"))) - 1
        return self.marks[max(index, 0)][1] if self.marks else 0.0


@dataclass
class TcpConnection:
    first_seen: float
    client: Endpoint
    server: Endpoint
    syn_seen: bool = False
    isn: Dict[Endpoint, int] = field(default_factory=dict)
    segments: Dict[Endpoint, List[Tuple[int, float, bytes]]] = field(
        default_factory=lambda: defaultdict(list))

    def add(self, segment: TcpSegment) -> None:
        if segment.flags & TCP_SYN:
            self.isn[segment.source] = segment.seq
            if not segment.flags & TCP_ACK:
                self.client, self.server, self.syn_seen = segment.source, segment.destination, True
        if segment.payload:
            self.segments[segment.source].append((segment.seq, segment.time, segment.payload))

    def finish(self) -> None:
        """Without a SYN, assume the endpoint with the lower port is the server."""
        if not self.syn_seen and self.client[1] < self.server[1]:
            self.client, self.server = self.server, self.client

    def stream(self, direction: str) -> ReassembledStream:
        sender = self.client if direction == "c2s" else self.server
        return reassemble(self.segments.get(sender, []), self.isn.get(sender))


def reassemble(segments: List[Tuple[int, float, bytes]], isn: Optional[int]) -> ReassembledStream:
    """Concatenate one direction in sequence order; stop at the first hole."""
    if not segments:
        return ReassembledStream(b"", [], False)
    base = (isn + 1) if isn is not None else segments[0][0]
    ordered = sorted(relative_segments(segments, base), key=lambda item: (item[0], item[1]))
    data, marks, expected = bytearray(), [], 0
    for start, time, payload in ordered:
        if start > expected:
            return ReassembledStream(bytes(data), marks, True)
        if start + len(payload) > expected:
            marks.append((expected, time))
            data += payload[expected - start:]
            expected = start + len(payload)
    return ReassembledStream(bytes(data), marks, False)


def relative_segments(segments: List[Tuple[int, float, bytes]],
                      base: int) -> Iterator[Tuple[int, float, bytes]]:
    """(offset from ``base``, time, payload) per segment, bytes before ``base`` dropped.

    An offset in the upper half of the sequence space lies before the first byte:
    already acknowledged data, such as a keep-alive probe (one byte at ISN before any
    data was sent, offset 0xFFFFFFFF). It is not a hole.
    """
    for seq, time, payload in segments:
        start = (seq - base) & 0xFFFFFFFF
        if start >= HALF_SEQUENCE_SPACE:
            already_acked = (1 << 32) - start
            if len(payload) <= already_acked:
                continue
            start, payload = 0, payload[already_acked:]
        yield start, time, payload


def collect_tcp_connections(path: str) -> List[TcpConnection]:
    connections: Dict[frozenset, TcpConnection] = {}
    for time, linktype, frame in read_pcap(path):
        segment = decode_frame(time, linktype, frame)
        if segment is None:
            continue
        key = frozenset((segment.source, segment.destination))
        if key not in connections:
            connections[key] = TcpConnection(time, segment.source, segment.destination)
        connections[key].add(segment)
    ordered = sorted(connections.values(), key=lambda connection: connection.first_seen)
    for connection in ordered:
        connection.finish()
    return ordered

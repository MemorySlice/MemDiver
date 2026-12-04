"""Read the frames of a pcap or pcapng capture and find their UDP payloads.

Supported: Ethernet (optionally VLAN-tagged), Linux cooked v1/v2 and raw IP
link types; an IPv4 or IPv6 underlay. Writes the LINKTYPE_RAW pcap of the
decrypted inner packets.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Iterable, List, Optional, Tuple

from .errors import InputError

PCAP_MAGIC = {b"\xd4\xc3\xb2\xa1": ("<", 6), b"\xa1\xb2\xc3\xd4": (">", 6),
              b"\x4d\x3c\xb2\xa1": ("<", 9), b"\xa1\xb2\x3c\x4d": (">", 9)}
PCAPNG_SHB = b"\x0a\x0d\x0d\x0a"
PCAPNG_IDB, PCAPNG_SPB, PCAPNG_EPB = 1, 3, 6
LINKTYPE_ETHERNET, LINKTYPE_RAW, LINKTYPE_LINUX_SLL, LINKTYPE_LINUX_SLL2 = 1, 101, 113, 276
ETHERTYPE_IPV4, ETHERTYPE_IPV6, ETHERTYPE_VLAN = 0x0800, 0x86DD, 0x8100
IPPROTO_UDP = 17


@dataclass
class Frame:
    """One captured packet: timestamp in nanoseconds since the epoch, link type, bytes."""
    timestamp_ns: int
    linktype: int
    data: bytes


def read_capture(path) -> List[Frame]:
    """Every frame of a pcap or pcapng file."""
    with open(path, "rb") as handle:
        data = handle.read()
    if data[:4] == PCAPNG_SHB:
        return list(_pcapng_frames(data))
    if data[:4] in PCAP_MAGIC:
        return list(_pcap_frames(data))
    raise InputError("%s: not a pcap or pcapng file (magic %s)" % (path, data[:4].hex()))


def _pcap_frames(data: bytes):
    order, digits = PCAP_MAGIC[data[:4]]
    linktype = struct.unpack_from(order + "I", data, 20)[0] & 0x0FFFFFFF
    offset = 24
    while offset + 16 <= len(data):
        seconds, fraction, caplen, _ = struct.unpack_from(order + "IIII", data, offset)
        offset += 16
        yield Frame(seconds * 10**9 + fraction * 10**(9 - digits), linktype,
                    data[offset:offset + caplen])
        offset += caplen


def _pcapng_frames(data: bytes):
    order, offset, interfaces = "<", 0, []
    while offset + 12 <= len(data):
        if data[offset:offset + 4] == PCAPNG_SHB:
            order = "<" if data[offset + 8:offset + 12] == b"\x4d\x3c\x2b\x1a" else ">"
            interfaces = []
        block_type, length = struct.unpack_from(order + "II", data, offset)
        if length < 12 or offset + length > len(data):
            raise InputError("pcapng block at offset %d is truncated" % offset)
        body = data[offset + 8:offset + length - 4]
        frame = _pcapng_block_frame(block_type, body, order, interfaces)
        if frame is not None:
            yield frame
        offset += length


def _pcapng_block_frame(block_type: int, body: bytes, order: str, interfaces) -> Optional[Frame]:
    """The frame of a packet block; records an interface block in ``interfaces``."""
    if block_type == PCAPNG_IDB:
        interfaces.append(_pcapng_interface(body, order))
    elif block_type == PCAPNG_EPB:
        return _pcapng_enhanced_packet(body, order, interfaces)
    elif block_type == PCAPNG_SPB and interfaces:
        caplen = min(struct.unpack_from(order + "I", body, 0)[0], len(body) - 4)
        return Frame(0, interfaces[0][0], body[4:4 + caplen])
    return None


def _pcapng_interface(body: bytes, order: str) -> Tuple[int, int]:
    """``(link type, timestamp units per second)`` of an Interface Description Block."""
    linktype, units, offset = struct.unpack_from(order + "H", body, 0)[0], 10**6, 8
    while offset + 4 <= len(body):
        code, size = struct.unpack_from(order + "HH", body, offset)
        if code == 0:
            break
        if code == 9 and size >= 1:                    # if_tsresol
            value = body[offset + 4]
            units = 2 ** (value & 0x7F) if value & 0x80 else 10 ** value
        offset += 4 + size + (-size % 4)
    return linktype, units


def _pcapng_enhanced_packet(body: bytes, order: str, interfaces) -> Frame:
    interface, high, low, caplen, _ = struct.unpack_from(order + "IIIII", body, 0)
    if interface >= len(interfaces):
        raise InputError("pcapng packet refers to undefined interface %d" % interface)
    linktype, units = interfaces[interface]
    ticks = (high << 32) | low
    return Frame(ticks * 10**9 // units, linktype, body[20:20 + caplen])


def network_layer(frame: bytes, linktype: int) -> Optional[Tuple[int, int]]:
    """``(ethertype, offset of the IP header)`` for the supported link types, else None."""
    if linktype == LINKTYPE_ETHERNET and len(frame) >= 14:
        ethertype, offset = struct.unpack_from(">H", frame, 12)[0], 14
        if ethertype == ETHERTYPE_VLAN and len(frame) >= 18:
            ethertype, offset = struct.unpack_from(">H", frame, 16)[0], 18
        return ethertype, offset
    if linktype == LINKTYPE_LINUX_SLL and len(frame) >= 16:
        return struct.unpack_from(">H", frame, 14)[0], 16
    if linktype == LINKTYPE_LINUX_SLL2 and len(frame) >= 20:
        return struct.unpack_from(">H", frame, 0)[0], 20
    if linktype == LINKTYPE_RAW and frame:
        return (ETHERTYPE_IPV4 if frame[0] >> 4 == 4 else ETHERTYPE_IPV6), 0
    return None


def udp_payload(frame: bytes, linktype: int) -> Optional[bytes]:
    """The UDP payload of an IPv4 or IPv6 packet inside ``frame``, else None."""
    layer = network_layer(frame, linktype)
    if layer is None:
        return None
    bounds = _udp_bounds(frame, *layer)
    if bounds is None:
        return None
    udp, end = bounds
    end = min(end, len(frame))
    return frame[udp + 8:end] if end >= udp + 8 else None


def _udp_bounds(frame: bytes, ethertype: int, offset: int) -> Optional[Tuple[int, int]]:
    """``(offset of the UDP header, end of the IP packet)``, or None when no UDP follows."""
    if ethertype == ETHERTYPE_IPV4 and len(frame) >= offset + 20:
        if frame[offset + 9] != IPPROTO_UDP:
            return None
        end = offset + struct.unpack_from(">H", frame, offset + 2)[0]
        return offset + (frame[offset] & 0x0F) * 4, end
    if ethertype == ETHERTYPE_IPV6 and len(frame) >= offset + 40:
        if frame[offset + 6] != IPPROTO_UDP:      # extension headers are not followed
            return None
        return offset + 40, offset + 40 + struct.unpack_from(">H", frame, offset + 4)[0]
    return None


def write_raw_pcap(path, packets: Iterable[Tuple[Frame, bytes]]) -> None:
    """Write ``(Frame, IP packet)`` pairs as a classic pcap, LINKTYPE_RAW: microsecond
    timestamps when every timestamp is a whole microsecond, else nanosecond timestamps."""
    packets = list(packets)
    nanosecond = any(frame.timestamp_ns % 1000 for frame, _ in packets)
    magic, unit = (b"\x4d\x3c\xb2\xa1", 1) if nanosecond else (b"\xd4\xc3\xb2\xa1", 1000)
    with open(path, "wb") as handle:
        handle.write(magic + struct.pack("<HHiIII", 2, 4, 0, 0, 262144, LINKTYPE_RAW))
        for frame, packet in packets:
            seconds, fraction = divmod(frame.timestamp_ns, 10**9)
            handle.write(struct.pack("<IIII", seconds, fraction // unit, len(packet), len(packet)))
            handle.write(packet)

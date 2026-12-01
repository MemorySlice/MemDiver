#!/usr/bin/env python3
"""Decrypt the WireGuard transport packets of a wire capture with keys exported by MemDiver.

usage: decrypt_pcap.py WIRE_CAPTURE KEY_EXPORT -o DECRYPTED_PCAP

KEY_EXPORT is one of the files the MemDiver Volatility 3 plugins write:

- ``wireguard.wg-transport.json`` (``linux.wireguard --export keylog``),
- ``wireguard_go.wg-transport.json`` (``memdiver.wireguard_go --export keylog``),
- ``wireguard_go.json`` (``memdiver.wireguard_go --export json``; its send/receive rows).

Wireshark decrypts WireGuard transport data only when its key log holds the ephemeral private
key of the handshake; a finished handshake zeroes that key, while the transport keys stay in
memory. This tool opens the type-4 messages with those transport keys (ChaCha20-Poly1305,
nonce = 4 zero bytes || little-endian counter, no associated data) and writes every decrypted
inner IP packet, without WireGuard's zero padding, to a classic pcap (LINKTYPE_RAW) with the
timestamp of the wire packet. Wireshark opens that file directly.

A type-4 message carries the RECEIVER's index: the receiver's receive key (its local index)
and the sender's send key (its remote index) both open it.

Reads pcap and pcapng (Ethernet, Linux cooked v1/v2, raw IP; IPv4 or IPv6 underlay). Prints
counts only, never key bytes. Needs Python 3.8+ and the ``cryptography`` package (a MemDiver
dependency). Exit status: 0 = packets decrypted, 1 = no transport packet decrypted,
2 = bad input.
"""
from __future__ import annotations

import argparse
import base64
import collections
import json
import struct
import sys
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

PCAP_MAGIC = {b"\xd4\xc3\xb2\xa1": ("<", 6), b"\xa1\xb2\xc3\xd4": (">", 6),
              b"\x4d\x3c\xb2\xa1": ("<", 9), b"\xa1\xb2\x3c\x4d": (">", 9)}
PCAPNG_SHB = b"\x0a\x0d\x0d\x0a"
PCAPNG_IDB, PCAPNG_SPB, PCAPNG_EPB = 1, 3, 6
LINKTYPE_ETHERNET, LINKTYPE_RAW, LINKTYPE_LINUX_SLL, LINKTYPE_LINUX_SLL2 = 1, 101, 113, 276
ETHERTYPE_IPV4, ETHERTYPE_IPV6, ETHERTYPE_VLAN = 0x0800, 0x86DD, 0x8100
IPPROTO_UDP = 17
WG_TRANSPORT = 4
WG_TRANSPORT_HEADER = 16
POLY1305_TAG = 16
INNER_PROTOCOLS = {1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPv6"}
MESSAGE_NAMES = {1: "initiation", 2: "response", 3: "cookie reply", 4: "transport"}


class InputError(ValueError):
    """A capture or key export this tool cannot use; the message says why."""


@dataclass
class Frame:
    """One captured packet: timestamp in nanoseconds since the epoch, link type, bytes."""
    timestamp_ns: int
    linktype: int
    data: bytes


@dataclass
class DecryptResult:
    """Counters of one run; ``packets`` are ``(Frame, inner IP packet)`` pairs."""
    message_types: collections.Counter = field(default_factory=collections.Counter)
    by_receiver: Dict[int, List[int]] = field(
        default_factory=lambda: collections.defaultdict(lambda: [0, 0]))
    inner_protocols: collections.Counter = field(default_factory=collections.Counter)
    keepalives: int = 0
    packets: list = field(default_factory=list)

    @property
    def transport(self) -> int:
        return sum(total for total, _ in self.by_receiver.values())

    @property
    def decrypted(self) -> int:
        return sum(opened for _, opened in self.by_receiver.values())


# ------------------------------------------------------------------ capture input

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
        if block_type == PCAPNG_IDB:
            interfaces.append(_pcapng_interface(body, order))
        elif block_type == PCAPNG_EPB:
            yield _pcapng_enhanced_packet(body, order, interfaces)
        elif block_type == PCAPNG_SPB and interfaces:
            caplen = min(struct.unpack_from(order + "I", body, 0)[0], len(body) - 4)
            yield Frame(0, interfaces[0][0], body[4:4 + caplen])
        offset += length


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
    ethertype, offset = layer
    if ethertype == ETHERTYPE_IPV4 and len(frame) >= offset + 20:
        if frame[offset + 9] != IPPROTO_UDP:
            return None
        end = offset + struct.unpack_from(">H", frame, offset + 2)[0]
        udp = offset + (frame[offset] & 0x0F) * 4
    elif ethertype == ETHERTYPE_IPV6 and len(frame) >= offset + 40:
        if frame[offset + 6] != IPPROTO_UDP:      # extension headers are not followed
            return None
        end = offset + 40 + struct.unpack_from(">H", frame, offset + 4)[0]
        udp = offset + 40
    else:
        return None
    end = min(end, len(frame))
    return frame[udp + 8:end] if end >= udp + 8 else None


# ------------------------------------------------------------------ key export input

def load_key_export(path) -> Dict[int, List[bytes]]:
    """``{receiver index: [32-byte key, ...]}`` from a MemDiver WireGuard key export."""
    with open(path, "rb") as handle:
        raw = handle.read()
    try:
        document = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise InputError(_not_json_hint(path, raw)) from None
    keys = keys_by_receiver(document)
    if keys is None:
        raise InputError("%s: not a MemDiver WireGuard key export; pass the "
                         "*.wg-transport.json written by --export keylog" % path)
    return keys


def _not_json_hint(path, raw: bytes) -> str:
    if b"LOCAL_STATIC_PRIVATE_KEY" in raw or b"keylog" in raw[:200]:
        return ("%s is the Wireshark key log, which holds no transport keys; pass the "
                "*.wg-transport.json written next to it" % path)
    return "%s: not JSON; pass the *.wg-transport.json written by --export keylog" % path


def keys_by_receiver(document) -> Optional[Dict[int, List[bytes]]]:
    """Keys per receiver index, or None when ``document`` is no supported export."""
    if isinstance(document, dict) and isinstance(document.get("keypairs"), list):
        return _transport_keys(document["keypairs"])
    if isinstance(document, list) and all(isinstance(e, dict) and "rows" in e for e in document):
        return _wireguard_go_row_keys(row for entry in document for row in entry["rows"])
    return None


def _transport_keys(keypairs) -> Dict[int, List[bytes]]:
    keys = collections.defaultdict(list)
    for pair in keypairs:
        for key_name, index_name in (("recv_key", "local_index"), ("send_key", "remote_index")):
            if pair.get(key_name) and pair.get(index_name) is not None:
                keys[int(pair[index_name])].append(base64.b64decode(pair[key_name]))
    return dict(keys)


def _wireguard_go_row_keys(rows) -> Dict[int, List[bytes]]:
    keys = collections.defaultdict(list)
    for row in rows:
        index_name = {"receive": "local_index", "send": "remote_index"}.get(row.get("kind"))
        if index_name and row.get("key_b64") and row.get(index_name) is not None:
            keys[int(row[index_name])].append(base64.b64decode(row["key_b64"]))
    return dict(keys)


# ------------------------------------------------------------------ decryption

def inner_packet(plaintext: bytes) -> Optional[bytes]:
    """The inner IP packet without WireGuard's zero padding; None for a keepalive."""
    if not plaintext:
        return None
    version = plaintext[0] >> 4
    if version == 4 and len(plaintext) >= 20:
        return plaintext[:struct.unpack_from(">H", plaintext, 2)[0]]
    if version == 6 and len(plaintext) >= 40:
        return plaintext[:40 + struct.unpack_from(">H", plaintext, 4)[0]]
    return plaintext


def inner_protocol(packet: bytes) -> str:
    number = packet[9] if packet[0] >> 4 == 4 and len(packet) > 9 else (
        packet[6] if len(packet) > 6 else -1)
    return INNER_PROTOCOLS.get(number, "IP protocol %d" % number)


def open_transport(payload: bytes, ciphers) -> Optional[bytes]:
    """The plaintext of a type-4 message under the first cipher whose tag verifies, else None."""
    from cryptography.exceptions import InvalidTag
    nonce = bytes(4) + payload[8:16]                  # the counter, little-endian on the wire
    for cipher in ciphers:
        try:
            return cipher.decrypt(nonce, payload[WG_TRANSPORT_HEADER:], None)
        except InvalidTag:
            continue
    return None


def decrypt_frames(frames, keys: Dict[int, List[bytes]]) -> DecryptResult:
    """Open every WireGuard transport message of ``frames`` with ``keys``."""
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    ciphers = {index: [ChaCha20Poly1305(key) for key in entries] for index, entries in keys.items()}
    result = DecryptResult()
    for frame in frames:
        payload = udp_payload(frame.data, frame.linktype)
        if payload is None or len(payload) < 4:
            continue
        result.message_types[payload[0]] += 1
        if payload[0] != WG_TRANSPORT or len(payload) < WG_TRANSPORT_HEADER + POLY1305_TAG:
            continue
        receiver = struct.unpack_from("<I", payload, 4)[0]
        tally = result.by_receiver[receiver]
        tally[0] += 1
        plaintext = open_transport(payload, ciphers.get(receiver, ()))
        if plaintext is not None:
            tally[1] += 1
            _record_plaintext(result, frame, plaintext)
    return result


def _record_plaintext(result: DecryptResult, frame: Frame, plaintext: bytes) -> None:
    packet = inner_packet(plaintext)
    if packet is None:
        result.keepalives += 1
        return
    result.inner_protocols[inner_protocol(packet)] += 1
    result.packets.append((frame, packet))


# ------------------------------------------------------------------ output

def write_raw_pcap(path, packets) -> None:
    """Write ``(Frame, IP packet)`` pairs as a classic pcap, LINKTYPE_RAW: microsecond
    timestamps when every timestamp is a whole microsecond, else nanosecond timestamps."""
    nanosecond = any(frame.timestamp_ns % 1000 for frame, _ in packets)
    magic, unit = (b"\x4d\x3c\xb2\xa1", 1) if nanosecond else (b"\xd4\xc3\xb2\xa1", 1000)
    with open(path, "wb") as handle:
        handle.write(magic + struct.pack("<HHiIII", 2, 4, 0, 0, 262144, LINKTYPE_RAW))
        for frame, packet in packets:
            seconds, fraction = divmod(frame.timestamp_ns, 10**9)
            handle.write(struct.pack("<IIII", seconds, fraction // unit, len(packet), len(packet)))
            handle.write(packet)


def summary_lines(result: DecryptResult) -> List[str]:
    """Human-readable counts; contains no key material."""
    types = ", ".join("%s %d" % (MESSAGE_NAMES.get(t, "type %d" % t), n)
                      for t, n in sorted(result.message_types.items()))
    lines = ["WireGuard messages: " + (types or "none"),
             "transport packets decrypted: %d of %d (%d keepalive(s))"
             % (result.decrypted, result.transport, result.keepalives)]
    if result.inner_protocols:
        lines.append("inner packets: " + ", ".join(
            "%s %d" % item for item in result.inner_protocols.most_common()))
    for receiver, (total, opened) in sorted(result.by_receiver.items(),
                                            key=lambda item: (-item[1][1], item[0])):
        lines.append("  receiver 0x%08x: %d of %d" % (receiver, opened, total))
    return lines


def diagnosis(result: DecryptResult, keys: Dict[int, List[bytes]]) -> Optional[str]:
    """Why nothing was decrypted, or None when something was."""
    if result.decrypted:
        return None
    if not keys:
        return "the key export holds no transport key (no proven keypair)"
    if not result.transport:
        return "the capture holds no WireGuard transport message"
    if not set(keys) & set(result.by_receiver):
        return ("no receiver index of the key export occurs in the capture (export: %s); "
                "the keys belong to another session"
                % ", ".join("0x%08x" % index for index in sorted(keys)))
    return "matching receiver indices, but no authentication tag verified"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Decrypt WireGuard transport packets of a wire capture with the transport "
                    "keys exported by MemDiver's linux.wireguard or memdiver.wireguard_go plugin.",
        epilog="Prints counts only, never key bytes. Exit status: 0 decrypted, 1 nothing "
               "decrypted, 2 bad input.")
    parser.add_argument("capture", help="wire capture of the WireGuard underlay (pcap or pcapng)")
    parser.add_argument("key_export", help="*.wg-transport.json from --export keylog, or "
                                           "wireguard_go.json from --export json")
    parser.add_argument("-o", "--output", required=True,
                        help="pcap to write the decrypted inner IP packets to")
    args = parser.parse_args(argv)
    try:
        keys = load_key_export(args.key_export)
        frames = read_capture(args.capture)
    except (InputError, OSError) as error:
        print("error: %s" % error, file=sys.stderr)
        return 2
    result = decrypt_frames(frames, keys)
    write_raw_pcap(args.output, result.packets)
    print("\n".join(summary_lines(result)))
    print("wrote %d decrypted packet(s) to %s" % (len(result.packets), args.output))
    problem = diagnosis(result, keys)
    if problem:
        print("error: %s" % problem, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

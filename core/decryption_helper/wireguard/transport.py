"""Open WireGuard type-4 transport messages with transport keys from memory.

ChaCha20-Poly1305, nonce = 4 zero bytes || little-endian counter, no
associated data. Only messages whose tag verifies count as decrypted. The
inner IP packet loses WireGuard's zero padding; an empty plaintext is a
keepalive. ``cryptography`` is imported on use only.
"""

from __future__ import annotations

import collections
import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .capture import Frame, read_capture, udp_payload
from .keys import KeysByReceiver, load_key_export

WG_TRANSPORT = 4
WG_TRANSPORT_HEADER = 16
POLY1305_TAG = 16
INNER_PROTOCOLS = {1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPv6"}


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
    """The name of the inner packet's IP protocol (``ICMP``, ``TCP``, ...)."""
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


def decrypt_frames(frames, keys: KeysByReceiver) -> DecryptResult:
    """Open every WireGuard transport message of ``frames`` with ``keys``."""
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    ciphers = {index: [ChaCha20Poly1305(key) for key in entries] for index, entries in keys.items()}
    result = DecryptResult()
    for frame in frames:
        payload = udp_payload(frame.data, frame.linktype)
        if payload is None or len(payload) < 4:
            continue
        result.message_types[payload[0]] += 1
        if payload[0] == WG_TRANSPORT and len(payload) >= WG_TRANSPORT_HEADER + POLY1305_TAG:
            _open_message(result, frame, payload, ciphers)
    return result


def decrypt_capture(capture_path, key_export_path) -> Tuple[KeysByReceiver, DecryptResult]:
    """Load the key export, then open the transport messages of the capture with it.

    Raises ``InputError`` (or ``OSError``) for an unusable input file.
    """
    keys = load_key_export(key_export_path)
    return keys, decrypt_frames(read_capture(capture_path), keys)


def _open_message(result: DecryptResult, frame: Frame, payload: bytes, ciphers) -> None:
    receiver = struct.unpack_from("<I", payload, 4)[0]
    tally = result.by_receiver[receiver]
    tally[0] += 1
    plaintext = open_transport(payload, ciphers.get(receiver, ()))
    if plaintext is not None:
        tally[1] += 1
        _record_plaintext(result, frame, plaintext)


def _record_plaintext(result: DecryptResult, frame: Frame, plaintext: bytes) -> None:
    packet = inner_packet(plaintext)
    if packet is None:
        result.keepalives += 1
        return
    result.inner_protocols[inner_protocol(packet)] += 1
    result.packets.append((frame, packet))

"""Packet openers: one per direction, called packet after packet."""

from __future__ import annotations

import hmac
import struct
from dataclasses import dataclass
from typing import Optional

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.poly1305 import Poly1305

from .wire import MAC_ALGORITHMS, MAX_PACKET_LENGTH, read_u32


@dataclass
class OpenedPacket:
    length: int
    body: bytes  # padding_length byte, payload, padding
    verified: Optional[bool]  # None: no MAC key to check with
    end: int

    @property
    def padding(self) -> int:
        return self.body[0]

    @property
    def payload(self) -> bytes:
        return self.body[1:len(self.body) - self.padding]


def chacha20(key: bytes, counter: int, seq: int, data: bytes) -> bytes:
    """OpenSSH's ChaCha20: 64-bit LE block counter || 64-bit BE sequence number."""
    nonce = struct.pack("<Q", counter) + struct.pack(">Q", seq)
    return Cipher(algorithms.ChaCha20(key, nonce), mode=None).encryptor().update(data)


class ChaChaPolyOpener:
    """chacha20-poly1305@openssh.com (OpenSSH PROTOCOL.chacha20poly1305)."""

    def __init__(self, key: bytes):
        self.main_key, self.header_key = key[:32], key[32:64]

    def open(self, data: bytes, position: int, seq: int) -> Optional[OpenedPacket]:
        encrypted_length = data[position:position + 4]
        if len(encrypted_length) < 4:
            return None
        length = read_u32(chacha20(self.header_key, 0, seq, encrypted_length))
        end = position + 4 + length + 16
        if not 5 <= length <= MAX_PACKET_LENGTH or end > len(data):
            return None
        poly_key = chacha20(self.main_key, 0, seq, bytes(32))
        tag = Poly1305.generate_tag(poly_key, data[position:position + 4 + length])
        verified = hmac.compare_digest(tag, data[position + 4 + length:end])
        body = chacha20(self.main_key, 1, seq, data[position + 4:position + 4 + length])
        return OpenedPacket(length, body, verified, end)


class AesCtrOpener:
    """aesNNN-ctr, one continuous CTR stream per direction, optional HMAC."""

    def __init__(self, key: bytes, iv: bytes, mac_name: str, mac_key: Optional[bytes]):
        self.decryptor = Cipher(algorithms.AES(key), modes.CTR(iv)).decryptor()
        self.digest, self.mac_length, self.etm = MAC_ALGORITHMS[mac_name]
        self.mac_key = mac_key

    def open(self, data: bytes, position: int, seq: int) -> Optional[OpenedPacket]:
        if self.etm:
            return self._open_encrypt_then_mac(data, position, seq)
        return self._open_mac_then_encrypt(data, position, seq)

    def _open_mac_then_encrypt(self, data: bytes, position: int, seq: int) -> Optional[OpenedPacket]:
        first_block = data[position:position + 16]
        if len(first_block) < 16:
            return None
        head = self.decryptor.update(first_block)
        length = read_u32(head)
        end = position + 4 + length + self.mac_length
        if not 12 <= length <= MAX_PACKET_LENGTH or (4 + length) % 16 or end > len(data):
            return None
        body = head[4:] + self.decryptor.update(data[position + 16:position + 4 + length])
        tag = data[position + 4 + length:end]
        return OpenedPacket(length, body, self._verify(seq, head[:4] + body, tag), end)

    def _open_encrypt_then_mac(self, data: bytes, position: int, seq: int) -> Optional[OpenedPacket]:
        if position + 4 > len(data):
            return None
        length = read_u32(data, position)
        end = position + 4 + length + self.mac_length
        if not 16 <= length <= MAX_PACKET_LENGTH or length % 16 or end > len(data):
            return None
        body = self.decryptor.update(data[position + 4:position + 4 + length])
        tag = data[position + 4 + length:end]
        return OpenedPacket(length, body, self._verify(seq, data[position:position + 4 + length], tag), end)

    def _verify(self, seq: int, message: bytes, tag: bytes) -> Optional[bool]:
        if self.mac_key is None:
            return None
        expected = hmac.new(self.mac_key, struct.pack(">I", seq) + message, self.digest).digest()
        return hmac.compare_digest(expected[:self.mac_length], tag)

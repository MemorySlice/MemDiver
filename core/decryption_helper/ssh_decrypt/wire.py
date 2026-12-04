"""Byte helpers, wire constants and the SSH field reader.

Cipher key lengths and the RFC 4251 ``string`` encoder come from the key
derivation module of the plugins (``vol3plugins/linux/secrets/ssh_kdf.py``);
this module adds what the decrypter needs on top (MAC tag lengths,
encrypt-then-MAC, hashlib names).
"""

from __future__ import annotations

import struct
from typing import List

from memdiver.vol3plugins.linux.secrets.ssh_kdf import CIPHERS
from memdiver.vol3plugins.linux.secrets.ssh_kdf import encode_string as ssh_string

DIRECTIONS = ("c2s", "s2c")
CHACHA = "chacha20-poly1305@openssh.com"
AES_CTR_KEY_LENGTHS = {name: CIPHERS[name][0] for name in ("aes128-ctr", "aes192-ctr", "aes256-ctr")}
MAC_ALGORITHMS = {  # name -> (hashlib name, tag length, encrypt-then-MAC)
    "hmac-sha2-256": ("sha256", 32, False),
    "hmac-sha2-512": ("sha512", 64, False),
    "hmac-sha1": ("sha1", 20, False),
    "hmac-sha2-256-etm@openssh.com": ("sha256", 32, True),
    "hmac-sha2-512-etm@openssh.com": ("sha512", 64, True),
    "hmac-sha1-etm@openssh.com": ("sha1", 20, True),
}
STRICT_KEX_CLIENT = "kex-strict-c-v00@openssh.com"
STRICT_KEX_SERVER = "kex-strict-s-v00@openssh.com"
MAX_PACKET_LENGTH = 256 * 1024
MIN_KNOWN_CONTINUATION = 6
MIN_KNOWN_CONTINUATION_ETM = 2  # -etm: the clear length field leaves 18 known bytes
MSG_KEXINIT, MSG_NEWKEYS = 20, 21
MSG_SERVICE_REQUEST, MSG_SERVICE_ACCEPT, MSG_EXT_INFO = 5, 6, 7
MSG_NAMES = {
    1: "DISCONNECT", 2: "IGNORE", 3: "UNIMPLEMENTED", 4: "DEBUG", 5: "SERVICE_REQUEST",
    6: "SERVICE_ACCEPT", 7: "EXT_INFO", 8: "NEWCOMPRESS", 20: "KEXINIT", 21: "NEWKEYS",
    50: "USERAUTH_REQUEST", 51: "USERAUTH_FAILURE", 52: "USERAUTH_SUCCESS",
    53: "USERAUTH_BANNER", 80: "GLOBAL_REQUEST", 81: "REQUEST_SUCCESS", 82: "REQUEST_FAILURE",
    90: "CHANNEL_OPEN", 91: "CHANNEL_OPEN_CONFIRMATION", 92: "CHANNEL_OPEN_FAILURE",
    93: "CHANNEL_WINDOW_ADJUST", 94: "CHANNEL_DATA", 95: "CHANNEL_EXTENDED_DATA",
    96: "CHANNEL_EOF", 97: "CHANNEL_CLOSE", 98: "CHANNEL_REQUEST", 99: "CHANNEL_SUCCESS",
    100: "CHANNEL_FAILURE", 192: "PING@openssh.com", 193: "PONG@openssh.com",
}


def known_message_number(number: int) -> bool:
    """A named message, or one of the kex (30-49) and userauth-method (60-79) ranges."""
    return number in MSG_NAMES or 30 <= number <= 49 or 60 <= number <= 79


def xor_bytes(left: bytes, right: bytes) -> bytes:
    size = min(len(left), len(right))
    value = int.from_bytes(left[:size], "big") ^ int.from_bytes(right[:size], "big")
    return value.to_bytes(size, "big")


def increment_block(block: bytes) -> bytes:
    """Add one to a 128-bit big-endian counter block (SSH CTR mode)."""
    return ((int.from_bytes(block, "big") + 1) % (1 << 128)).to_bytes(16, "big")


def read_u32(data: bytes, offset: int = 0) -> int:
    return struct.unpack(">I", data[offset:offset + 4])[0]


class Reader:
    """Sequential reader for SSH wire types (RFC 4251 section 5)."""

    def __init__(self, data: bytes, position: int = 0):
        self.data, self.position = data, position

    def take(self, size: int) -> bytes:
        if size < 0 or self.position + size > len(self.data):
            raise ValueError("short read")
        chunk = self.data[self.position:self.position + size]
        self.position += size
        return chunk

    def byte(self) -> int:
        return self.take(1)[0]

    def boolean(self) -> bool:
        return self.byte() != 0

    def u32(self) -> int:
        return read_u32(self.take(4))

    def string(self) -> bytes:
        return self.take(self.u32())

    def text(self) -> str:
        return self.string().decode("utf-8", "replace")

    def name_list(self) -> List[str]:
        names = self.text()
        return names.split(",") if names else []

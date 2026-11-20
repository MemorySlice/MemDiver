"""Synthetic OpenSSH shielded keys for the ``ssh_hostkeys`` / ``openssh_shield`` tests.

Ground truth that does NOT come from the code under test: the key pairs, their private
serialisations and public blobs are built from ``cryptography`` objects, and the shield is
AES-256-CTR from ``cryptography`` (OpenSSH ``sshkey_shield_private``: SHA-512 of a 16 KiB
pre-key, key = bytes 0-31, IV = bytes 32-47, plaintext padded 1, 2, 3, ... to 16 bytes).

``struct sshkey`` is laid out as OpenSSH 9.6p1 on x86_64 (168 bytes): ``ed25519_pk`` at 48 and
the four shield members ``shielded_private`` / ``shielded_len`` / ``shield_prekey`` /
``shield_prekey_len`` at 136 / 144 / 152 / 160.
"""
from __future__ import annotations

import base64
import hashlib
import random
import struct
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

PREKEY_LEN = 16384
STRUCT_LEN = 168
ED25519_PK_AT = 48
SHIELD_AT = 136
PAGE = 4096
CURVES = {"nistp256": ec.SECP256R1(), "nistp384": ec.SECP384R1(), "nistp521": ec.SECP521R1()}


def sshstr(value: bytes) -> bytes:
    return struct.pack(">I", len(value)) + value


def mpint(value: int) -> bytes:
    return sshstr(value.to_bytes((value.bit_length() + 8) // 8, "big") if value else b"")


@dataclass
class Key:
    """One key pair: its type name, private serialisation and public blob (ground truth)."""

    type: str
    private: bytes
    public_blob: bytes
    raw_public: bytes = b""
    obj: object = None

    @property
    def fingerprint(self) -> str:
        return "SHA256:" + base64.b64encode(hashlib.sha256(self.public_blob).digest()).decode().rstrip("=")


def _public_blob(private_key) -> bytes:
    line = private_key.public_key().public_bytes(serialization.Encoding.OpenSSH,
                                                 serialization.PublicFormat.OpenSSH)
    return base64.b64decode(line.split()[1])


def ed25519_key(seed: bytes = None) -> Key:
    key = (ed25519.Ed25519PrivateKey.from_private_bytes(seed) if seed
           else ed25519.Ed25519PrivateKey.generate())
    seed = key.private_bytes_raw()
    public = key.public_key().public_bytes_raw()
    private = sshstr(b"ssh-ed25519") + sshstr(public) + sshstr(seed + public)
    return Key("ssh-ed25519", private, _public_blob(key), public, key)


def ecdsa_key(curve: str = "nistp256") -> Key:
    key = ec.generate_private_key(CURVES[curve])
    name = ("ecdsa-sha2-" + curve).encode()
    point = key.public_key().public_bytes(serialization.Encoding.X962,
                                          serialization.PublicFormat.UncompressedPoint)
    private = sshstr(name) + sshstr(curve.encode()) + sshstr(point) + mpint(key.private_numbers().private_value)
    return Key(name.decode(), private, _public_blob(key), b"", key)


def rsa_key(bits: int = 2048) -> Key:
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    nums = key.private_numbers()
    private = sshstr(b"ssh-rsa") + b"".join(mpint(v) for v in (
        nums.public_numbers.n, nums.public_numbers.e, nums.d, nums.iqmp, nums.p, nums.q))
    return Key("ssh-rsa", private, _public_blob(key), b"", key)


def padded(private: bytes) -> bytes:
    out, pad = bytearray(private), 0
    while len(out) % 16:
        pad += 1
        out.append(pad)
    return bytes(out)


def shield(private: bytes, prekey: bytes) -> bytes:
    digest = hashlib.sha512(prekey).digest()
    encryptor = Cipher(algorithms.AES(digest[:32]), modes.CTR(digest[32:48])).encryptor()
    return encryptor.update(padded(private)) + encryptor.finalize()


def sshkey_struct(shielded_va: int, shielded_len: int, prekey_va: int, ed25519_pk_va: int = 0,
                  key_type: int = 3) -> bytes:
    """``struct sshkey`` (9.6p1 x86_64): type, a public-only ``ed25519_pk`` and the shield members."""
    out = bytearray(STRUCT_LEN)
    struct.pack_into("<i", out, 0, key_type)
    struct.pack_into("<Q", out, ED25519_PK_AT, ed25519_pk_va)
    struct.pack_into("<QQQQ", out, SHIELD_AT, shielded_va, shielded_len, prekey_va, PREKEY_LEN)
    return bytes(out)


@dataclass
class Planted:
    key: Key
    struct_va: int
    prekey_va: int
    shielded_va: int
    shielded_len: int

    @property
    def shield_va(self) -> int:
        return self.struct_va + SHIELD_AT


@dataclass
class Heap:
    """A synthetic heap region holding shielded keys; ``data`` starts at ``base``."""

    base: int
    data: bytearray
    planted: list = field(default_factory=list)

    def flip(self, va: int, bit: int = 0) -> None:
        self.data[va - self.base] ^= 1 << bit


def heap_with(keys, base: int = 0x5555_5555_0000, size: int = 1 << 20, seed: int = 7,
              fill=None) -> Heap:
    """``keys`` shielded in a ``size``-byte heap at ``base``: per key a 16 KiB pre-key, the blob,
    the struct and (Ed25519) the public key buffer, 16-aligned like malloc. ``fill`` = noise byte
    source (default: random bytes)."""
    rng = random.Random(seed)
    data = bytearray(fill(size) if fill else rng.randbytes(size))
    heap, at = Heap(base, data), 0x1000
    for key in keys:
        prekey = rng.randbytes(PREKEY_LEN)
        blob = shield(key.private, prekey)
        prekey_at, blob_at = at, at + PREKEY_LEN + 0x40
        pk_at = blob_at + len(blob) + 0x40
        struct_at = pk_at + 0x40
        data[prekey_at:prekey_at + PREKEY_LEN] = prekey
        data[blob_at:blob_at + len(blob)] = blob
        pk_va = base + pk_at if key.raw_public else 0
        if key.raw_public:
            data[pk_at:pk_at + 32] = key.raw_public
        data[struct_at:struct_at + STRUCT_LEN] = sshkey_struct(base + blob_at, len(blob),
                                                               base + prekey_at, pk_va)
        heap.planted.append(Planted(key, base + struct_at, base + prekey_at, base + blob_at, len(blob)))
        at = (struct_at + STRUCT_LEN + 0x1000) & ~0xF
    assert at < size, "heap too small for the planted keys"
    return heap


def write_msl(path: Path, regions, pid: int = 4242) -> Path:
    """An ``.msl`` with one HEAP region per ``(base, bytes)``."""
    from memdiver.msl.enums import RegionType
    from memdiver.msl.writer import MslWriter
    writer = MslWriter(path, pid=pid)
    for base, data in regions:
        writer.add_memory_region(base, bytes(data), region_type=RegionType.HEAP)
    writer.add_end_of_capture()
    writer.write()
    return path

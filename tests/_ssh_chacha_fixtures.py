"""Shared chacha20-poly1305@openssh.com fixtures for the ssh packet-residue tests.

Packets are sealed here with ``cryptography`` (ChaCha20 with the 16-byte nonce
``LE64(block counter) || BE64(seq)``, then Poly1305), deliberately WITHOUT any helper
from the code under test: a bug shared by builder and verifier would otherwise make
both sides agree and the test pass for nothing.

``cryptography`` is imported lazily so a test module can still ``importorskip`` it.
"""

from __future__ import annotations

import struct
from typing import Iterable, Tuple, Union


def stream(key32: bytes, counter: int, seq: int, data: Union[bytes, int]) -> bytes:
    """ChaCha20 over *data* (``int`` = that many zero bytes: the raw key stream) at (counter, seq)."""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms

    nonce16 = struct.pack("<Q", counter) + struct.pack(">Q", seq)
    plain = bytes(data)  # bytes(int) is that many zero bytes
    return Cipher(algorithms.ChaCha20(key32, nonce16), mode=None).encryptor().update(plain)


def plain_packet(msg_type: int = 94, body: bytes = b"channel data residue", padding: int = 4) -> bytes:
    """``padding_length || payload || padding``, its length a multiple of 8."""
    payload = bytes([msg_type]) + body
    padding += -(1 + len(payload) + padding) % 8
    return bytes([padding]) + payload + bytes(range(1, padding + 1))


def seal(key: bytes, seq: int, plain: bytes) -> Tuple[bytes, bytes, bytes]:
    """``(enc_len, ciphertext, tag)`` of one packet per PROTOCOL.chacha20poly1305."""
    from cryptography.hazmat.primitives.poly1305 import Poly1305

    k2, k1 = key[:32], key[32:]
    enc_len = stream(k1, 0, seq, struct.pack(">I", len(plain)))
    ciphertext = stream(k2, 1, seq, plain)
    return enc_len, ciphertext, Poly1305.generate_tag(stream(k2, 0, seq, 32), enc_len + ciphertext)


def assemble(form: str, key: bytes, seq: int, plain: bytes) -> bytes:
    """``wire`` = enc_len || ciphertext || tag; ``in-place`` = plain length || plaintext || tag."""
    enc_len, ciphertext, tag = seal(key, seq, plain)
    if form == "wire":
        return enc_len + ciphertext + tag
    return struct.pack(">I", len(plain)) + plain + tag


def wire(key: bytes, seq: int = 5, **packet) -> bytes:
    return assemble("wire", key, seq, plain_packet(**packet))


def in_place(key: bytes, seq: int = 5, **packet) -> bytes:
    return assemble("in-place", key, seq, plain_packet(**packet))


def flip(key: bytes, bit: int = 0) -> bytes:
    """*key* with one bit inverted."""
    out = bytearray(key)
    out[bit // 8] ^= 1 << (bit % 8)
    return bytes(out)


def assert_no_key_bytes(blobs: Iterable[bytes], keys: Iterable[bytes]) -> None:
    """No blob holds any key as raw bytes, hex, an 8-byte prefix, or the hex of that prefix."""
    for blob in blobs:
        for key in keys:
            for needle in (key, key.hex().encode(), key[:8], key[:8].hex().encode()):
                assert needle not in blob, "key material leaked: %r..." % (needle[:8],)

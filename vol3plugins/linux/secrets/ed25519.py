"""Ed25519 public keys (RFC 8032) for proving OpenSSH Ed25519 private keys recovered from memory.

An OpenSSH ``ssh-ed25519`` private key -- what ``sshkey_private_serialize()`` writes, which is
also the plaintext of a shielded ``struct sshkey`` (OpenSSH >= 8.1) -- carries the 32-byte
public key ``A`` and the 64-byte secret ``seed || A``.  ``public_key(seed) == A`` re-derives
``A`` from the seed alone (RFC 8032 section 5.1.5: SHA-512 the seed, prune the low half into
the scalar ``s``, encode ``[s]B``), so a seed found in memory is proven once it reproduces the
public key that the host-key blob or its ``SHA256:`` fingerprint names.  The copy of ``A`` in
the second half of the secret proves nothing on its own: it is a byte copy, not a derivation.

Self-contained on purpose: at module level this file imports only the Python standard
library (no MemDiver, no Volatility 3, no sibling module, no relative import) and it never
reads ``__file__``, so it can be pasted verbatim into a generated single-file plugin.  There
is no library accelerator (a proof derives a few keys per process, a few milliseconds each),
so ``backend()`` always reports ``"pure-python"``.  Not constant-time: this module proves
keys, it never signs with them.
"""

import hashlib
from typing import Tuple

_ED25519_P = 2 ** 255 - 19
# RFC 8032 section 5.1, Table 1: d = -121665/121666 mod p and the base point B = (x, 4/5).
_ED25519_D = 37095705934669439343138083508754565189542113879843219016388785533085940283555
_ED25519_BX = 15112221349535400772501151409588531511454012693041857206046113283949847762202
_ED25519_BY = 46316835694926478169428394003475163141307993866256225615783033603165251855960
_ED25519_D2 = 2 * _ED25519_D % _ED25519_P
_ED25519_SEED_SIZE = 32

# Extended homogeneous coordinates (X, Y, Z, T): x = X/Z, y = Y/Z, x*y = T/Z.
_Ed25519Point = Tuple[int, int, int, int]
_ED25519_BASE = (_ED25519_BX, _ED25519_BY, 1, _ED25519_BX * _ED25519_BY % _ED25519_P)


def backend() -> str:
    """Always ``"pure-python"``: this module has no library-accelerated path."""
    return "pure-python"


def _ed25519_checked_seed(seed: bytes) -> bytes:
    # memoryview() refuses an int, where bytes(32) would silently be 32 zero bytes.
    seed = bytes(memoryview(seed))
    if len(seed) != _ED25519_SEED_SIZE:
        raise ValueError("Ed25519 seed must be 32 bytes, got %d" % len(seed))
    return seed


def _ed25519_add(p: _Ed25519Point, q: _Ed25519Point) -> _Ed25519Point:
    """RFC 8032 section 5.1.4 addition (complete for a = -1: also doubles, also the identity)."""
    m = _ED25519_P
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = (y1 - x1) * (y2 - x2) % m
    b = (y1 + x1) * (y2 + x2) % m
    c = t1 * _ED25519_D2 * t2 % m
    d = 2 * z1 * z2 % m
    e, f, g, h = b - a, d - c, d + c, b + a
    return e * f % m, g * h % m, f * g % m, e * h % m


def _ed25519_double(p: _Ed25519Point) -> _Ed25519Point:
    """RFC 8032 section 5.1.4 dedicated doubling (T of the input is not needed)."""
    m = _ED25519_P
    x1, y1, z1, _ = p
    a, b = x1 * x1 % m, y1 * y1 % m
    c = 2 * z1 * z1 % m
    h = a + b
    e = h - (x1 + y1) * (x1 + y1) % m
    g = a - b
    f = c + g
    return e * f % m, g * h % m, f * g % m, e * h % m


def _ed25519_base_multiple(scalar: int) -> _Ed25519Point:
    """``[scalar]B`` by left-to-right double-and-add (``scalar`` >= 1)."""
    acc = _ED25519_BASE
    for bit in bin(scalar)[3:]:
        acc = _ed25519_double(acc)
        if bit == "1":
            acc = _ed25519_add(acc, _ED25519_BASE)
    return acc


def _ed25519_encode(point: _Ed25519Point) -> bytes:
    """RFC 8032 section 5.1.2: little-endian y with the low bit of x in bit 255."""
    m = _ED25519_P
    x, y, z, _ = point
    z_inverse = pow(z, m - 2, m)
    x, y = x * z_inverse % m, y * z_inverse % m
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _ed25519_secret_scalar(seed: bytes) -> int:
    """RFC 8032 section 5.1.5 steps 1-3: prune the low half of SHA-512(seed) into ``s``."""
    pruned = bytearray(hashlib.sha512(seed).digest()[:32])
    pruned[0] &= 248
    pruned[31] &= 127
    pruned[31] |= 64
    return int.from_bytes(pruned, "little")


def public_key(seed: bytes) -> bytes:
    """The 32-byte Ed25519 public key ``A`` of a 32-byte private ``seed`` (RFC 8032 5.1.5).

    ``seed`` is the first half of OpenSSH's 64-byte ``ssh-ed25519`` secret ``seed || A``
    (libsodium's ``crypto_sign`` secret key has the same layout).  Any bytes-like value is
    accepted; a length other than 32 raises ``ValueError``.
    """
    scalar = _ed25519_secret_scalar(_ed25519_checked_seed(seed))
    return _ed25519_encode(_ed25519_base_multiple(scalar))

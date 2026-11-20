"""NIST P-256/P-384/P-521 public points for proving OpenSSH ECDSA private keys recovered from memory.

An OpenSSH ``ecdsa-sha2-nistpNNN`` private key -- what ``sshkey_private_serialize()`` writes,
which is also the plaintext of a shielded ``struct sshkey`` (OpenSSH >= 8.1) -- carries the
curve name, the public point ``Q`` as an uncompressed SEC1 string and the private scalar ``d``
as an mpint.  ``public_point(curve, d) == Q`` re-derives ``Q = d*G`` from the scalar alone, so
a ``d`` found in memory is proven once it reproduces the public key that the host-key blob or
its ``SHA256:`` fingerprint names.  ``is_on_curve`` is the cheap sanity check of a ``Q`` read
from memory: it never proves a key, it only rejects bytes that cannot be a public point.

Curves carry their SSH names (RFC 5656 section 10.1): ``"nistp256"``, ``"nistp384"`` and
``"nistp521"`` are secp256r1, secp384r1 and secp521r1 (FIPS 186-4 appendix D.1.2), all
``y^2 = x^3 - 3x + b`` over a prime field.

Self-contained on purpose: at module level this file imports only the Python standard
library (no MemDiver, no Volatility 3, no sibling module, no relative import) and it never
reads ``__file__``, so it can be pasted verbatim into a generated single-file plugin.  There
is no library accelerator, so ``backend()`` always reports ``"pure-python"``: Jacobian
coordinates with the a = -3 doubling and a left-to-right double-and-add with mixed (affine G)
additions; one ``public_point`` costs a few milliseconds even on P-521.  Not constant-time:
this module proves keys, it never signs with them.
"""

from typing import NamedTuple, Tuple

CURVES = ("nistp256", "nistp384", "nistp521")


class _NistecCurve(NamedTuple):
    p: int  # field prime
    n: int  # order of G (prime; every curve here has cofactor 1)
    b: int  # y^2 = x^3 - 3x + b
    gx: int
    gy: int


# FIPS 186-4 appendix D.1.2.3 / D.1.2.4 / D.1.2.5 (SEC 2 secp256r1 / secp384r1 / secp521r1).
_NISTEC_CURVES = {
    "nistp256": _NistecCurve(
        p=2 ** 256 - 2 ** 224 + 2 ** 192 + 2 ** 96 - 1,
        n=0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
        b=0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
        gx=0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
        gy=0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
    ),
    "nistp384": _NistecCurve(
        p=2 ** 384 - 2 ** 128 - 2 ** 96 + 2 ** 32 - 1,
        n=int("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF"
              "581A0DB248B0A77AECEC196ACCC52973", 16),
        b=int("B3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875A"
              "C656398D8A2ED19D2A85C8EDD3EC2AEF", 16),
        gx=int("AA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A38"
               "5502F25DBF55296C3A545E3872760AB7", 16),
        gy=int("3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C0"
               "0A60B1CE1D7E819D7A431D7C90EA0E5F", 16),
    ),
    "nistp521": _NistecCurve(
        p=2 ** 521 - 1,
        n=int("01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
              "FA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409", 16),
        b=int("0051953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF1"
              "09E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F00", 16),
        gx=int("00C6858E06B70404E9CD9E3ECB662395B4429C648139053FB521F828AF606B4D"
               "3DBAA14B5E77EFE75928FE1DC127A2FFA8DE3348B3C1856A429BF97E7E31C2E5BD66", 16),
        gy=int("011839296A789A3BC0045C8A5FB42C7D1BD998F54449579B446817AFBD17273E"
               "662C97EE72995EF42640C550B9013FAD0761353C7086A272C24088BE94769FD16650", 16),
    ),
}

# Jacobian coordinates (X, Y, Z): x = X/Z^2, y = Y/Z^3; Z == 0 is the point at infinity.
_NistecPoint = Tuple[int, int, int]
_NISTEC_INFINITY = (1, 1, 0)
_NISTEC_UNCOMPRESSED = 0x04  # SEC1 section 2.3.3 prefix of an uncompressed point


def backend() -> str:
    """Always ``"pure-python"``: this module has no library-accelerated path."""
    return "pure-python"


def _nistec_curve(curve: str) -> _NistecCurve:
    try:
        return _NISTEC_CURVES[curve]
    except (KeyError, TypeError):
        raise ValueError("unknown curve %r (expected one of %s)" % (curve, ", ".join(CURVES))) from None


def field_bytes(curve: str) -> int:
    """Bytes in one field element of ``curve``: 32, 48 or 66 (``ValueError`` if unknown)."""
    return (_nistec_curve(curve).p.bit_length() + 7) // 8


def _nistec_double(point: _NistecPoint, p: int) -> _NistecPoint:
    """Jacobian doubling with a = -3: M = 3(X - Z^2)(X + Z^2), S = 4XY^2."""
    x1, y1, z1 = point
    if not z1 or not y1:
        return _NISTEC_INFINITY
    zz = z1 * z1 % p
    m = 3 * (x1 - zz) * (x1 + zz) % p
    yy = y1 * y1 % p
    s = 4 * x1 * yy % p
    x3 = (m * m - 2 * s) % p
    return x3, (m * (s - x3) - 8 * yy * yy) % p, 2 * y1 * z1 % p


def _nistec_add_affine(point: _NistecPoint, x2: int, y2: int, p: int) -> _NistecPoint:
    """Mixed addition ``point + (x2, y2)`` of a Jacobian and an affine point."""
    x1, y1, z1 = point
    if not z1:
        return x2, y2, 1
    z1z1 = z1 * z1 % p
    h = (x2 * z1z1 - x1) % p
    r = (y2 * z1 * z1z1 - y1) % p
    if not h:  # same x: the points are equal (double) or opposite (infinity)
        return _nistec_double(point, p) if not r else _NISTEC_INFINITY
    hh = h * h % p
    hhh = h * hh % p
    v = x1 * hh % p
    x3 = (r * r - hhh - 2 * v) % p
    return x3, (r * (v - x3) - y1 * hhh) % p, z1 * h % p


def _nistec_affine(point: _NistecPoint, p: int) -> Tuple[int, int]:
    x, y, z = point
    z_inverse = pow(z, p - 2, p)
    zz_inverse = z_inverse * z_inverse % p
    return x * zz_inverse % p, y * zz_inverse * z_inverse % p


def public_point(curve: str, d: int) -> bytes:
    """``d*G`` on ``curve`` as an uncompressed SEC1 point ``0x04 || X || Y``.

    ``X`` and ``Y`` are big-endian and ``field_bytes(curve)`` long each -- exactly the ``Q``
    string of an OpenSSH ``ecdsa-sha2-<curve>`` key.  ``ValueError`` for an unknown curve or
    a scalar outside ``[1, n - 1]``.
    """
    params = _nistec_curve(curve)
    if not 1 <= d < params.n:
        raise ValueError("%s private scalar must be in [1, n - 1]" % curve)
    acc = (params.gx, params.gy, 1)
    for bit in bin(d)[3:]:
        acc = _nistec_double(acc, params.p)
        if bit == "1":
            acc = _nistec_add_affine(acc, params.gx, params.gy, params.p)
    x, y = _nistec_affine(acc, params.p)
    size = field_bytes(curve)
    return bytes([_NISTEC_UNCOMPRESSED]) + x.to_bytes(size, "big") + y.to_bytes(size, "big")


def is_on_curve(curve: str, point: bytes) -> bool:
    """True when ``point`` is an uncompressed SEC1 encoding of an affine point of ``curve``.

    Requires the ``0x04`` prefix, exactly ``1 + 2 * field_bytes(curve)`` bytes, both
    coordinates below ``p`` (a non-canonical ``x + p`` is rejected, not reduced) and
    ``y^2 == x^3 - 3x + b (mod p)``.  Malformed input gives ``False``, never an exception;
    only an unknown ``curve`` raises ``ValueError`` (check ``curve in CURVES`` first).
    """
    params = _nistec_curve(curve)
    size = field_bytes(curve)
    try:
        encoded = bytes(memoryview(point))
    except TypeError:
        return False
    if len(encoded) != 1 + 2 * size or encoded[0] != _NISTEC_UNCOMPRESSED:
        return False
    p = params.p
    x = int.from_bytes(encoded[1: 1 + size], "big")
    y = int.from_bytes(encoded[1 + size:], "big")
    if x >= p or y >= p:
        return False
    return (y * y - (x * x * x - 3 * x + params.b)) % p == 0

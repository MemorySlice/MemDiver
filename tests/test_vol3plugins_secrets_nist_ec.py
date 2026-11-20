"""Tests for vol3plugins/linux/secrets/nist_ec.py: NIST P-256/P-384/P-521 ``d*G`` and point checks.

The known answers are the RFC 6979 appendix A.2.5 / A.2.6 / A.2.7 key pairs (typed from the RFC
text); random and edge scalars must agree with ``cryptography``'s ``derive_private_key``.  The
``is_on_curve`` tests include a non-canonical ``x + p`` encoding of a real point, which a
mod-p-only check would wrongly accept.
"""

import os
import random
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from memdiver.vol3plugins.linux.secrets import nist_ec
from tests.test_vol3plugins_secrets_aes import STANDALONE_PRELUDE

PUREPY_ENV = "MEMDIVER_PUREPY_CRYPTO"
SECRETS_DIR = Path(nist_ec.__file__).resolve().parent
RNG = random.Random(0x6979)
FIELD_BYTES = {"nistp256": 32, "nistp384": 48, "nistp521": 66}

RFC6979_KEYS = [  # RFC 6979 appendix A.2.5 / A.2.6 / A.2.7: (curve, private x, Ux, Uy)
    ("nistp256",
     "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721",
     "60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6",
     "7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299"),
    ("nistp384",
     "6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D8"
     "96D5724E4C70A825F872C9EA60D2EDF5",
     "EC3A4E415B4E19A4568618029F427FA5DA9A8BC4AE92E02E06AAE5286B300C64"
     "DEF8F0EA9055866064A254515480BC13",
     "8015D9B72D7D57244EA8EF9AC0C621896708A59367F9DFB9F54CA84B3F1C9DB1"
     "288B231C3AE0D4FE7344FD2533264720"),
    ("nistp521",
     "0FAD06DAA62BA3B25D2FB40133DA757205DE67F5BB0018FEE8C86E1B68C7E75C"
     "AA896EB32F1F47C70855836A6D16FCC1466F6D8FBEC67DB89EC0C08B0E996B83"
     "538",
     "1894550D0785932E00EAA23B694F213F8C3121F86DC97A04E5A7167DB4E5BCD3"
     "71123D46E45DB6B5D5370A7F20FB633155D38FFA16D2BD761DCAC474B9A2F502"
     "3A4",
     "0493101C962CD4D2FDDF782285E64584139C2F91B47F87FF82354D6630F746A2"
     "8A0DB25741B5B34A828008B22ACC23F924FAAFBD4D33F81EA66956DFEAA2BFDF"
     "CF5"),
]
CURVE_IDS = [curve for curve, _, _, _ in RFC6979_KEYS]


def _encode(curve, x, y, prefix=0x04):
    size = FIELD_BYTES[curve]
    return bytes([prefix]) + x.to_bytes(size, "big") + y.to_bytes(size, "big")


def _rfc_point(curve, ux_hex, uy_hex):
    return _encode(curve, int(ux_hex, 16), int(uy_hex, 16))


def _params(curve):
    return nist_ec._NISTEC_CURVES[curve]


def _cryptography_public_point(curve, d):
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    curve_class = {"nistp256": ec.SECP256R1, "nistp384": ec.SECP384R1, "nistp521": ec.SECP521R1}
    public = ec.derive_private_key(d, curve_class[curve]()).public_key()
    return public.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)


def _flip_bit(data, index, bit=0):
    flipped = bytearray(data)
    flipped[index] ^= 1 << bit
    return bytes(flipped)


# --------------------------------------------------------------------------- d*G


@pytest.mark.parametrize("curve, d_hex, ux_hex, uy_hex", RFC6979_KEYS, ids=CURVE_IDS)
def test_rfc6979_appendix_a2_private_key_gives_public_key(curve, d_hex, ux_hex, uy_hex):
    assert nist_ec.public_point(curve, int(d_hex, 16)) == _rfc_point(curve, ux_hex, uy_hex)


@pytest.mark.parametrize("curve, d_hex, ux_hex, uy_hex", RFC6979_KEYS, ids=CURVE_IDS)
def test_rfc6979_vectors_as_typed_agree_with_cryptography(curve, d_hex, ux_hex, uy_hex):
    assert _cryptography_public_point(curve, int(d_hex, 16)) == _rfc_point(curve, ux_hex, uy_hex)


@pytest.mark.parametrize("curve", nist_ec.CURVES)
def test_random_scalars_match_cryptography(curve):
    n = _params(curve).n
    for _ in range(12):
        d = RNG.randrange(1, n)
        assert nist_ec.public_point(curve, d) == _cryptography_public_point(curve, d), hex(d)


@pytest.mark.parametrize("curve", nist_ec.CURVES)
def test_edge_scalars_match_cryptography(curve):
    n = _params(curve).n
    for d in (1, 2, 3, 4, n - 1, n - 2, n // 2, 1 << (n.bit_length() - 2)):
        assert nist_ec.public_point(curve, d) == _cryptography_public_point(curve, d), hex(d)


@pytest.mark.parametrize("curve", nist_ec.CURVES)
def test_scalar_one_is_g_and_n_minus_one_is_minus_g(curve):
    params = _params(curve)
    assert nist_ec.public_point(curve, 1) == _encode(curve, params.gx, params.gy)
    assert nist_ec.public_point(curve, params.n - 1) == _encode(curve, params.gx, params.p - params.gy)


@pytest.mark.parametrize("curve", nist_ec.CURVES)
def test_public_point_rejects_scalars_outside_1_to_n_minus_1(curve):
    n = _params(curve).n
    for d in (0, n, n + 1, -1):
        with pytest.raises(ValueError):
            nist_ec.public_point(curve, d)


def test_unknown_curve_raises_value_error():
    point = nist_ec.public_point("nistp256", 1)
    for bad in ("nistp224", "secp256r1", "", None, ["nistp256"]):
        with pytest.raises(ValueError):
            nist_ec.public_point(bad, 1)
        with pytest.raises(ValueError):
            nist_ec.field_bytes(bad)
        with pytest.raises(ValueError):
            nist_ec.is_on_curve(bad, point)


def test_curves_and_field_bytes():
    assert nist_ec.CURVES == ("nistp256", "nistp384", "nistp521")
    assert {curve: nist_ec.field_bytes(curve) for curve in nist_ec.CURVES} == FIELD_BYTES


@pytest.mark.parametrize("curve", nist_ec.CURVES)
def test_curve_constants_are_consistent(curve):
    params = _params(curve)
    assert nist_ec.is_on_curve(curve, _encode(curve, params.gx, params.gy))
    assert params.n < params.p < 2 ** (8 * FIELD_BYTES[curve])
    assert params.p % 4 == 3  # the square roots below rely on it


@pytest.mark.parametrize("curve", nist_ec.CURVES)
def test_mixed_addition_handles_equal_opposite_and_infinity(curve):
    params = _params(curve)
    p, g = params.p, (params.gx, params.gy, 1)
    assert nist_ec._nistec_add_affine(g, params.gx, params.gy, p) == nist_ec._nistec_double(g, p)
    assert nist_ec._nistec_add_affine((params.gx, p - params.gy, 1), params.gx, params.gy, p)[2] == 0
    assert nist_ec._nistec_add_affine(nist_ec._NISTEC_INFINITY, params.gx, params.gy, p) == g
    assert nist_ec._nistec_double(nist_ec._NISTEC_INFINITY, p)[2] == 0


# --------------------------------------------------------------------------- is_on_curve


@pytest.mark.parametrize("curve, d_hex, ux_hex, uy_hex", RFC6979_KEYS, ids=CURVE_IDS)
def test_rfc6979_public_keys_are_on_curve(curve, d_hex, ux_hex, uy_hex):
    point = _rfc_point(curve, ux_hex, uy_hex)
    assert nist_ec.is_on_curve(curve, point)
    assert nist_ec.is_on_curve(curve, bytearray(point))
    assert nist_ec.is_on_curve(curve, memoryview(point))


@pytest.mark.parametrize("curve, d_hex, ux_hex, uy_hex", RFC6979_KEYS, ids=CURVE_IDS)
def test_one_bit_flipped_coordinate_is_off_curve(curve, d_hex, ux_hex, uy_hex):
    point = _rfc_point(curve, ux_hex, uy_hex)
    size = FIELD_BYTES[curve]
    for index in (1, size, size + 1, 2 * size):  # first/last byte of X, first/last byte of Y
        assert not nist_ec.is_on_curve(curve, _flip_bit(point, index)), index


@pytest.mark.parametrize("curve, d_hex, ux_hex, uy_hex", RFC6979_KEYS, ids=CURVE_IDS)
def test_wrong_prefix_is_rejected(curve, d_hex, ux_hex, uy_hex):
    point = _rfc_point(curve, ux_hex, uy_hex)
    for prefix in (0x00, 0x02, 0x03, 0x05, 0x06, 0x07, 0xFF):  # 0x06/0x07: SEC1 hybrid form
        assert not nist_ec.is_on_curve(curve, bytes([prefix]) + point[1:]), prefix


@pytest.mark.parametrize("curve, d_hex, ux_hex, uy_hex", RFC6979_KEYS, ids=CURVE_IDS)
def test_wrong_length_is_rejected(curve, d_hex, ux_hex, uy_hex):
    point = _rfc_point(curve, ux_hex, uy_hex)
    size = FIELD_BYTES[curve]
    for bad in (b"", b"\x04", b"\x00", point[:-1], point + b"\x00", point[: 1 + size],
                b"\x02" + point[1: 1 + size]):
        assert not nist_ec.is_on_curve(curve, bad), len(bad)
    other = {"nistp256": "nistp384", "nistp384": "nistp521", "nistp521": "nistp256"}[curve]
    assert not nist_ec.is_on_curve(other, point)


def _smallest_affine_point(curve):
    """``(x, y)`` on ``curve`` with the smallest ``x >= 0`` (so ``x + p`` still fits the field)."""
    params = _params(curve)
    p = params.p
    for x in range(1000):
        rhs = (x * x * x - 3 * x + params.b) % p
        y = pow(rhs, (p + 1) // 4, p)
        if y * y % p == rhs:
            return x, y
    raise AssertionError("no small-x point found")


@pytest.mark.parametrize("curve", nist_ec.CURVES)
def test_coordinate_at_or_above_p_is_rejected(curve):
    p = _params(curve).p
    x, y = _smallest_affine_point(curve)
    assert nist_ec.is_on_curve(curve, _encode(curve, x, y))
    assert not nist_ec.is_on_curve(curve, _encode(curve, x + p, y))  # same point mod p
    assert not nist_ec.is_on_curve(curve, _encode(curve, p, 0))
    full = 2 ** (8 * FIELD_BYTES[curve]) - 1
    assert not nist_ec.is_on_curve(curve, _encode(curve, full, full))


def test_p521_rejects_non_canonical_y():
    params = _params("nistp521")
    assert not nist_ec.is_on_curve("nistp521", _encode("nistp521", params.gx, params.gy + params.p))


@pytest.mark.parametrize("not_bytes", [None, 4, 1.5, "04" * 65])
def test_non_bytes_point_is_false_not_an_exception(not_bytes):
    assert nist_ec.is_on_curve("nistp256", not_bytes) is False


@pytest.mark.parametrize("curve", nist_ec.CURVES)
def test_random_public_points_are_on_curve(curve):
    n = _params(curve).n
    for _ in range(4):
        assert nist_ec.is_on_curve(curve, nist_ec.public_point(curve, RNG.randrange(1, n)))


def test_backend_is_always_pure_python(monkeypatch):
    monkeypatch.delenv(PUREPY_ENV, raising=False)
    assert nist_ec.backend() == "pure-python"
    monkeypatch.setenv(PUREPY_ENV, "1")
    assert nist_ec.backend() == "pure-python"


# --------------------------------------------------------------------------- standalone


STANDALONE_DRIVER = (
    'q = module.public_point("nistp256", '
    'int("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721", 16))\n'
    'print(q.hex())\n'
    'print(module.is_on_curve("nistp256", q), module.field_bytes("nistp521"))\n'
)
STANDALONE_EXPECTED = [
    "04" "60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6"
    "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299",
    "True", "66",
]


def test_module_runs_alone_without_cryptography_or_memdiver(tmp_path):
    """A lone copy of the file in a fresh ``-I`` interpreter that cannot import cryptography."""
    solo = tmp_path / "solo"
    solo.mkdir()
    copied = solo / "copied_nist_ec.py"
    shutil.copy(SECRETS_DIR / "nist_ec.py", copied)
    env = {key: value for key, value in os.environ.items() if key != PUREPY_ENV}
    result = subprocess.run(
        [sys.executable, "-I", "-c", STANDALONE_PRELUDE + STANDALONE_DRIVER, str(copied)],
        capture_output=True, text=True, cwd=str(solo), env=env, timeout=60,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.split() == ["pure-python"] + STANDALONE_EXPECTED

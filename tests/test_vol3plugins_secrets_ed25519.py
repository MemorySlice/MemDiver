"""Tests for vol3plugins/linux/secrets/ed25519.py: RFC 8032 seed -> public key derivation.

The known answers are RFC 8032 section 7.1 TEST 1, 2, 3 and 1024 (typed from the RFC text and
cross-checked against ``cryptography``); random seeds must agree with ``cryptography`` too.  The
standalone test runs a lone copy of the file the way a generated single-file plugin would.
"""

import os
import random
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from memdiver.vol3plugins.linux.secrets import ed25519
from tests.test_vol3plugins_secrets_aes import STANDALONE_PRELUDE

PUREPY_ENV = "MEMDIVER_PUREPY_CRYPTO"
SECRETS_DIR = Path(ed25519.__file__).resolve().parent
RNG = random.Random(0xED25519)

RFC8032_VECTORS = [  # RFC 8032 section 7.1: (test, SECRET KEY, PUBLIC KEY)
    ("TEST 1",
     "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
     "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"),
    ("TEST 2",
     "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
     "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"),
    ("TEST 3",
     "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
     "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025"),
    ("TEST 1024",
     "f5e5767cf153319517630f226876b86c8160cc583bc013744c6bf255f5cc0ee5",
     "278117fc144c72340f67d0f2316e8386ceffbf2b2428c9c51fef7c597f1d426e"),
]
VECTOR_IDS = [name for name, _, _ in RFC8032_VECTORS]


def _rand(size):
    return bytes(RNG.getrandbits(8) for _ in range(size))


def _cryptography_public_key(seed):
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    private = Ed25519PrivateKey.from_private_bytes(seed)
    return private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


@pytest.mark.parametrize("name, seed_hex, public_hex", RFC8032_VECTORS, ids=VECTOR_IDS)
def test_rfc8032_section_7_1_public_keys(name, seed_hex, public_hex):
    assert ed25519.public_key(bytes.fromhex(seed_hex)).hex() == public_hex


@pytest.mark.parametrize("name, seed_hex, public_hex", RFC8032_VECTORS, ids=VECTOR_IDS)
def test_rfc8032_vectors_as_typed_agree_with_cryptography(name, seed_hex, public_hex):
    assert _cryptography_public_key(bytes.fromhex(seed_hex)).hex() == public_hex


def test_random_seeds_match_cryptography():
    for _ in range(64):
        seed = _rand(32)
        assert ed25519.public_key(seed) == _cryptography_public_key(seed), seed.hex()


def test_edge_seeds_match_cryptography():
    for seed in (bytes(32), b"\xff" * 32, b"\x01" + bytes(31), bytes(31) + b"\x80"):
        assert ed25519.public_key(seed) == _cryptography_public_key(seed), seed.hex()


def test_accepts_any_bytes_like_seed():
    seed = bytes.fromhex(RFC8032_VECTORS[0][1])
    expected = ed25519.public_key(seed)
    assert ed25519.public_key(bytearray(seed)) == expected
    assert ed25519.public_key(memoryview(seed)) == expected


@pytest.mark.parametrize("size", [0, 31, 33, 64])
def test_wrong_seed_length_raises(size):
    # 64 bytes is OpenSSH's whole ``seed || A`` secret: the caller must pass the seed half.
    with pytest.raises(ValueError):
        ed25519.public_key(bytes(size))


@pytest.mark.parametrize("not_bytes", [32, "00" * 32, None])
def test_non_bytes_seed_raises_type_error(not_bytes):
    # bytes(32) would silently be 32 zero bytes; the module must not accept an int as a seed.
    with pytest.raises(TypeError):
        ed25519.public_key(not_bytes)


def test_curve_constants_are_the_rfc8032_definitions():
    p = ed25519._ED25519_P
    d, bx, by = ed25519._ED25519_D, ed25519._ED25519_BX, ed25519._ED25519_BY
    assert d == -121665 * pow(121666, p - 2, p) % p
    assert by == 4 * pow(5, p - 2, p) % p
    assert bx % 2 == 0  # RFC 8032 5.1: B is the point with y = 4/5 and positive (even) x
    assert (-bx * bx + by * by - 1 - d * bx * bx * by * by) % p == 0


def test_addition_is_complete_for_doubling_and_identity():
    base = ed25519._ED25519_BASE
    identity = (0, 1, 1, 0)
    doubled = ed25519._ed25519_double(base)
    assert ed25519._ed25519_encode(ed25519._ed25519_add(base, base)) == ed25519._ed25519_encode(doubled)
    assert ed25519._ed25519_encode(ed25519._ed25519_add(identity, base)) == ed25519._ed25519_encode(base)


def test_backend_is_always_pure_python(monkeypatch):
    monkeypatch.delenv(PUREPY_ENV, raising=False)
    assert ed25519.backend() == "pure-python"
    monkeypatch.setenv(PUREPY_ENV, "1")
    assert ed25519.backend() == "pure-python"


STANDALONE_DRIVER = (
    'print(module.public_key(bytes.fromhex('
    '"9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")).hex())\n'
)
STANDALONE_EXPECTED = ["d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"]


def test_module_runs_alone_without_cryptography_or_memdiver(tmp_path):
    """A lone copy of the file in a fresh ``-I`` interpreter that cannot import cryptography."""
    solo = tmp_path / "solo"
    solo.mkdir()
    copied = solo / "copied_ed25519.py"
    shutil.copy(SECRETS_DIR / "ed25519.py", copied)
    env = {key: value for key, value in os.environ.items() if key != PUREPY_ENV}
    result = subprocess.run(
        [sys.executable, "-I", "-c", STANDALONE_PRELUDE + STANDALONE_DRIVER, str(copied)],
        capture_output=True, text=True, cwd=str(solo), env=env, timeout=60,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.split() == ["pure-python"] + STANDALONE_EXPECTED

"""blockmodes.py: generic dm-crypt XTS/CBC + IV generators for any 16-byte block cipher.

The key proof: driven by an AES factory, the generic modes decrypt all 48 vectors that a
REAL Linux 6.12 dm-crypt wrote (tests/fixtures/dmcrypt_kernel_vectors/vectors.json), and
agree with aes.py's optimized ``dm_decrypt_unit`` on random keys/units for every spec.
"""

import base64
import hashlib
import json
import random
from pathlib import Path

import pytest

from memdiver.vol3plugins.linux.secrets import aes, blockmodes

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "dmcrypt_kernel_vectors" / "vectors.json"
DOC = json.loads(FIXTURE.read_text(encoding="utf-8"))
#: The AES vectors (the Serpent/Twofish ones are checked in test_vol3plugins_dmcrypt_kernel_vectors.py).
VECTORS = [v for v in DOC["vectors"] if v["spec"].startswith("aes-")]

XTS_SPECS = ("aes-xts-plain64", "aes-xts-plain", "aes-xts-plain64be", "aes-xts-essiv:sha256")
CBC_SPECS = ("aes-cbc-plain64", "aes-cbc-plain", "aes-cbc-plain64be", "aes-cbc-essiv:sha256")


class _AesCipher:
    """The cipher-factory object interface, backed by aes.py (a test may import anything)."""

    calls = None  # optional spy list shared by every instance of a factory

    def __init__(self, key, calls=None):
        if len(key) not in (16, 24, 32):
            raise ValueError("AES key must be 16, 24 or 32 bytes")
        self.key, self.calls = bytes(key), calls

    def _log(self, name, data):
        if self.calls is not None:
            self.calls.append((name, len(data)))

    def encrypt_block(self, block):
        self._log("encrypt_block", block)
        return aes.encrypt_block(self.key, block)

    def decrypt_block(self, block):
        self._log("decrypt_block", block)
        return aes.decrypt_block(self.key, block)

    def encrypt_blocks(self, data):
        self._log("encrypt_blocks", data)
        return aes.ecb_encrypt(self.key, data)

    def decrypt_blocks(self, data):
        self._log("decrypt_blocks", data)
        return aes.ecb_decrypt(self.key, data)


def aes_factory(key):
    return _AesCipher(key)


def _stream(label, length):
    """The generator's plaintext stream: SHA-256(seed || label || BE64 counter)."""
    seed, out, counter = DOC["seed"].encode(), bytearray(), 0
    while len(out) < length:
        out += hashlib.sha256(seed + label.encode() + counter.to_bytes(8, "big")).digest()
        counter += 1
    return bytes(out[:length])


def _units(vector):
    """``[(iv_sector, ciphertext unit, expected plaintext unit)]`` for one kernel vector."""
    size = vector["sector_size"]
    ciphertext = base64.b64decode(vector["ciphertext_b64"])
    plaintext = _stream("plain/" + vector["id"], DOC["device_bytes"])
    out = []
    for index in range(len(ciphertext) // size):
        unit = vector["first_unit"] + index
        iv_sector = blockmodes.dm_iv_sector(unit * size // 512, vector["iv_offset"], size,
                                            vector["iv_large_sectors"])
        out.append((iv_sector, ciphertext[index * size:(index + 1) * size],
                    plaintext[unit * size:(unit + 1) * size]))
    return out


# --------------------------------------------------------------------------- real-kernel parity


def test_fixture_has_the_48_aes_kernel_vectors():
    assert len(VECTORS) == 48 and not any(v.get("kernel_rejected") for v in VECTORS)


@pytest.mark.parametrize("vector", VECTORS, ids=[v["id"] for v in VECTORS])
def test_generic_modes_decrypt_what_the_kernel_wrote(vector):
    key = bytes.fromhex(vector["key"])
    units = _units(vector)
    assert units
    for iv_sector, unit, plaintext in units:
        assert blockmodes.dm_decrypt_unit(aes_factory, key, vector["spec"], iv_sector, unit) == plaintext


@pytest.mark.parametrize("vector", VECTORS, ids=[v["id"] for v in VECTORS])
def test_generic_encrypt_reproduces_the_kernel_ciphertext(vector):
    key = bytes.fromhex(vector["key"])
    for iv_sector, unit, plaintext in _units(vector):
        assert blockmodes.dm_encrypt_unit(aes_factory, key, vector["spec"], iv_sector, plaintext) == unit


# --------------------------------------------------------------------------- aes.py parity


def _random_cases(spec, key_sizes, rng):
    for key_bytes in key_sizes:
        for sector_size in (16, 512, 4096):
            key = bytes(rng.getrandbits(8) for _ in range(key_bytes))
            unit = bytes(rng.getrandbits(8) for _ in range(sector_size))
            for iv_sector in (0, 1, 0xFFFFFFFF + 7, rng.getrandbits(64)):
                yield key, unit, iv_sector


@pytest.mark.parametrize("spec", XTS_SPECS + CBC_SPECS)
def test_matches_aes_dm_decrypt_unit_on_random_input(spec):
    rng = random.Random(spec)
    sizes = (32, 48, 64) if "-xts-" in spec else (16, 24, 32)
    for key, unit, iv_sector in _random_cases(spec, sizes, rng):
        expected = aes.dm_decrypt_unit(key, spec, iv_sector, unit)
        assert blockmodes.dm_decrypt_unit(aes_factory, key, spec, iv_sector, unit) == expected


@pytest.mark.parametrize("spec", XTS_SPECS)
def test_equal_xts_halves_match_aes(spec):
    key = bytes(range(16)) * 2
    unit = bytes(range(256)) * 2
    assert (blockmodes.dm_decrypt_unit(aes_factory, key, spec, 9, unit)
            == aes.dm_decrypt_unit(key, spec, 9, unit))


@pytest.mark.parametrize("spec", XTS_SPECS + CBC_SPECS)
def test_encrypt_then_decrypt_round_trips(spec):
    rng = random.Random("rt" + spec)
    sizes = (32, 64) if "-xts-" in spec else (16, 32)
    for key, unit, iv_sector in _random_cases(spec, sizes, rng):
        sealed = blockmodes.dm_encrypt_unit(aes_factory, key, spec, iv_sector, unit)
        assert sealed != unit
        assert blockmodes.dm_decrypt_unit(aes_factory, key, spec, iv_sector, sealed) == unit


def test_xts_masks_match_aes():
    tweak = bytes(range(255, 239, -1))
    assert blockmodes.xts_masks(tweak, 256) == aes._aes_xts_masks(tweak, 4096)
    assert blockmodes.xts_masks(tweak, 0) == b""


@pytest.mark.parametrize("sector_size", (512, 1024, 2048, 4096))
@pytest.mark.parametrize("iv_large", (False, True))
def test_dm_iv_sector_matches_aes(sector_size, iv_large):
    per_unit = sector_size // 512
    for dm_sector in range(0, 64 * per_unit, per_unit):
        for iv_offset in (0, 1, 7, 4096, (1 << 40) + 3):
            assert (blockmodes.dm_iv_sector(dm_sector, iv_offset, sector_size, iv_large)
                    == aes.dm_iv_sector(dm_sector, iv_offset, sector_size, iv_large))


@pytest.mark.parametrize("args", [(1, 0, 4096, False), (-1, 0, 512, False), (0, -1, 512, False),
                                  (0, 0, 256, False), (0, 0, 8192, False), (0, 0, 1536, False)])
def test_dm_iv_sector_rejects_what_aes_rejects(args):
    with pytest.raises(ValueError):
        aes.dm_iv_sector(*args)
    with pytest.raises(ValueError):
        blockmodes.dm_iv_sector(*args)


# --------------------------------------------------------------------------- one *_blocks call per unit


@pytest.mark.parametrize("spec", XTS_SPECS + ("aes-cbc-plain64",))
def test_decrypt_hands_the_whole_unit_to_one_blocks_call(spec):
    calls = []
    key = bytes(range(64 if "-xts-" in spec else 32))
    blockmodes.dm_decrypt_unit(lambda k: _AesCipher(k, calls), key, spec, 5, bytes(4096))
    bulk = [c for c in calls if c[0].endswith("_blocks")]
    assert bulk == [("decrypt_blocks", 4096)]
    assert not [c for c in calls if c[0] == "decrypt_block"]
    assert len(calls) <= 3  # tweak + optional ESSIV block + the bulk call


def test_xts_encrypt_hands_the_whole_unit_to_one_blocks_call():
    calls = []
    blockmodes.dm_encrypt_unit(lambda k: _AesCipher(k, calls), bytes(64), "aes-xts-plain64", 5, bytes(4096))
    assert [c for c in calls if c[0].endswith("_blocks")] == [("encrypt_blocks", 4096)]


# --------------------------------------------------------------------------- spec parsing


@pytest.mark.parametrize("spec, expected", [
    ("aes-xts-plain64", ("aes", "xts", "plain64", "")),
    ("serpent-xts-plain64", ("serpent", "xts", "plain64", "")),
    ("twofish-cbc-essiv:sha256", ("twofish", "cbc", "essiv", "sha256")),
    ("  Serpent-CBC-Plain64BE ", ("serpent", "cbc", "plain64be", "")),
    ("twofish-xts-plain", ("twofish", "xts", "plain", "")),
    ("capi:xts(serpent)-plain64", ("serpent", "xts", "plain64", "")),
    ("capi:cbc(twofish)-essiv:sha256", ("twofish", "cbc", "essiv", "sha256")),
    ("capi:xts(aes)-essiv:sha512", ("aes", "xts", "essiv", "sha512")),
])
def test_parse_dm_spec(spec, expected):
    assert blockmodes.parse_dm_spec(spec) == expected


@pytest.mark.parametrize("spec", [
    "aes-cbc-benbi", "aes-cbc-null", "aes-cbc-lmk", "aes-cbc-tcw", "aes-cbc-eboiv", "aes-cbc-random",
    "aes-ecb-plain64", "aes-ctr-plain64", "aes-xts", "aes", "aes-xts-essiv", "aes-xts-plain64:sha256",
    "aes-xts-essiv:nosuchhash", "-xts-plain64", "capi:xts(serpent)", "capi:ecb(serpent)-plain64",
    "capi:xts(serpent)-benbi", "capi:authenc(hmac(sha256),xts(aes))-random", "capi:xts serpent-plain64",
])
def test_parse_dm_spec_rejects(spec):
    with pytest.raises(ValueError, match="unsupported dm-crypt cipher spec"):
        blockmodes.parse_dm_spec(spec)


def test_capi_and_legacy_forms_decrypt_identically():
    key, unit = bytes(range(64)), bytes(range(256)) * 2
    assert (blockmodes.dm_decrypt_unit(aes_factory, key, "capi:xts(aes)-essiv:sha256", 3, unit)
            == blockmodes.dm_decrypt_unit(aes_factory, key, "aes-xts-essiv:sha256", 3, unit))


# --------------------------------------------------------------------------- bad inputs


@pytest.mark.parametrize("spec, key, unit", [
    ("aes-xts-plain64", bytes(64), b""),
    ("aes-xts-plain64", bytes(64), bytes(17)),
    ("aes-cbc-plain64", bytes(32), bytes(15)),
    ("aes-xts-plain64", bytes(33), bytes(512)),
    ("aes-xts-plain64", b"", bytes(512)),
    ("aes-cbc-plain64", bytes(20), bytes(512)),  # the factory refuses the key size
    ("aes-xts-essiv:sha512", bytes(64), bytes(512)),  # 64-byte digest is no AES key (as aes.py)
    ("aes-xts-benbi", bytes(64), bytes(512)),
])
def test_bad_inputs_raise_value_error(spec, key, unit):
    with pytest.raises(ValueError):
        blockmodes.dm_decrypt_unit(aes_factory, key, spec, 0, unit)
    with pytest.raises(ValueError):
        blockmodes.dm_encrypt_unit(aes_factory, key, spec, 0, unit)


def test_negative_iv_sector_is_rejected():
    with pytest.raises(ValueError):
        blockmodes.dm_decrypt_unit(aes_factory, bytes(64), "aes-xts-plain64", -1, bytes(512))


def test_backend_is_pure():
    assert blockmodes.backend() == "pure-python"

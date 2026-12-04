"""The ``derived-state`` expand-label chains: TLS 1.3 traffic secrets and OpenVPN epoch keys.

``tls13-sha256`` / ``tls13-sha384`` take a 32 / 48-byte traffic secret and
``ovpn-epoch`` a 32-byte OpenVPN epoch secret. The proof is the record key the
stack derives from it with HKDF-Expand-Label (raw or as its AES schedule) or its
IV, found elsewhere in the same memory. Known answers come from RFC 8448 and from
an independent HKDF (``cryptography``); a zero-padded twin (32 key bytes + 16 zero
bytes posing as a SHA-384 secret) is refused, and no candidate is ever rejected.
"""

from __future__ import annotations

import hashlib
import os
import subprocess
import sys

import pytest

from memdiver.oracles import get_format
from memdiver.oracles.embed import BUNDLE_SOURCES_NAME, inline_module, render_bundle
from memdiver.oracles.formats import derived_state as ds
from memdiver.vol3plugins.linux.secrets import aes

get_format(ds.KIND)  # binds the primitives into ds

hkdf = pytest.importorskip("cryptography.hazmat.primitives.kdf.hkdf")
hashes = pytest.importorskip("cryptography.hazmat.primitives.hashes")

MEMORY = 1 << 16
SITE, STATE_SITE = 0x2000, 0x9000
#: RFC 8448 section 3: the server application traffic secret and its record key / IV.
RFC8448_SECRET = bytes.fromhex(
    "a11af9f05531f856ad47116b45a950328204b4f44bfb6b3a4b4f1f3fcb631643")
RFC8448_KEY = bytes.fromhex("9f02283b6c9c07efc26bb9f2ac92e356")
RFC8448_IV = bytes.fromhex("cf782b88dd83549aadf1e984")


def reference_expand_label(secret: bytes, prefix: bytes, label: bytes, length: int,
                           hash_name: str) -> bytes:
    full = prefix + label
    info = length.to_bytes(2, "big") + bytes([len(full)]) + full + b"\x00"
    algorithm = {"sha256": hashes.SHA256(), "sha384": hashes.SHA384()}[hash_name]
    return hkdf.HKDFExpand(algorithm, length, info).derive(secret)


def _memory(*placed) -> bytes:
    data = bytearray(os.urandom(MEMORY))
    for offset, blob in placed:
        data[offset:offset + len(blob)] = blob
    return bytes(data)


def _verify(chain: str, candidate: bytes, data: bytes):
    def find(needle):
        hits, pos = [], data.find(needle)
        while pos != -1 and len(hits) < 16:
            hits.append(pos)
            pos = data.find(needle, pos + 1)
        return hits

    oracle = get_format(ds.KIND).build_oracle({"chain": chain}, b"")
    return oracle.verify(candidate, {"find": find, "offset": SITE})


def test_rfc8448_known_answer():
    assert ds.expand_label(RFC8448_SECRET, b"tls13 ", b"key", 16, "sha256") == RFC8448_KEY
    assert ds.expand_label(RFC8448_SECRET, b"tls13 ", b"iv", 12, "sha256") == RFC8448_IV


@pytest.mark.parametrize("chain, hash_name, prefix, label, length", [
    ("tls13-sha384", "sha384", b"tls13 ", b"key", 32),
    ("tls13-sha384", "sha384", b"tls13 ", b"iv", 12),
    ("ovpn-epoch", "sha256", b"ovpn ", b"data_key", 32),
    ("ovpn-epoch", "sha256", b"ovpn ", b"datakey upd", 32),
])
def test_expand_label_matches_an_independent_hkdf(chain, hash_name, prefix, label, length):
    secret_length = ds.EXPAND_LABEL_CHAINS[chain][2]
    secret = hashlib.sha512(chain.encode()).digest()[:secret_length]
    assert ds.expand_label(secret, prefix, label, length, hash_name) == \
        reference_expand_label(secret, prefix, label, length, hash_name)


@pytest.mark.parametrize("chain, key_label, key_length", [
    ("tls13-sha256", b"key", 16),   # TLS_AES_128_GCM_SHA256
    ("tls13-sha256", b"key", 32),   # TLS_CHACHA20_POLY1305_SHA256
    ("tls13-sha384", b"key", 32),   # TLS_AES_256_GCM_SHA384
    ("ovpn-epoch", b"data_key", 32),
])
def test_the_derived_record_key_proves_the_secret(chain, key_label, key_length):
    hash_name, prefix, secret_length = ds.EXPAND_LABEL_CHAINS[chain]
    secret = hashlib.sha512(b"secret " + chain.encode()).digest()[:secret_length]
    key = reference_expand_label(secret, prefix, key_label, key_length, hash_name)
    verdict = _verify(chain, secret, _memory((SITE, secret), (STATE_SITE, key)))
    assert verdict["status"] == "proven", verdict
    assert "key%d-raw" % key_length in verdict["derived"]["encodings"]


def test_the_aes_schedule_of_the_record_key_proves_it_too():
    hash_name, prefix, _length = ds.EXPAND_LABEL_CHAINS["tls13-sha384"]
    secret = hashlib.sha384(b"schedule").digest()
    key = reference_expand_label(secret, prefix, b"key", 32, hash_name)
    schedule = aes.expand_key(key)[32:]  # only the schedule, never the raw key
    verdict = _verify("tls13-sha384", secret, _memory((SITE, secret), (STATE_SITE, schedule)))
    assert verdict["status"] == "proven", verdict


def test_the_next_epoch_secret_proves_an_ovpn_epoch_secret():
    hash_name, prefix, _length = ds.EXPAND_LABEL_CHAINS["ovpn-epoch"]
    secret = hashlib.sha256(b"epoch 1").digest()
    following = reference_expand_label(secret, prefix, b"datakey upd", 32, hash_name)
    verdict = _verify("ovpn-epoch", secret, _memory((SITE, secret), (STATE_SITE, following)))
    assert verdict["status"] == "proven", verdict
    assert verdict["derived"]["encodings"] == ["next-raw"]


@pytest.mark.parametrize("chain", ["tls13-sha256", "tls13-sha384", "ovpn-epoch"])
def test_absent_and_one_bit_off_are_unverified_never_rejected(chain):
    hash_name, prefix, secret_length = ds.EXPAND_LABEL_CHAINS[chain]
    secret = hashlib.sha512(b"absent " + chain.encode()).digest()[:secret_length]
    label = b"data_key" if chain == "ovpn-epoch" else b"key"
    key = reference_expand_label(secret, prefix, label, 32, hash_name)
    off = bytes([secret[0] ^ 1]) + secret[1:]
    for candidate, data in ((secret, _memory((SITE, secret))),
                            (off, _memory((SITE, off), (STATE_SITE, key)))):
        verdict = _verify(chain, candidate, data)
        assert verdict["status"] == "error", verdict
        assert verdict.get("undecided") is True


def test_a_zero_padded_twin_is_refused():
    """32 key bytes + 16 zeros is not a SHA-384 secret, even if it derives present state."""
    twin = hashlib.sha256(b"aes key").digest() + bytes(16)
    _hash, prefix, _length = ds.EXPAND_LABEL_CHAINS["tls13-sha384"]
    key = reference_expand_label(twin, prefix, b"key", 32, "sha384")
    verdict = _verify("tls13-sha384", twin, _memory((SITE, twin), (STATE_SITE, key)))
    assert verdict["status"] == "error", verdict
    assert "zero-padded twin" in verdict["detail"]
    with pytest.raises(ValueError):
        ds.expand_label_needles("tls13-sha384", twin)


@pytest.mark.parametrize("chain, wrong", [("tls13-sha384", 32), ("tls13-sha256", 48),
                                          ("ovpn-epoch", 16)])
def test_a_candidate_of_the_wrong_length_is_an_error(chain, wrong):
    verdict = _verify(chain, os.urandom(wrong), _memory())
    assert verdict["status"] == "error", verdict


def test_the_chains_are_registered_and_take_one_secret_length():
    for chain, (_hash, _prefix, length) in ds.EXPAND_LABEL_CHAINS.items():
        assert chain in ds.CHAINS
        assert ds.split_chain(chain) == (chain, None)
        assert ds.required_primitives({"chain": chain}, ()) == ("aes", "hkdf_midstate",
                                                                "state_proof")
        assert ds.DerivedStateOracle({"chain": chain})._lengths() == (length,)


_INLINED = """\
import sys
for _blocked in ("memdiver", "cryptography", "Crypto"):
    sys.modules[_blocked] = None
exec(open("bundle.py").read())
fmt = load_inlined("derived-state", {sources})
secret = bytes(range(1, 49))
key = fmt.expand_label(secret, b"tls13 ", b"key", 32, "sha384")
data = bytes(4096) + secret + bytes(512) + key + bytes(4096)

def find(needle):
    hits, pos = [], data.find(needle)
    while pos != -1:
        hits.append(pos)
        pos = data.find(needle, pos + 1)
    return hits

oracle = fmt.build_oracle({{"chain": "tls13-sha384"}}, b"")
good = oracle.verify(secret, {{"find": find, "offset": 4096}})
print(good["status"], key.hex())
"""


def test_the_inlined_bundle_proves_a_tls13_sha384_secret_in_isolation(tmp_path):
    """The embedded copy (no memdiver, no cryptography) derives the same record key."""
    bundle = render_bundle([inline_module(get_format(ds.KIND))])
    (tmp_path / "bundle.py").write_text(bundle, encoding="utf-8")
    (tmp_path / "run.py").write_text(_INLINED.format(sources=BUNDLE_SOURCES_NAME),
                                     encoding="utf-8")
    result = subprocess.run([sys.executable, "-I", "run.py"], cwd=tmp_path,
                            capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr
    status, key_hex = result.stdout.split()
    assert status == "proven"
    expected = reference_expand_label(bytes(range(1, 49)), b"tls13 ", b"key", 32, "sha384")
    assert key_hex == expected.hex()

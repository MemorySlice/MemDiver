"""Tests for the bundled TLS 1.3 traffic-secret oracle example.

The records are built here with ``cryptography`` exactly as RFC 8446 protects
them (nonce = write_iv XOR seq, AAD = the 5-byte record header), so the
oracle is checked against real TLS 1.3 record protection, not against itself.
"""

import importlib.util
import os
from pathlib import Path

import pytest

pytest.importorskip("cryptography")

from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import (  # noqa: E402
    AESGCM,
    ChaCha20Poly1305,
)
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand  # noqa: E402

EXAMPLE_PATH = (
    Path(__file__).parent.parent / "docs" / "oracle" / "examples" / "tls13_stub.py"
)

# (aead, hash_algo, AEAD class, key length, hash, secret length)
SUITES = {
    "TLS_AES_128_GCM_SHA256": ("AES-128-GCM", "SHA-256", AESGCM, 16, hashes.SHA256, 32),
    "TLS_AES_256_GCM_SHA384": ("AES-256-GCM", "SHA-384", AESGCM, 32, hashes.SHA384, 48),
    "TLS_CHACHA20_POLY1305_SHA256": (
        "CHACHA20-POLY1305", "SHA-256", ChaCha20Poly1305, 32, hashes.SHA256, 32,
    ),
}


def _load_example():
    spec = importlib.util.spec_from_file_location("tls13_stub_example", EXAMPLE_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


example = _load_example()


def _expand_label(hash_cls, secret, label, length):
    full_label = b"tls13 " + label
    info = length.to_bytes(2, "big") + bytes([len(full_label)]) + full_label + b"\x00"
    return HKDFExpand(hash_cls(), length, info).derive(secret)


def _protect_record(suite, secret, seq, plaintext=b"GET / HTTP/1.1\r\n\r\n"):
    """Encrypt one TLS 1.3 application_data record the way a peer would."""
    _, _, aead_cls, key_len, hash_cls, _ = SUITES[suite]
    key = _expand_label(hash_cls, secret, b"key", key_len)
    iv = _expand_label(hash_cls, secret, b"iv", 12)
    nonce = bytes(a ^ b for a, b in zip(iv, seq.to_bytes(12, "big")))
    inner = plaintext + b"\x17"  # TLSInnerPlaintext: content || real type
    length = len(inner) + 16
    header = b"\x17\x03\x03" + length.to_bytes(2, "big")
    return header + aead_cls(key).encrypt(nonce, inner, header)


def _write(tmp_path, record, name="record.bin"):
    path = tmp_path / name
    path.write_bytes(record)
    return str(path)


def _oracle(suite, record_path, seq, seq_window=0):
    aead, hash_algo, *_ = SUITES[suite]
    return example.build_oracle(
        {
            "encrypted_record": record_path,
            "aead": aead,
            "hash_algo": hash_algo,
            "seq": seq,
            "seq_window": seq_window,
        }
    )


@pytest.fixture(params=sorted(SUITES))
def suite(request):
    return request.param


@pytest.fixture(params=[0, 5])
def seq(request):
    return request.param


@pytest.fixture
def secret(suite):
    return os.urandom(SUITES[suite][5])


@pytest.fixture
def record_path(tmp_path, suite, secret, seq):
    return _write(tmp_path, _protect_record(suite, secret, seq))


def test_true_secret_verifies(suite, secret, seq, record_path):
    assert _oracle(suite, record_path, seq).verify(secret) is True


def test_flipped_tag_bit_is_rejected(tmp_path, suite, secret, seq):
    record = bytearray(_protect_record(suite, secret, seq))
    record[-1] ^= 0x01
    path = _write(tmp_path, bytes(record), "tampered.bin")
    assert _oracle(suite, path, seq).verify(secret) is False


def test_random_secret_is_rejected(suite, seq, record_path):
    candidate = os.urandom(SUITES[suite][5])
    assert _oracle(suite, record_path, seq).verify(candidate) is False


def test_wrong_seq_without_window_is_rejected(suite, secret, seq, record_path):
    assert _oracle(suite, record_path, seq + 3).verify(secret) is False


def test_seq_window_covering_the_true_seq_verifies(suite, secret, seq, record_path):
    assert _oracle(suite, record_path, seq + 3, seq_window=3).verify(secret) is True


def test_seq_window_that_misses_the_true_seq_is_rejected(suite, secret, seq, record_path):
    assert _oracle(suite, record_path, seq + 3, seq_window=2).verify(secret) is False


def test_wrong_length_candidate_is_rejected(suite, secret, seq, record_path):
    oracle = _oracle(suite, record_path, seq)
    assert oracle.verify(secret[:-1]) is False
    assert oracle.verify(secret + b"\x00") is False
    assert oracle.verify(b"") is False


def test_non_application_data_record_is_rejected_at_build(tmp_path):
    record = bytearray(_protect_record("TLS_AES_128_GCM_SHA256", os.urandom(32), 0))
    record[0] = 0x16  # handshake, not application_data
    path = _write(tmp_path, bytes(record))
    with pytest.raises(ValueError, match="0x17"):
        _oracle("TLS_AES_128_GCM_SHA256", path, 0)


def test_length_mismatch_is_rejected_at_build(tmp_path):
    record = _protect_record("TLS_AES_128_GCM_SHA256", os.urandom(32), 0)
    path = _write(tmp_path, record + b"\x00")  # trailing byte the header does not cover
    with pytest.raises(ValueError, match="declares"):
        _oracle("TLS_AES_128_GCM_SHA256", path, 0)


def test_defaults_are_aes128_sha256_seq0(tmp_path):
    secret = os.urandom(32)
    path = _write(tmp_path, _protect_record("TLS_AES_128_GCM_SHA256", secret, 0))
    assert example.build_oracle({"encrypted_record": path}).verify(secret) is True


@pytest.mark.parametrize("suite_name", ["TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384"])
def test_derived_key_and_iv_match_memdiver_kdf(tmp_path, suite_name):
    from core.kdf import TLS13HKDF

    aead, hash_algo, _, key_len, _, secret_len = SUITES[suite_name]
    secret = os.urandom(secret_len)
    path = _write(tmp_path, _protect_record(suite_name, secret, 0))
    key, iv = _oracle(suite_name, path, 0)._derive_keys(secret)

    kdf_hash = hash_algo.replace("-", "").lower()  # "sha256" / "sha384"
    assert key == TLS13HKDF.hkdf_expand_label(secret, "key", b"", key_len, kdf_hash)
    assert iv == TLS13HKDF.hkdf_expand_label(secret, "iv", b"", 12, kdf_hash)

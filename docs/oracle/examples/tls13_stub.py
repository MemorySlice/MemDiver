"""TLS 1.3 traffic-secret oracle — complete, working example.

The file keeps its historical name (``tls13_stub``) because the docs
link to it, but it is no longer a stub: it verifies a candidate traffic
secret against one captured TLS 1.3 record end to end.

A candidate is treated as a TLS 1.3 traffic secret (32 bytes for the
SHA-256 suites, 48 bytes for TLS_AES_256_GCM_SHA384). Verification
follows RFC 8446:

    key   = HKDF-Expand-Label(secret, "key", "", key_length)   # sec 7.3
    iv    = HKDF-Expand-Label(secret, "iv",  "", 12)           # sec 7.3
    nonce = iv XOR (64-bit seq, left-padded with zeros to 12)  # sec 5.3
    aad   = the 5-byte record header 17 03 03 <length>         # sec 5.2
    AEAD-decrypt(key, nonce, ciphertext || tag, aad)

TLS 1.3 records carry **no explicit nonce**: the per-record nonce comes
only from the write IV and the record sequence number. The tag check
decides; ``InvalidTag`` means the candidate is not the secret.

Sequence numbers start at 0 for every new traffic key and count the
records sent under that key. The change from the handshake keys to the
application keys is itself encrypted, so from the capture alone you often
cannot tell exactly how many records were sent under the current key
before the one you picked. ``seq_window`` lets the oracle also try the
sequence numbers ``seq - seq_window`` .. ``seq`` instead of forcing you to
count them exactly. Each extra sequence number costs one AEAD decrypt.

Requires ``pip install cryptography``.

Driven by a TOML config passed via ``--oracle-config``:

    # tls13_oracle.toml
    encrypted_record = "/path/to/record.bin"  # ONE full record, 5-byte header included
    aead             = "AES-128-GCM"          # or "AES-256-GCM", "CHACHA20-POLY1305"
    hash_algo        = "SHA-256"              # or "SHA-384" (TLS_AES_256_GCM_SHA384)
    seq              = 0                      # record sequence number under this key
    seq_window       = 0                      # also try seq - seq_window .. seq

The record file must start with the header ``17 03 03`` (application_data,
legacy version 0x0303) followed by a 2-byte length that matches the rest of
the file. A wrong record type or length is rejected when the oracle is built.
"""

from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

RECORD_HEADER_LENGTH = 5
APPLICATION_DATA_TYPE = 0x17
LEGACY_RECORD_VERSION = b"\x03\x03"
AEAD_TAG_LENGTH = 16
IV_LENGTH = 12

# hash_algo -> (hash object factory, traffic-secret length)
HASHES = {
    "SHA-256": (hashes.SHA256, 32),
    "SHA-384": (hashes.SHA384, 48),
}

# aead -> (AEAD class, key length)
AEADS = {
    "AES-128-GCM": (AESGCM, 16),
    "AES-256-GCM": (AESGCM, 32),
    "CHACHA20-POLY1305": (ChaCha20Poly1305, 32),
}


def build_oracle(config: dict) -> "Tls13Oracle":
    return Tls13Oracle(config)


def hkdf_expand_label(hash_factory, secret: bytes, label: bytes, length: int) -> bytes:
    """HKDF-Expand-Label with an empty context (RFC 8446 sec 7.1)."""
    full_label = b"tls13 " + label
    info = (
        length.to_bytes(2, "big")
        + bytes([len(full_label)])
        + full_label
        + b"\x00"  # empty context
    )
    return HKDFExpand(hash_factory(), length, info).derive(secret)


def read_record(path: str) -> tuple[bytes, bytes]:
    """Return (header, ciphertext||tag) of one TLS 1.3 record, or raise ValueError."""
    record = Path(path).read_bytes()
    header, body = record[:RECORD_HEADER_LENGTH], record[RECORD_HEADER_LENGTH:]
    if len(header) < RECORD_HEADER_LENGTH or header[0] != APPLICATION_DATA_TYPE:
        raise ValueError("encrypted_record must start with record type 0x17")
    if header[1:3] != LEGACY_RECORD_VERSION:
        raise ValueError("encrypted_record must carry legacy_record_version 0x0303")
    declared_length = int.from_bytes(header[3:5], "big")
    if declared_length != len(body) or declared_length <= AEAD_TAG_LENGTH:
        raise ValueError(
            f"record header declares {declared_length} bytes, file holds {len(body)}"
        )
    return header, body


class Tls13Oracle:
    def __init__(self, config: dict):
        self.header, self.body = read_record(config["encrypted_record"])
        self.aead_class, self.key_length = AEADS[config.get("aead", "AES-128-GCM")]
        self.hash_factory, self.expected_length = HASHES[
            config.get("hash_algo", "SHA-256")
        ]
        seq = int(config.get("seq", 0))
        window = int(config.get("seq_window", 0))
        self.sequence_numbers = range(max(0, seq - window), seq + 1)

    def _derive_keys(self, traffic_secret: bytes) -> tuple[bytes, bytes]:
        """Return the (write_key, write_iv) pair of a TLS 1.3 traffic secret."""
        key = hkdf_expand_label(self.hash_factory, traffic_secret, b"key", self.key_length)
        iv = hkdf_expand_label(self.hash_factory, traffic_secret, b"iv", IV_LENGTH)
        return key, iv

    @staticmethod
    def _nonce(iv: bytes, seq: int) -> bytes:
        """Per-record nonce: write_iv XOR the left-padded sequence number."""
        padded_seq = seq.to_bytes(IV_LENGTH, "big")
        return bytes(a ^ b for a, b in zip(iv, padded_seq))

    def verify(self, candidate: bytes) -> bool:
        if len(candidate) != self.expected_length:
            return False
        key, iv = self._derive_keys(candidate)
        aead = self.aead_class(key)
        for seq in self.sequence_numbers:
            try:
                aead.decrypt(self._nonce(iv, seq), self.body, self.header)
                return True
            except InvalidTag:
                continue
        return False

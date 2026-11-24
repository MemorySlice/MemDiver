"""QUIC packet protection: key derivation and header protection (RFC 9001, RFC 9369).

QUIC carries TLS 1.3, so a QUIC connection uses the same traffic secrets as a
TLS-over-TCP connection (CLIENT_/SERVER_HANDSHAKE_TRAFFIC_SECRET,
CLIENT_/SERVER_TRAFFIC_SECRET_0, CLIENT_EARLY_TRAFFIC_SECRET). Only the expansion
of a secret into packet keys differs from RFC 8446 §7.3:

* the labels are ``"quic key"`` / ``"quic iv"`` and a third one, ``"quic hp"``,
  yields the header-protection key (RFC 9001 §5.1). QUIC v2 uses
  ``"quicv2 key"`` / ``"quicv2 iv"`` / ``"quicv2 hp"`` (RFC 9369 §3.3.2);
* the AEAD nonce is the IV XOR the full packet number (RFC 9001 §5.3), and the
  packet number is itself hidden behind header protection (§5.4): the first
  byte's low bits and the packet-number bytes are XORed with a mask computed from
  a 16-byte ciphertext sample.

Initial packets are protected with keys every observer can compute from the
client's first Destination Connection ID (§5.2) — that is how the pcap parser
reads the ClientHello/ServerHello of a QUIC connection without any secret.

This module is the one place both consumers get the arithmetic from: the pcap
parser (``engine.resources.quic_pcap``, which opens Initial packets) and the
oracle (``engine.resources.oracle``, which tests a candidate secret against the
protected packets). Header protection needs raw AES-ECB / ChaCha20, so the
``cryptography`` package is required for everything except key derivation; the
availability model mirrors ``engine.verification`` (``HAS_CRYPTO``).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Dict, Optional, Tuple, Union

from memdiver.core.kdf import TLS13HKDF
from memdiver.core.kdf_tls import Tls13SuiteParams, resolve_tls13_suite

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    HAS_CRYPTO = True
except ImportError:  # pragma: no cover - cryptography is a base dependency
    HAS_CRYPTO = False

#: QUIC version 1 (RFC 9000) and version 2 (RFC 9369) wire values.
QUIC_V1 = 0x00000001
QUIC_V2 = 0x6B3343CF

#: The suite every Initial packet is protected with (RFC 9001 §5.2).
_INITIAL_SUITE = 0x1301

#: Header-protection sample length; the sample starts 4 bytes after the start of
#: the packet-number field, whatever the packet number's real length (§5.4.2).
HP_SAMPLE_LEN = 16
HP_SAMPLE_OFFSET = 4

#: Every QUIC AEAD (AES-GCM, ChaCha20-Poly1305) appends a 16-byte tag.
AEAD_TAG_LEN = 16

#: The shortest protected remainder (packet number + payload + tag) header
#: protection can be removed from: the sample must fit behind the 4-byte
#: packet-number allowance.
MIN_PROTECTED_LEN = HP_SAMPLE_OFFSET + HP_SAMPLE_LEN

#: Long-header packet types. The 2-bit type field in the first byte maps to a
#: different type per version (RFC 9369 §3.2 reshuffled them).
PACKET_INITIAL = "initial"
PACKET_0RTT = "0rtt"
PACKET_HANDSHAKE = "handshake"
PACKET_RETRY = "retry"
#: Short-header (1-RTT) packets carry no type field; named for the reports.
PACKET_1RTT = "1rtt"


@dataclass(frozen=True)
class QuicVersionParams:
    """What changes between QUIC versions for packet protection."""

    name: str                  #: ``DerivationContext.version`` spelling ("1" / "2")
    wire: int                  #: the 32-bit version field
    initial_salt: bytes        #: RFC 9001 §5.2 / RFC 9369 §3.3.1
    label_prefix: str          #: "quic " / "quicv2 "
    long_types: Tuple[str, str, str, str]  #: packet type per 2-bit type field


QUIC_VERSIONS: Dict[int, QuicVersionParams] = {
    QUIC_V1: QuicVersionParams(
        name="1",
        wire=QUIC_V1,
        initial_salt=bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a"),
        label_prefix="quic ",
        long_types=(PACKET_INITIAL, PACKET_0RTT, PACKET_HANDSHAKE, PACKET_RETRY),
    ),
    QUIC_V2: QuicVersionParams(
        name="2",
        wire=QUIC_V2,
        initial_salt=bytes.fromhex("0dede3def700a6db819381be6e269dcbf9bd2ed9"),
        label_prefix="quicv2 ",
        long_types=(PACKET_RETRY, PACKET_INITIAL, PACKET_0RTT, PACKET_HANDSHAKE),
    ),
}

_QUIC_VERSIONS_BY_NAME: Dict[str, QuicVersionParams] = {
    p.name: p for p in QUIC_VERSIONS.values()
}


def resolve_quic_version(version: Union[int, str, QuicVersionParams]) -> QuicVersionParams:
    """Resolve a QUIC version from its wire value, its name ("1"/"2"), or params."""
    if isinstance(version, QuicVersionParams):
        return version
    if isinstance(version, int):
        return QUIC_VERSIONS[version]
    return _QUIC_VERSIONS_BY_NAME[version]


@dataclass(frozen=True)
class QuicPacketKeys:
    """Packet protection key, base IV and header-protection key of one secret."""

    suite: Tls13SuiteParams
    version: QuicVersionParams
    key: bytes
    iv: bytes
    hp: bytes


def derive_quic_packet_keys(
    secret: bytes,
    cipher_suite: Union[int, str, Tls13SuiteParams],
    version: Union[int, str, QuicVersionParams] = QUIC_V1,
) -> QuicPacketKeys:
    """Expand a TLS 1.3 traffic secret into QUIC packet keys (RFC 9001 §5.1).

    ``hkdf_expand_label`` adds the ``"tls13 "`` prefix itself, so the labels on
    the wire are ``"tls13 quic key"`` etc., exactly as RFC 9001 specifies.
    """
    suite = resolve_tls13_suite(cipher_suite)
    v = resolve_quic_version(version)
    expand = TLS13HKDF.hkdf_expand_label
    return QuicPacketKeys(
        suite=suite,
        version=v,
        key=expand(secret, v.label_prefix + "key", b"", suite.key_len, suite.hash_algo),
        iv=expand(secret, v.label_prefix + "iv", b"", suite.iv_len, suite.hash_algo),
        hp=expand(secret, v.label_prefix + "hp", b"", suite.key_len, suite.hash_algo),
    )


def derive_quic_initial_keys(
    dcid: bytes,
    version: Union[int, str, QuicVersionParams] = QUIC_V1,
) -> Tuple[QuicPacketKeys, QuicPacketKeys]:
    """The (client, server) Initial packet keys for a client's first DCID (§5.2).

    Public by design: Initial protection only hides the handshake from on-path
    middleboxes that do not parse QUIC, so anyone holding the capture can open
    the Initial packets — which is how a pcap yields the ClientHello and
    ServerHello of a QUIC connection.
    """
    v = resolve_quic_version(version)
    initial_secret = TLS13HKDF.hkdf_extract(v.initial_salt, dcid, "sha256")
    expand = TLS13HKDF.hkdf_expand_label
    client = expand(initial_secret, "client in", b"", 32, "sha256")
    server = expand(initial_secret, "server in", b"", 32, "sha256")
    return (
        derive_quic_packet_keys(client, _INITIAL_SUITE, v),
        derive_quic_packet_keys(server, _INITIAL_SUITE, v),
    )


def header_protector(keys: QuicPacketKeys) -> Callable[[bytes], bytes]:
    """Return ``sample -> mask`` for *keys*' header-protection algorithm (§5.4.3/4).

    For the AES suites one ECB encryptor is built once and reused for every
    sample, which is what makes testing one candidate against many packets
    cheap. ChaCha20 takes the sample as its counter||nonce, so it needs a fresh
    cipher per sample. The mask is the first 5 bytes of the output.
    """
    if keys.suite.verifier == "CHACHA20-POLY1305":
        hp = keys.hp

        def _chacha_mask(sample: bytes) -> bytes:
            # ``cryptography``'s 16-byte ChaCha20 nonce is counter(4, LE) ||
            # nonce(12) -- exactly the sample's layout in RFC 9001 §5.4.4.
            return Cipher(algorithms.ChaCha20(hp, sample), mode=None).encryptor().update(
                b"\x00" * 5
            )

        return _chacha_mask
    encryptor = Cipher(algorithms.AES(keys.hp), modes.ECB()).encryptor()

    def _aes_mask(sample: bytes) -> bytes:
        return encryptor.update(sample)[:5]

    return _aes_mask


class UnprotectedHeader:
    """The header of one packet with header protection removed."""

    __slots__ = ("first_byte", "pn_length", "truncated_pn", "aad")

    def __init__(self, first_byte: int, pn_length: int, truncated_pn: int, aad: bytes) -> None:
        self.first_byte = first_byte
        self.pn_length = pn_length
        self.truncated_pn = truncated_pn
        self.aad = aad  #: the AEAD associated data: unprotected header incl. packet number


def remove_header_protection(
    header: bytes,
    protected: bytes,
    mask: bytes,
    *,
    require_key_phase_zero: bool = False,
) -> Optional[UnprotectedHeader]:
    """Undo header protection with *mask*; ``None`` when the result is impossible.

    *header* is the packet up to (not including) the packet-number field, with
    the first byte still protected; *protected* is everything from the
    packet-number field to the end of the packet. The reserved bits (long header
    0x0c, short header 0x18) MUST be zero after removal (RFC 9000 §17.2/§17.3.1),
    which rejects 3 out of 4 wrong masks before any AEAD work. With
    ``require_key_phase_zero`` a short-header packet must also carry key phase 0
    -- true of every packet before the first key update.
    """
    long_form = bool(header[0] & 0x80)
    first = header[0] ^ (mask[0] & (0x0F if long_form else 0x1F))
    if first & (0x0C if long_form else 0x18):
        return None
    if require_key_phase_zero and not long_form and first & 0x04:
        return None
    pn_length = (first & 0x03) + 1
    if len(protected) < pn_length + AEAD_TAG_LEN:
        return None
    pn_bytes = bytes(
        b ^ m for b, m in zip(protected[:pn_length], mask[1 : 1 + pn_length], strict=True)
    )
    return UnprotectedHeader(
        first_byte=first,
        pn_length=pn_length,
        truncated_pn=int.from_bytes(pn_bytes, "big"),
        aad=bytes([first]) + header[1:] + pn_bytes,
    )


def decode_packet_number(largest_pn: int, truncated_pn: int, pn_nbits: int) -> int:
    """Recover a full packet number from its truncated encoding (RFC 9000 §A.3).

    *largest_pn* is the largest packet number already seen in that packet-number
    space (``-1`` for none); the result is the value closest to ``largest_pn + 1``
    that ends in *truncated_pn*.
    """
    expected = largest_pn + 1
    window = 1 << pn_nbits
    half = window // 2
    mask = window - 1
    candidate = (expected & ~mask) | truncated_pn
    if candidate <= expected - half and candidate < (1 << 62) - window:
        return candidate + window
    if candidate > expected + half and candidate >= window:
        return candidate - window
    return candidate


def packet_nonce(iv: bytes, packet_number: int) -> bytes:
    """AEAD nonce = IV XOR the left-padded packet number (RFC 9001 §5.3)."""
    pn = packet_number.to_bytes(len(iv), "big")
    return bytes(a ^ b for a, b in zip(iv, pn, strict=True))


def candidate_packet_numbers(expected_pn: int, header: UnprotectedHeader) -> Tuple[int, ...]:
    """The full packet numbers to try for a packet expected at *expected_pn*.

    The capture tells us a packet's position in its packet-number space, not its
    number: senders start at 0 and count up, but may skip numbers (RFC 9000
    §21.4) and the capture may have lost packets. The RFC decode around the
    position is therefore tried first, then the truncated value itself (correct
    for any of the first 2^(8*len) packets) -- the same two guesses the field-
    tested script oracle used. Duplicates collapse, so most packets cost one
    AEAD attempt.
    """
    decoded = decode_packet_number(expected_pn - 1, header.truncated_pn, 8 * header.pn_length)
    if decoded == header.truncated_pn:
        return (decoded,)
    return (decoded, header.truncated_pn)


def open_packet(
    keys: QuicPacketKeys,
    header: bytes,
    protected: bytes,
    expected_pn: int,
) -> Optional[bytes]:
    """Remove header protection and decrypt one packet; ``None`` if it does not open.

    Used by the pcap parser on Initial packets (whose keys are public). The
    oracle does not call this: it judges candidates through the shared AEAD
    verifiers, see ``ResourceOracle._check_quic``.
    """
    if not HAS_CRYPTO or len(protected) < MIN_PROTECTED_LEN:
        return None
    sample = protected[HP_SAMPLE_OFFSET : HP_SAMPLE_OFFSET + HP_SAMPLE_LEN]
    unprotected = remove_header_protection(header, protected, header_protector(keys)(sample))
    if unprotected is None:
        return None
    if keys.suite.verifier == "CHACHA20-POLY1305":
        from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

        aead = ChaCha20Poly1305(keys.key)
    else:
        aead = AESGCM(keys.key)
    body = protected[unprotected.pn_length :]
    for pn in candidate_packet_numbers(expected_pn, unprotected):
        try:
            return aead.decrypt(packet_nonce(keys.iv, pn), body, unprotected.aad)
        except Exception:
            continue
    return None

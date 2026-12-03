"""Encrypt and authenticate Memory Slice blocks.

The container supports AES-256-GCM and XChaCha20-Poly1305. A raw key,
an Argon2id passphrase, or the selected key encapsulation mechanism
provides the content key. A KEM shared secret passes through HKDF-BLAKE3.

The Python package depends on liboqs-python. ML-KEM and the hybrid
mechanism also require a compatible native liboqs library. Use the
availability functions to check the runtime. Unsupported operations
raise :class:`MslCryptoError`.
"""

import hmac
import logging
import os
from dataclasses import dataclass, field
from typing import Optional, Tuple

from memdiver.core.install_hints import (missing_package_message,
                                        native_runtime_message)

from .enums import (ARGON2ID_MIN_LANES, ARGON2ID_MIN_MEMORY_KIB,
                    ARGON2ID_MIN_TIME, CIPHER_LEN_OFFSET, CIPHER_LEN_SIZE,
                    CIPHER_NONCE_LEN, KEM_CIPHERTEXT_LEN,
                    MSL_CEK_INFO, EncAlgo, KdfType, KeyEncap)
from .types import MslAuthError, MslCryptoBackendError, MslCryptoError

logger = logging.getLogger("memdiver.msl.crypto")

CEK_SIZE = 32  # all cipher suites use a 256-bit content-encryption key

_ARGON2_MISSING = missing_package_message("argon2-cffi (the Argon2id KDF)")
# ML-KEM fails on the NATIVE half far more often than on the Python half:
# liboqs-python is a base dependency, so the wheel is there, but the liboqs C
# library behind it is not — hence an OS-level action, never a pip command.
_LIBOQS_MISSING = native_runtime_message(
    "liboqs", "ML-KEM / hybrid key encapsulation is unavailable")

# FIPS 203 sizes for validating standalone and hybrid inputs.
_MLKEM_PARAMS = {
    KeyEncap.ML_KEM_768: {"alg": "ML-KEM-768", "pk": 1184, "sk": 2400,
                         "ct": KEM_CIPHERTEXT_LEN[KeyEncap.ML_KEM_768]},
    KeyEncap.ML_KEM_1024: {"alg": "ML-KEM-1024", "pk": 1568, "sk": 3168,
                          "ct": KEM_CIPHERTEXT_LEN[KeyEncap.ML_KEM_1024]},
}
_X25519_KEY_LEN = 32


# ---------------------------------------------------------------- availability

def _have(module: str) -> bool:
    """Probe a backend lazily, treating import failures as absence."""
    try:
        __import__(module)
        return True
    except Exception:
        return False


def cipher_is_available(algo: EncAlgo) -> bool:
    """Report whether this installation has the backend for *algo*."""
    if algo == EncAlgo.AES_256_GCM:
        return _have("cryptography")
    if algo == EncAlgo.XCHACHA20_POLY1305:
        return _have("nacl")
    return False


def kdf_is_available(kdf: KdfType) -> bool:
    """Report whether this installation supports *kdf*."""
    if kdf == KdfType.NONE:
        return True
    if kdf == KdfType.ARGON2ID:
        return _have("argon2")
    return False


def kem_is_available(mech: KeyEncap) -> bool:
    """Report whether all backends needed by *mech* are available."""
    if mech == KeyEncap.NONE:
        return True
    if mech == KeyEncap.X25519:
        try:
            _require_x25519()
        except MslCryptoBackendError:
            return False
        return True
    if mech in _MLKEM_PARAMS:
        try:
            _require_mlkem_alg(_import_oqs(), _MLKEM_PARAMS[mech]["alg"])
        except MslCryptoError:
            return False
        return True
    if mech == KeyEncap.X25519_ML_KEM_768:
        return kem_is_available(KeyEncap.X25519) and kem_is_available(KeyEncap.ML_KEM_768)
    return False


def kem_unavailable_hint(mech: KeyEncap) -> str:
    """Return the actionable message for a mechanism the probe rejects."""
    if mech == KeyEncap.X25519_ML_KEM_768 and kem_is_available(KeyEncap.X25519):
        mech = KeyEncap.ML_KEM_768
    if mech in _MLKEM_PARAMS:
        try:
            _require_mlkem_alg(_import_oqs(), _MLKEM_PARAMS[mech]["alg"])
        except MslCryptoError as exc:
            return str(exc)
        return _LIBOQS_MISSING
    return missing_package_message("cryptography (X25519 key encapsulation)")


# ---------------------------------------------------------------------- AEAD

def header_without_cipher_len(header: bytes) -> bytes:
    """*header* with bytes ``0x78``-``0x7F`` (``CipherLen``) set to zero.

    Spec 1.1.1 §10.2 / §10.7: the AAD and the EoC ``FileHash`` both cover the
    header with ``CipherLen`` zeroed, so a producer may record (or patch) the
    ciphertext length without invalidating either. Headers shorter than the
    field (64-byte plaintext headers) are returned unchanged.
    """
    end = CIPHER_LEN_OFFSET + CIPHER_LEN_SIZE
    if len(header) < end:
        return bytes(header)
    return (bytes(header[:CIPHER_LEN_OFFSET]) + b"\x00" * CIPHER_LEN_SIZE
            + bytes(header[end:]))


def encryption_aad(header: bytes, kem_ct: bytes) -> bytes:
    """Primary AEAD associated data: zeroed-``CipherLen`` header + KEM ct."""
    return header_without_cipher_len(header) + bytes(kem_ct)


def aead_encrypt(algo: EncAlgo, key: bytes, nonce: bytes, aad: bytes,
                 plaintext: bytes) -> bytes:
    """Encrypt *plaintext*, returning ``ciphertext || 16-byte tag``.

    The 16-byte AEAD tag is appended to the ciphertext (both cipher suites),
    matching the end of the primary encrypted stream. Sealed extensions can
    follow this tag.
    """
    if algo == EncAlgo.AES_256_GCM:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        return AESGCM(key).encrypt(nonce, plaintext, aad)
    if algo == EncAlgo.XCHACHA20_POLY1305:
        from nacl.bindings import crypto_aead_xchacha20poly1305_ietf_encrypt
        return crypto_aead_xchacha20poly1305_ietf_encrypt(
            plaintext, aad, nonce, key,
        )
    raise MslCryptoError(f"Unsupported cipher suite: {algo}")


def aead_decrypt(algo: EncAlgo, key: bytes, nonce: bytes, aad: bytes,
                 ciphertext_and_tag: bytes) -> bytes:
    """Verify and decrypt ``ciphertext || tag``. Raises MslAuthError on a
    tag mismatch (wrong key, tampered ciphertext, or corrupted AAD)."""
    if algo == EncAlgo.AES_256_GCM:
        from cryptography.exceptions import InvalidTag
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        try:
            return AESGCM(key).decrypt(nonce, ciphertext_and_tag, aad)
        except InvalidTag:
            raise MslAuthError("AEAD tag verification failed (AES-256-GCM)")
    if algo == EncAlgo.XCHACHA20_POLY1305:
        from nacl.bindings import crypto_aead_xchacha20poly1305_ietf_decrypt
        from nacl.exceptions import CryptoError
        try:
            return crypto_aead_xchacha20poly1305_ietf_decrypt(
                ciphertext_and_tag, aad, nonce, key,
            )
        except CryptoError:
            raise MslAuthError("AEAD tag verification failed (XChaCha20-Poly1305)")
    raise MslCryptoError(f"Unsupported cipher suite: {algo}")


def random_nonce(algo: EncAlgo) -> bytes:
    """Generate a CSPRNG nonce sized for *algo*, zero-padded to the 24-byte
    Nonce field. AES-256-GCM uses 12 bytes (rest zero); XChaCha20 uses 24."""
    n = CIPHER_NONCE_LEN[algo]
    return os.urandom(n).ljust(24, b"\x00")


def nonce_for_cipher(algo: EncAlgo, nonce_field: bytes) -> bytes:
    """Extract the cipher-sized nonce from the 24-byte header Nonce field."""
    return nonce_field[:CIPHER_NONCE_LEN[algo]]


# ----------------------------------------------------------- key derivation

def hkdf_blake3(ikm: bytes, salt: bytes, info: bytes,
                length: int = CEK_SIZE) -> bytes:
    """RFC 5869 HKDF using BLAKE3 as the HMAC hash (spec §10.4).

    BLAKE3 produces 32-byte output, so a single expand round covers the
    32-byte CEK. salt defaults to a 32-byte zero block when empty.
    """
    import blake3
    if not salt:
        salt = b"\x00" * 32
    prk = hmac.new(salt, ikm, blake3.blake3).digest()  # extract
    okm = b""
    block = b""
    counter = 1
    while len(okm) < length:  # expand
        block = hmac.new(prk, block + info + bytes([counter]), blake3.blake3).digest()
        okm += block
        counter += 1
    return okm[:length]


def argon2id_below_minimum(time_cost: int, memory_kib: int, lanes: int) -> bool:
    """True when any Argon2id parameter is below the spec §10.5 minimum."""
    return (time_cost < ARGON2ID_MIN_TIME or memory_kib < ARGON2ID_MIN_MEMORY_KIB
            or lanes < ARGON2ID_MIN_LANES)


def clamp_argon2id_params(time_cost: int, memory_kib: int,
                          lanes: int) -> Tuple[int, int, int]:
    """Raise each Argon2id parameter to at least the spec §10.5 minimum."""
    return (max(time_cost, ARGON2ID_MIN_TIME),
            max(memory_kib, ARGON2ID_MIN_MEMORY_KIB),
            max(lanes, ARGON2ID_MIN_LANES))


def derive_key_argon2id(passphrase: bytes, salt: bytes,
                        time_cost: int = ARGON2ID_MIN_TIME,
                        memory_kib: int = ARGON2ID_MIN_MEMORY_KIB,
                        lanes: int = ARGON2ID_MIN_LANES, *,
                        enforce_minimum: bool = True) -> bytes:
    """Derive a 32-byte CEK from a passphrase via Argon2id (spec §10.5).

    Producers (``enforce_minimum=True``, the default) never derive below the
    spec minimums (time=3, memory=65536 KiB, lanes=4): weaker parameters are
    raised to the minimum. Consumers pass ``enforce_minimum=False`` to derive
    with exactly the parameters stored in the file header; weak parameters
    are then only logged, because a forensic tool must still open evidence.
    """
    try:
        from argon2.low_level import Type, hash_secret_raw
    except ImportError:
        raise MslCryptoError(_ARGON2_MISSING)
    if enforce_minimum:
        time_cost, memory_kib, lanes = clamp_argon2id_params(
            time_cost, memory_kib, lanes)
    elif argon2id_below_minimum(time_cost, memory_kib, lanes):
        logger.warning(
            "Argon2id parameters below the spec minimum (t=%d, m=%d KiB, "
            "lanes=%d); deriving with them as stored in the header",
            time_cost, memory_kib, lanes)
    return hash_secret_raw(
        secret=passphrase,
        salt=salt,
        time_cost=time_cost,
        memory_cost=memory_kib,
        parallelism=lanes,
        hash_len=CEK_SIZE,
        type=Type.ID,
    )


# ------------------------------------------------------- key encapsulation

def _require_x25519():
    try:
        from cryptography.hazmat.backends.openssl.backend import backend
        from cryptography.hazmat.primitives.asymmetric.x25519 import (
            X25519PrivateKey, X25519PublicKey)
        if backend.x25519_supported():
            return X25519PrivateKey, X25519PublicKey
    except Exception as exc:
        raise MslCryptoBackendError(kem_unavailable_hint(KeyEncap.X25519)) from exc
    raise MslCryptoBackendError(kem_unavailable_hint(KeyEncap.X25519))


def _require_size(data: bytes, size: int, field: str) -> None:
    if len(data) != size:
        raise ValueError(f"{field} must be exactly {size} bytes")


def _x25519_encapsulate(recipient_public: bytes) -> Tuple[bytes, bytes]:
    """Treat X25519 ECDH as a KEM. Returns (ephemeral_public, shared_secret).
    The ephemeral public key (32 bytes) is the KEM 'ciphertext'."""
    X25519PrivateKey, X25519PublicKey = _require_x25519()
    ephemeral = X25519PrivateKey.generate()
    shared = ephemeral.exchange(X25519PublicKey.from_public_bytes(recipient_public))
    return ephemeral.public_key().public_bytes_raw(), shared


def _x25519_decapsulate(recipient_private: bytes, kem_ct: bytes) -> bytes:
    X25519PrivateKey, X25519PublicKey = _require_x25519()
    sk = X25519PrivateKey.from_private_bytes(recipient_private)
    return sk.exchange(X25519PublicKey.from_public_bytes(kem_ct))


def _import_oqs():
    """Import liboqs-python or raise the actionable install hint.

    The binding can raise SystemExit when its native build or load fails.
    Chain the original error so callers can inspect the underlying failure.
    """
    try:
        import oqs
    except (Exception, SystemExit) as exc:
        raise MslCryptoBackendError(_LIBOQS_MISSING) from exc
    return oqs


def _require_mlkem_alg(oqs, alg: str) -> None:
    """Fail clearly if the installed liboqs lacks the FIPS-203 mechanism name.

    Older / minimally-configured liboqs builds expose only the pre-standard
    "Kyber*" names. Surface that mismatch as an actionable error instead of a
    cryptic failure from ``KeyEncapsulation`` deeper in the stack.
    """
    try:
        enabled = tuple(oqs.get_enabled_kem_mechanisms())
        version = oqs.oqs_version()
        major, minor = (int(part) for part in version.split(".")[:2])
    except Exception as exc:
        raise MslCryptoBackendError(
            f"could not query enabled liboqs KEM mechanisms for {alg!r}"
        ) from exc
    if (major, minor) < (0, 11):
        raise MslCryptoBackendError(
            "native liboqs 0.11.0 or later is required for final FIPS 203 ML-KEM")
    if alg not in enabled:
        raise MslCryptoBackendError(
            f"installed liboqs does not enable {alg!r}; available KEM "
            f"mechanisms: {sorted(enabled)}"
        )


def _mlkem_operation(mech: KeyEncap, operation: str, action, private_key=None):
    oqs = _import_oqs()
    alg = _MLKEM_PARAMS[mech]["alg"]
    _require_mlkem_alg(oqs, alg)
    try:
        keys = () if private_key is None else (private_key,)
        with oqs.KeyEncapsulation(alg, *keys) as kem:
            return action(kem)
    except Exception as exc:
        raise MslCryptoBackendError(f"liboqs {alg} {operation} failed") from exc


def _mlkem_encapsulate(mech: KeyEncap, recipient_public: bytes) -> Tuple[bytes, bytes]:
    _require_size(recipient_public, _MLKEM_PARAMS[mech]["pk"], "ML-KEM public key")
    return _mlkem_operation(mech, "encapsulation", lambda kem: kem.encap_secret(recipient_public))


def _mlkem_decapsulate(mech: KeyEncap, recipient_private: bytes, kem_ct: bytes) -> bytes:
    _require_size(recipient_private, _MLKEM_PARAMS[mech]["sk"], "ML-KEM private key")
    _require_size(kem_ct, _MLKEM_PARAMS[mech]["ct"], "ML-KEM ciphertext")
    return _mlkem_operation(mech, "decapsulation", lambda kem: kem.decap_secret(kem_ct),
                            recipient_private)


def kem_encapsulate(mech: KeyEncap, recipient_public: bytes) -> Tuple[bytes, bytes]:
    """Encapsulate to *recipient_public*. Returns (kem_ciphertext, shared_secret).

    For the hybrid mechanism, the ciphertext is X25519_ct || ML-KEM-768_ct and
    the shared secret is x25519_ss || mlkem_ss (concatenate-then-KDF per §10.4).
    """
    if mech == KeyEncap.X25519:
        return _x25519_encapsulate(recipient_public)
    if mech in (KeyEncap.ML_KEM_768, KeyEncap.ML_KEM_1024):
        return _mlkem_encapsulate(mech, recipient_public)
    if mech == KeyEncap.X25519_ML_KEM_768:
        _require_size(recipient_public, _X25519_KEY_LEN + _MLKEM_PARAMS[KeyEncap.ML_KEM_768]["pk"],
                      "hybrid public key")
        x_pub = recipient_public[:_X25519_KEY_LEN]
        m_pub = recipient_public[_X25519_KEY_LEN:]
        x_ct, x_ss = _x25519_encapsulate(x_pub)
        m_ct, m_ss = _mlkem_encapsulate(KeyEncap.ML_KEM_768, m_pub)
        return x_ct + m_ct, x_ss + m_ss
    raise MslCryptoError(f"Unsupported key encapsulation mechanism: {mech}")


def kem_decapsulate(mech: KeyEncap, recipient_private: bytes, kem_ct: bytes) -> bytes:
    if mech == KeyEncap.X25519:
        return _x25519_decapsulate(recipient_private, kem_ct)
    if mech in (KeyEncap.ML_KEM_768, KeyEncap.ML_KEM_1024):
        return _mlkem_decapsulate(mech, recipient_private, kem_ct)
    if mech == KeyEncap.X25519_ML_KEM_768:
        params = _MLKEM_PARAMS[KeyEncap.ML_KEM_768]
        _require_size(recipient_private, _X25519_KEY_LEN + params["sk"], "hybrid private key")
        _require_size(kem_ct, _X25519_KEY_LEN + params["ct"], "hybrid ciphertext")
        x_priv = recipient_private[:_X25519_KEY_LEN]
        m_priv = recipient_private[_X25519_KEY_LEN:]
        x_ct = kem_ct[:_X25519_KEY_LEN]
        m_ct = kem_ct[_X25519_KEY_LEN:]
        x_ss = _x25519_decapsulate(x_priv, x_ct)
        m_ss = _mlkem_decapsulate(KeyEncap.ML_KEM_768, m_priv, m_ct)
        return x_ss + m_ss
    raise MslCryptoError(f"Unsupported key encapsulation mechanism: {mech}")


def kem_generate_keypair(mech: KeyEncap) -> Tuple[bytes, bytes]:
    """Generate a (public_key, private_key) pair for *mech*. Helper for key
    management and tests; hybrid keys are the concatenation of both halves."""
    if mech == KeyEncap.X25519:
        X25519PrivateKey, _ = _require_x25519()
        sk = X25519PrivateKey.generate()
        return sk.public_key().public_bytes_raw(), sk.private_bytes_raw()
    if mech in (KeyEncap.ML_KEM_768, KeyEncap.ML_KEM_1024):
        return _mlkem_operation(mech, "key generation",
                                lambda kem: (kem.generate_keypair(), kem.export_secret_key()))
    if mech == KeyEncap.X25519_ML_KEM_768:
        x_pub, x_priv = kem_generate_keypair(KeyEncap.X25519)
        m_pub, m_priv = kem_generate_keypair(KeyEncap.ML_KEM_768)
        return x_pub + m_pub, x_priv + m_priv
    raise MslCryptoError(f"Cannot generate keypair for mechanism: {mech}")


# ------------------------------------------------------ CEK orchestration

def _local_cek(kdf_type: KdfType, raw_key: Optional[bytes],
               passphrase: Optional[bytes], kdf_salt: Optional[bytes],
               kdf_time: int, kdf_memory: int, kdf_lanes: int,
               enforce_minimum: bool = True) -> bytes:
    """Derive the CEK for KeyEncap=NONE (raw key or passphrase)."""
    if kdf_type == KdfType.NONE:
        if raw_key is None or len(raw_key) != CEK_SIZE:
            raise MslCryptoError(
                f"KdfType.NONE requires a {CEK_SIZE}-byte raw key"
            )
        return raw_key
    if kdf_type == KdfType.ARGON2ID:
        if not passphrase:
            raise MslCryptoError("KdfType.ARGON2ID requires a passphrase")
        if not kdf_salt:
            raise MslCryptoError("KdfType.ARGON2ID requires a KDF salt")
        return derive_key_argon2id(passphrase, kdf_salt, kdf_time, kdf_memory,
                                   kdf_lanes, enforce_minimum=enforce_minimum)
    raise MslCryptoError(f"Unsupported KDF type: {kdf_type}")


def derive_cek_producer(
    *,
    key_encap: KeyEncap,
    kdf_type: KdfType,
    dump_uuid_bytes: bytes,
    raw_key: Optional[bytes] = None,
    passphrase: Optional[bytes] = None,
    kdf_salt: Optional[bytes] = None,
    kdf_time: int = ARGON2ID_MIN_TIME,
    kdf_memory: int = ARGON2ID_MIN_MEMORY_KIB,
    kdf_lanes: int = ARGON2ID_MIN_LANES,
    recipient_public: Optional[bytes] = None,
) -> Tuple[bytes, bytes]:
    """Producer-side: return (cek, kem_ciphertext).

    KeyEncap=NONE → kem_ciphertext is empty; CEK from raw key or passphrase.
    KeyEncap≠NONE → encapsulate to recipient_public, derive CEK from the
    shared secret via HKDF-BLAKE3(salt=DumpUUID, info="MSL-CEK-v1").
    """
    if key_encap == KeyEncap.NONE:
        cek = _local_cek(kdf_type, raw_key, passphrase, kdf_salt,
                         kdf_time, kdf_memory, kdf_lanes)
        return cek, b""
    if recipient_public is None:
        raise MslCryptoError(f"{key_encap.name} requires a recipient public key")
    kem_ct, shared = kem_encapsulate(key_encap, recipient_public)
    cek = hkdf_blake3(shared, salt=dump_uuid_bytes, info=MSL_CEK_INFO)
    return cek, kem_ct


def derive_cek_consumer(
    *,
    key_encap: KeyEncap,
    kdf_type: KdfType,
    dump_uuid_bytes: bytes,
    raw_key: Optional[bytes] = None,
    passphrase: Optional[bytes] = None,
    kdf_salt: Optional[bytes] = None,
    kdf_time: int = ARGON2ID_MIN_TIME,
    kdf_memory: int = ARGON2ID_MIN_MEMORY_KIB,
    kdf_lanes: int = ARGON2ID_MIN_LANES,
    recipient_private: Optional[bytes] = None,
    kem_ciphertext: bytes = b"",
    enforce_minimum: bool = False,
) -> bytes:
    """Consumer-side: derive the CEK to decrypt a container.

    Argon2id runs with exactly the header-stored parameters unless
    ``enforce_minimum`` is set (legacy-file fallback, see the reader).
    """
    if key_encap == KeyEncap.NONE:
        return _local_cek(kdf_type, raw_key, passphrase, kdf_salt,
                          kdf_time, kdf_memory, kdf_lanes,
                          enforce_minimum=enforce_minimum)
    if recipient_private is None:
        raise MslCryptoError(f"{key_encap.name} requires a recipient private key")
    shared = kem_decapsulate(key_encap, recipient_private, kem_ciphertext)
    return hkdf_blake3(shared, salt=dump_uuid_bytes, info=MSL_CEK_INFO)


# ------------------------------------------------------------ re-wrapping

@dataclass(frozen=True, repr=False, eq=False)
class RewrapMaterial:
    """Everything needed to re-encrypt a derived copy of a decrypted ``.msl``
    so that the SAME key material opens it (spec §10).

    Produced only by :meth:`MslReader._rewrap_material` after a successful
    (tag-verified) decrypt, consumed only by the writer's rewrap config
    (``MslEncryptionConfig.rewrap``). The copy reuses the content key and the
    key wrapping (KDF salt + Argon2id parameters, or the KEM ciphertext — whose
    HKDF binds the CEK to ``dump_uuid``), but NEVER the nonce: the writer draws
    a fresh one and refuses ``source_nonce``.

    Request-scoped secret: never cache, log or serialise it. ``repr`` is
    redacted and :meth:`wipe` zeroises the CEK buffer (best effort — Python
    may hold transient copies).
    """

    enc_algo: EncAlgo
    kdf_type: KdfType
    key_encap: KeyEncap
    kdf_time: int
    kdf_memory: int
    kdf_lanes: int
    kdf_salt: bytes
    kem_ciphertext: bytes
    source_nonce: bytes
    dump_uuid_bytes: bytes
    _cek: bytearray = field(default_factory=bytearray)

    @property
    def cek(self) -> bytes:
        if not any(self._cek):
            raise MslCryptoError("re-wrap material has been wiped")
        return bytes(self._cek)

    def wipe(self) -> None:
        for i in range(len(self._cek)):
            self._cek[i] = 0

    def __repr__(self) -> str:
        return (f"RewrapMaterial(enc_algo={self.enc_algo.name}, "
                f"kdf_type={self.kdf_type.name}, "
                f"key_encap={self.key_encap.name}, cek=<redacted>)")

    __str__ = __repr__

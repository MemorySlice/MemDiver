"""dm-crypt sector modes (XTS, CBC) and IV generators for ANY 16-byte block cipher.

``linux.dmcrypt`` and the ``xts-fsmagic`` oracle prove AES keys through ``aes.py``'s own
optimized dm path; this module gives Serpent, Twofish (and any other 128-bit block cipher)
exactly the same semantics, so a recovered key of those ciphers is proven the same way: by
decrypting a real sector of the device.

The cipher is passed in by the caller as a *cipher factory*: any callable
``new(key) -> obj`` where ``obj`` has ``encrypt_block(b16)``, ``decrypt_block(b16)``,
``encrypt_blocks(data)`` and ``decrypt_blocks(data)`` (ECB over whole 16-byte blocks).  A
whole dm-crypt unit is always handed to ``*_blocks`` in ONE call (a bitsliced Serpent packs
many blocks per pass), never block by block.

Semantics mirror ``aes.py`` (``dm_iv_sector`` / ``dm_decrypt_unit``), which is pinned to
ciphertext written by a real Linux 6.12 kernel (tests/fixtures/dmcrypt_kernel_vectors):

* drivers/md/dm-crypt.c IV generators ``plain`` (LE32 of the low 32 sector bits),
  ``plain64`` (LE64), ``plain64be`` (BE64 in the LAST 8 bytes) and ``essiv:<hash>``;
* crypto/xts.c: key = key1||key2 (``xts_setkey()`` splits it in equal halves), the tweak is
  ``E_key2(IV)`` and block ``j`` is masked with ``tweak * alpha^j`` (IEEE 1619);
* crypto/essiv.c: the ESSIV IV is ``E_{H(full key)}(LE64(sector) || 0^64)`` with the SAME
  block cipher as the data, for CBC and XTS alike.

Self-contained (see this package's ``__init__``): stdlib only, no sibling imports.
"""

import hashlib
import re
import struct

_BLOCKMODES_BLOCK_SIZE = 16
_BLOCKMODES_SECTOR_SHIFT = 9
_BLOCKMODES_MAX_SECTOR_SIZE = 4096
_BLOCKMODES_MASK32 = (1 << 32) - 1
_BLOCKMODES_MASK64 = (1 << 64) - 1
_BLOCKMODES_MASK128 = (1 << 128) - 1
_BLOCKMODES_XTS_ALPHA_REDUCTION = 0x87  # IEEE 1619-2007 section 5.2, multiplication by alpha
_BLOCKMODES_CHAINS = ("xts", "cbc")
_BLOCKMODES_IV_MODES = ("plain64", "plain", "plain64be", "essiv")
_BLOCKMODES_NAME = re.compile(r"^[a-z0-9_]+$")
_BLOCKMODES_CAPI = re.compile(r"^capi:([a-z0-9_]+)\(([a-z0-9_]+)\)-(.+)$")


def backend() -> str:
    """Always ``"pure-python"``: the speed lives in the cipher factory the caller passes in."""
    return "pure-python"


# --------------------------------------------------------------------------- spec parsing


def _blockmodes_reject(spec, why: str):
    raise ValueError("unsupported dm-crypt cipher spec %r: %s" % (spec, why))


def _blockmodes_split_spec(spec) -> tuple:
    """``(cipher, chain, ivmode-with-options)`` of the legacy or the ``capi:`` form."""
    text = str(spec).strip().lower()
    capi = _BLOCKMODES_CAPI.match(text)
    if capi:
        return capi.group(2), capi.group(1), capi.group(3)
    if text.startswith("capi:"):
        _blockmodes_reject(spec, "expected capi:<chain>(<cipher>)-<ivmode>[:<ivopt>]")
    parts = text.split("-", 2)
    if len(parts) != 3:
        _blockmodes_reject(spec, "expected <cipher>-<chain>-<ivmode>[:<ivopt>]")
    return parts[0], parts[1], parts[2]


def parse_dm_spec(spec) -> tuple:
    """Parse a dm-crypt cipher string into ``(cipher, chain, ivmode, ivopt)``.

    Accepts ``<cipher>-<chain>-<ivmode>[:<ivopt>]`` (``serpent-xts-plain64``,
    ``twofish-cbc-essiv:sha256``) and the kernel-API form drivers/md/dm-crypt.c
    ``crypt_ctr_cipher_new()`` takes, ``capi:<chain>(<cipher>)-<ivmode>[:<ivopt>]``
    (``capi:xts(serpent)-plain64``).  Chains: ``xts``, ``cbc``; IV generators: ``plain64``,
    ``plain``, ``plain64be`` and ``essiv:<hashlib name>``.  Everything else (benbi, null,
    lmk, tcw, eboiv, random, other chains, a missing IV mode) raises ``ValueError``.
    """
    cipher, chain, ivfull = _blockmodes_split_spec(spec)
    ivmode, _, ivopt = ivfull.partition(":")
    if not _BLOCKMODES_NAME.match(cipher):
        _blockmodes_reject(spec, "bad cipher name %r" % (cipher,))
    if chain not in _BLOCKMODES_CHAINS:
        _blockmodes_reject(spec, "chain %r is not one of %s" % (chain, ", ".join(_BLOCKMODES_CHAINS)))
    if ivmode not in _BLOCKMODES_IV_MODES:
        _blockmodes_reject(spec, "IV mode %r is not one of %s" % (ivmode, ", ".join(_BLOCKMODES_IV_MODES)))
    if (ivmode == "essiv") != bool(ivopt):
        _blockmodes_reject(spec, "essiv needs a hash (essiv:<hash>); other IV modes take no option")
    if ivmode == "essiv":
        _blockmodes_check_hash(spec, ivopt)
    return cipher, chain, ivmode, ivopt


def _blockmodes_check_hash(spec, name: str) -> None:
    try:
        hashlib.new(name)
    except (ValueError, TypeError):
        _blockmodes_reject(spec, "unknown ESSIV hash %r" % (name,))


# --------------------------------------------------------------------------- IV sectors and IVs


def dm_iv_sector(dm_sector: int, iv_offset: int = 0, sector_size: int = 512,
                 iv_large_sectors: bool = False) -> int:
    """The IV sector dm-crypt uses for the unit starting at target sector ``dm_sector``.

    drivers/md/dm-crypt.c: ``crypt_convert_init()`` sets ``cc_sector = sector + iv_offset``
    (512-byte units, relative to the target); ``crypt_convert_block_skcipher()`` shifts it
    right by ``sector_shift`` only with ``CRYPT_IV_LARGE_SECTORS`` (``iv_large_sectors``).
    Same rules and errors as ``aes.dm_iv_sector``.
    """
    if (sector_size < 512 or sector_size > _BLOCKMODES_MAX_SECTOR_SIZE
            or sector_size & (sector_size - 1)):
        raise ValueError("dm-crypt sector_size must be a power of two in 512..4096, got %r"
                         % (sector_size,))
    if dm_sector < 0 or iv_offset < 0:
        raise ValueError("dm-crypt sectors and iv_offset are unsigned")
    per_unit = sector_size >> _BLOCKMODES_SECTOR_SHIFT
    if dm_sector & (per_unit - 1):
        raise ValueError("dm_sector %d is not aligned to a %d-byte unit" % (dm_sector, sector_size))
    cc_sector = dm_sector + iv_offset
    return cc_sector >> (per_unit.bit_length() - 1) if iv_large_sectors else cc_sector


def _blockmodes_iv(new_cipher, key: bytes, ivmode: str, ivopt: str, iv_sector: int) -> bytes:
    """The 16-byte IV of dm-crypt's ``crypt_iv_{plain,plain64,plain64be,essiv}_gen()``.

    ``plain64be`` writes ``cpu_to_be64(sector)`` at ``iv + iv_size - 8``.  For XTS the IV is
    the tweak input key2 then encrypts; for CBC it is the CBC IV.
    """
    if iv_sector < 0:
        raise ValueError("IV sector must be non-negative")
    if ivmode == "plain":
        return struct.pack("<I", iv_sector & _BLOCKMODES_MASK32) + bytes(12)
    if ivmode == "plain64":
        return struct.pack("<Q", iv_sector & _BLOCKMODES_MASK64) + bytes(8)
    if ivmode == "plain64be":
        return bytes(8) + struct.pack(">Q", iv_sector & _BLOCKMODES_MASK64)
    return _blockmodes_essiv_iv(new_cipher, key, ivopt, iv_sector & _BLOCKMODES_MASK64)


def _blockmodes_essiv_iv(new_cipher, key: bytes, hash_name: str, sector: int) -> bytes:
    """crypto/essiv.c: ``E_{H(key)}(LE64(sector) || 0^64)`` with the data's block cipher.

    ``essiv_skcipher_setkey()`` hashes the WHOLE volume key (key1||key2 for XTS) and keys the
    inner block cipher with the digest; a digest the cipher cannot take as a key is refused
    (``essiv_supported_algorithms()``), here as the factory's ``ValueError``.
    """
    salt = hashlib.new(hash_name, key).digest()
    return new_cipher(salt).encrypt_block(struct.pack("<Q", sector) + bytes(8))


# --------------------------------------------------------------------------- XTS and CBC


def _blockmodes_xor(left: bytes, right: bytes) -> bytes:
    return (int.from_bytes(left, "little") ^ int.from_bytes(right, "little")).to_bytes(len(left), "little")


def xts_masks(tweak_block: bytes, count: int) -> bytes:
    """``T * alpha^j`` for ``j`` in ``0..count-1``, 16 bytes each (crypto/xts.c ``gf128mul_x_ble``).

    ``tweak_block`` is the encrypted tweak ``E_key2(IV)``; GF(2^128) little-endian, the same
    stream ``aes._aes_xts_masks`` produces.
    """
    t = int.from_bytes(tweak_block, "little")
    masks = []
    for _ in range(count):
        masks.append(t.to_bytes(16, "little"))
        t = ((t << 1) & _BLOCKMODES_MASK128) ^ _BLOCKMODES_XTS_ALPHA_REDUCTION if t >> 127 else t << 1
    return b"".join(masks)


def _blockmodes_xts_halves(key: bytes) -> tuple:
    """crypto/xts.c ``xts_setkey()``: key1 (data) || key2 (tweak), two equal halves.

    ``xts_verify_key()`` only refuses odd lengths (equal halves are refused in FIPS mode
    alone), so equal halves are accepted here.
    """
    if not key or len(key) % 2:
        raise ValueError("XTS key must be a non-empty even length (key1||key2), got %d bytes" % len(key))
    half = len(key) // 2
    return key[:half], key[half:]


def _blockmodes_xts_unit(new_cipher, key: bytes, iv: bytes, unit: bytes, encrypt: bool) -> bytes:
    """One XTS unit: two whole-unit XORs around ONE ``*_blocks`` ECB call under key1."""
    key1, key2 = _blockmodes_xts_halves(key)
    tweak = new_cipher(key2).encrypt_block(iv)
    masks = xts_masks(tweak, len(unit) // _BLOCKMODES_BLOCK_SIZE)
    data_cipher = new_cipher(key1)
    transform = data_cipher.encrypt_blocks if encrypt else data_cipher.decrypt_blocks
    return _blockmodes_xor(transform(_blockmodes_xor(unit, masks)), masks)


def _blockmodes_cbc_decrypt(cipher, iv: bytes, unit: bytes) -> bytes:
    """CBC decryption: one ``decrypt_blocks`` call, then XOR with ``IV || C[0..n-2]``."""
    return _blockmodes_xor(cipher.decrypt_blocks(unit), iv + unit[:-_BLOCKMODES_BLOCK_SIZE])


def _blockmodes_cbc_encrypt(cipher, iv: bytes, unit: bytes) -> bytes:
    """CBC encryption is inherently serial: one ``encrypt_block`` per block."""
    out, previous = [], iv
    for offset in range(0, len(unit), _BLOCKMODES_BLOCK_SIZE):
        previous = cipher.encrypt_block(_blockmodes_xor(unit[offset: offset + 16], previous))
        out.append(previous)
    return b"".join(out)


# --------------------------------------------------------------------------- dm-crypt units


def _blockmodes_checked_unit(data) -> bytes:
    data = bytes(data)
    if not data or len(data) % _BLOCKMODES_BLOCK_SIZE:
        raise ValueError("dm-crypt unit must be a non-empty multiple of 16 bytes, got %d" % len(data))
    return data


def _blockmodes_dm_unit(new_cipher, key, spec: str, iv_sector: int, data, encrypt: bool) -> bytes:
    _, chain, ivmode, ivopt = parse_dm_spec(spec)
    key, data = bytes(key), _blockmodes_checked_unit(data)
    if chain == "xts":
        _blockmodes_xts_halves(key)
        iv = _blockmodes_iv(new_cipher, key, ivmode, ivopt, iv_sector)
        return _blockmodes_xts_unit(new_cipher, key, iv, data, encrypt)
    iv = _blockmodes_iv(new_cipher, key, ivmode, ivopt, iv_sector)
    cipher = new_cipher(key)
    if encrypt:
        return _blockmodes_cbc_encrypt(cipher, iv, data)
    return _blockmodes_cbc_decrypt(cipher, iv, data)


def dm_decrypt_unit(new_cipher, key, spec: str, iv_sector: int, data) -> bytes:
    """Decrypt one dm-crypt encryption unit (``sector_size = len(data)`` bytes).

    ``new_cipher`` is the block-cipher factory (``new(key) -> obj``) for the cipher the spec
    names; ``spec`` as accepted by ``parse_dm_spec``; ``key`` the whole volume key (key1||key2
    for XTS); ``iv_sector`` from ``dm_iv_sector``.  Mirrors ``aes.dm_decrypt_unit`` exactly
    (drivers/md/dm-crypt.c, crypto/xts.c, crypto/essiv.c).
    """
    return _blockmodes_dm_unit(new_cipher, key, spec, iv_sector, data, False)


def dm_encrypt_unit(new_cipher, key, spec: str, iv_sector: int, data) -> bytes:
    """Encrypt one dm-crypt unit; the inverse of ``dm_decrypt_unit`` (same arguments)."""
    return _blockmodes_dm_unit(new_cipher, key, spec, iv_sector, data, True)

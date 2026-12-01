"""Check keys recovered from process memory against a gocryptfs vault.

gocryptfs derives two keys from the master key with HKDF-SHA256 (empty salt):

* the EME filename key (``EME_HKDF_INFO``, AES-256), often present only as its
  240-byte AES key schedule;
* the content key (``CONTENT_HKDF_INFO``): AES-256-GCM (32 bytes, or its 240-byte
  schedule), XChaCha20-Poly1305 (32 bytes) or AES-SIV (64 bytes).

This module proves either one against an on-disk vault, from the stdlib only:

* :func:`eme_encrypt` / :func:`eme_decrypt` -- EME (Halevi-Rogaway, as rfjakob/eme which
  gocryptfs uses) over two 16-byte block callables of one AES key;
* :func:`encode_name` / :func:`decrypt_name` / :func:`check_names` -- gocryptfs file names:
  ``base64url(EME(eme_key, tweak=gocryptfs.diriv, pad16(name)))`` (``Raw64``: unpadded);
* :func:`name_evidence_bits` and ``EME_PROOF_BITS`` -- how much a decrypted name proves;
* :func:`aes_key_from_schedule` -- the AES-256 key behind a 32-byte key or a 240-byte
  encryption / equivalent-inverse schedule, natural or word-swapped (never a guess);
* :func:`read_vault_dir`, :func:`read_dir_names`, :func:`cipher_of_flags`,
  :func:`nonce_len_of`, :func:`content_block0`, :func:`prove_content_key` -- vault reading
  and the block-0 AEAD open a vol3 plugin needs.

What "proven" means for an EME key. EME is a wide-block cipher without a tag, so a wrong
key decrypts every name to 16-byte-block noise. A name is ACCEPTED when its plaintext has a
valid PKCS#7 pad to 16, is UTF-8, has no NUL and no ``/`` and is not ``.`` or ``..``. The
evidence of one accepted name is counted in bits (:func:`name_evidence_bits`): a pad of
value ``p`` is ``8 * p`` bits (a random last block ends in ``p`` copies of ``p`` with
probability ``256 ** -p``) and each printable-ASCII plaintext byte other than ``/`` adds
``log2(256 / 94)`` (~1.44) bits. A key is ``proven`` when every checked name is accepted AND
the bits add up to ``EME_PROOF_BITS``; ``rejected`` when any name fails (the right key never
fails on a genuine vault); ``undecided`` otherwise (no names, or too little evidence). The
bits are an honest lower bound for random (wrong-key) output, not a tag: a vault crafted to
decrypt under two keys could pass both.

Self-contained (see ``__init__``): standard library only, Python 3.8, paste-safe, no sibling
import. Functions that need AES take the ``aes`` primitive module or block callables.
"""
import base64
import json
import math
import os
import struct

#: HKDF info strings, verbatim from gocryptfs internal/cryptocore/hkdf.go.
EME_HKDF_INFO = b"EME filename encryption"
CONTENT_HKDF_INFO = {
    "aes-gcm": b"AES-GCM file content encryption",
    "aes-siv": b"AES-SIV file content encryption",
    "xchacha": b"XChaCha20-Poly1305 file content encryption",
}
#: Evidence (bits) all names of a vault must reach for an EME key to be ``proven``.
EME_PROOF_BITS = 40
#: rfjakob/eme accepts 1..128 blocks of 16 bytes.
EME_BLOCK = 16
EME_MAX_BLOCKS = 128
AES256_KEY_LEN = 32
AES256_SCHEDULE_LEN = 240
#: log2(256 / 94): one byte that is printable ASCII other than '/' (94 of 256 values).
PRINTABLE_BYTE_BITS = math.log2(256 / 94)

CONF_NAME = "gocryptfs.conf"
DIRIV_NAME = "gocryptfs.diriv"
DIRIV_LEN = 16
LONGNAME_PREFIX = "gocryptfs.longname."
FILE_HEADER_VERSION = 2
FILE_ID_LEN = 16
FILE_HEADER_LEN = 2 + FILE_ID_LEN
TAG_LEN = 16
BLOCK_PLAINTEXT_MAX = 4096
MIN_NONCE_LEN = 12
MAX_NONCE_LEN = 24
_AES256_ROUNDS = 14
_AES_MASK32 = 0xFFFFFFFF


# --------------------------------------------------------------------------- EME


def _xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def _mult_by_two(block):
    """rfjakob/eme ``multByTwo``: doubling in GF(2^128), little-endian bytes."""
    out = bytearray(16)
    out[0] = (2 * block[0]) & 0xFF
    if block[15] >= 128:
        out[0] ^= 135
    for j in range(1, 16):
        out[j] = (2 * block[j]) & 0xFF
        if block[j - 1] >= 128:
            out[j] += 1
    return bytes(out)


def _eme_blocks(tweak, data):
    tweak, data = bytes(tweak), bytes(data)
    if len(tweak) != EME_BLOCK:
        raise ValueError("EME tweak must be 16 bytes, got %d" % len(tweak))
    if not data or len(data) % EME_BLOCK or len(data) // EME_BLOCK > EME_MAX_BLOCKS:
        raise ValueError("EME data must be 1..128 whole 16-byte blocks, got %d bytes" % len(data))
    return tweak, [data[i:i + EME_BLOCK] for i in range(0, len(data), EME_BLOCK)]


def _eme_masks(enc_block, count):
    """L_1..L_m: L = E(0), doubled once per block (tabulateL always ENCRYPTS)."""
    masks, value = [], enc_block(bytes(EME_BLOCK))
    for _ in range(count):
        value = _mult_by_two(value)
        masks.append(value)
    return masks


def _eme_transform(block_fn, enc_block, tweak, data):
    """EME with ``block_fn`` (encrypt for encryption, decrypt for decryption)."""
    tweak, blocks = _eme_blocks(tweak, data)
    masks = _eme_masks(enc_block, len(blocks))
    ppp = [block_fn(_xor(blk, mask)) for blk, mask in zip(blocks, masks)]
    mp = tweak
    for blk in ppp:
        mp = _xor(mp, blk)
    mc = block_fn(mp)
    m, ccc = _xor(mp, mc), [b""] * len(ppp)
    first = _xor(mc, tweak)
    for j in range(1, len(ppp)):
        m = _mult_by_two(m)
        ccc[j] = _xor(ppp[j], m)
        first = _xor(first, ccc[j])
    ccc[0] = first
    return b"".join(_xor(block_fn(blk), mask) for blk, mask in zip(ccc, masks))


def eme_encrypt(enc_block, dec_block, tweak, data):
    """EME encryption of 1..128 blocks; ``dec_block`` is unused (kept for symmetry)."""
    return _eme_transform(enc_block, enc_block, tweak, data)


def eme_decrypt(enc_block, dec_block, tweak, data):
    """EME decryption of 1..128 blocks under the AES key behind both block callables."""
    return _eme_transform(dec_block, enc_block, tweak, data)


def aes_block_pair(aes, key, pure=False):
    """``(encrypt_block, decrypt_block)`` of one AES ``key`` from the ``aes`` primitive.

    ``pure=True`` uses the primitive's pure-Python cipher (one key setup); otherwise its
    public ``encrypt_block`` / ``decrypt_block`` (which use ``cryptography`` when present).
    """
    pure_cls = getattr(aes, "_AesPureCipher", None)
    if pure and pure_cls is not None:
        cipher = pure_cls(bytes(key))
        return cipher.encrypt, cipher.decrypt
    key = bytes(key)
    return (lambda block: aes.encrypt_block(key, block)), (lambda block: aes.decrypt_block(key, block))


# --------------------------------------------------------------------------- names


def pad16(data):
    """PKCS#7 pad to 16 bytes (a whole pad block when ``data`` is already aligned)."""
    data = bytes(data)
    count = EME_BLOCK - len(data) % EME_BLOCK
    return data + bytes((count,)) * count


def unpad16(data):
    """``(plaintext, pad value)``, or None when the PKCS#7 pad is invalid."""
    data = bytes(data)
    if not data or len(data) % EME_BLOCK:
        return None
    count = data[-1]
    if not 1 <= count <= EME_BLOCK or data[-count:] != bytes((count,)) * count:
        return None
    return data[:-count], count


def is_valid_plain_name(name):
    """A plaintext name gocryptfs could have stored: UTF-8, no NUL, no '/', not '.'/'..'."""
    try:
        text = bytes(name).decode("utf-8")
    except UnicodeDecodeError:
        return False
    return bool(text) and "\x00" not in text and "/" not in text and text not in (".", "..")


def name_evidence_bits(padded):
    """Bits of evidence in one decrypted, still padded name (0.0 when the pad is invalid)."""
    unpadded = unpad16(padded)
    if unpadded is None:
        return 0.0
    plain, count = unpadded
    printable = sum(1 for byte in plain if 0x20 <= byte <= 0x7E and byte != 0x2F)
    return 8.0 * count + printable * PRINTABLE_BYTE_BITS


def b64_decode_name(encrypted, raw64=True):
    """The EME ciphertext of an encrypted name, or None when it is no canonical name."""
    text = str(encrypted)
    padded = text + "=" * (-len(text) % 4) if raw64 else text
    try:
        data = base64.urlsafe_b64decode(padded.encode("ascii"))
    except (ValueError, UnicodeEncodeError):
        return None
    if b64_encode_name(data, raw64) != text:
        return None
    return data


def b64_encode_name(data, raw64=True):
    """base64url text of ``data``; ``raw64`` drops the ``=`` padding (gocryptfs Raw64)."""
    text = base64.urlsafe_b64encode(bytes(data)).decode("ascii")
    return text.rstrip("=") if raw64 else text


def is_eme_ciphertext(data):
    """Whether decoded name bytes have an EME shape (1..128 whole blocks)."""
    return data is not None and 0 < len(data) <= EME_MAX_BLOCKS * EME_BLOCK and not len(data) % EME_BLOCK


def encode_name(enc_block, dec_block, diriv, name, raw64=True):
    """The on-disk gocryptfs name of plaintext ``name`` (str or bytes) in a dir with ``diriv``."""
    plain = name.encode("utf-8") if isinstance(name, str) else bytes(name)
    return b64_encode_name(eme_encrypt(enc_block, dec_block, diriv, pad16(plain)), raw64)


def decrypt_name(enc_block, dec_block, diriv, encrypted, raw64=True):
    """``(plaintext bytes or None, evidence bits)`` of one encrypted name."""
    data = b64_decode_name(encrypted, raw64)
    if not is_eme_ciphertext(data):
        return None, 0.0
    padded = eme_decrypt(enc_block, dec_block, diriv, data)
    unpadded = unpad16(padded)
    if unpadded is None or not is_valid_plain_name(unpadded[0]):
        return None, 0.0
    return unpadded[0], name_evidence_bits(padded)


def check_names(enc_block, dec_block, diriv, names, raw64=True, threshold=EME_PROOF_BITS):
    """Judge an EME key on a directory's encrypted names (see the module doc).

    Returns ``{"status": proven|rejected|undecided, "bits", "checked", "names", "failed"}``:
    ``names`` the decrypted plaintexts, ``failed`` the first encrypted name that did not
    decrypt to a valid name (``rejected``), else None.
    """
    result = {"status": "undecided", "bits": 0.0, "checked": 0, "names": [], "failed": None}
    for encrypted in names:
        plain, bits = decrypt_name(enc_block, dec_block, diriv, encrypted, raw64)
        result["checked"] += 1
        if plain is None:
            result.update(status="rejected", failed=encrypted)
            return result
        result["bits"] += bits
        result["names"].append(plain.decode("utf-8"))
    if result["checked"] and result["bits"] >= threshold:
        result["status"] = "proven"
    return result


# --------------------------------------------------------------------------- AES-256 schedules


def _xtime(value):
    return ((value << 1) ^ 0x11B) if value & 0x80 else value << 1


def _mix_word(word):
    """FIPS-197 MixColumns of one big-endian column word."""
    a = [(word >> shift) & 0xFF for shift in (24, 16, 8, 0)]
    out = []
    for i in range(4):
        b0, b1, b2, b3 = a[i], a[(i + 1) % 4], a[(i + 2) % 4], a[(i + 3) % 4]
        out.append(_xtime(b0) ^ _xtime(b1) ^ b1 ^ b2 ^ b3)
    return (out[0] << 24) | (out[1] << 16) | (out[2] << 8) | out[3]


def _rcon(index):
    value = 1
    for _ in range(index - 1):
        value = _xtime(value)
    return value


def _aes256_temp(aes, i, previous):
    """The FIPS-197 KeyExpansion ``temp`` for word ``i`` (Nk = 8) from word ``i - 1``."""
    if i % 8 == 0:
        rotated = ((previous << 8) | (previous >> 24)) & _AES_MASK32
        return aes._aes_sub_word(rotated) ^ (_rcon(i // 8) << 24)
    if i % 8 == 4:
        return aes._aes_sub_word(previous)
    return previous


def aes256_key_from_last_round_keys(aes, words):
    """Words 0..7 (the key) from enc words 52..59, running KeyExpansion backwards."""
    w = [0] * 52 + list(words)
    for i in range(59, 7, -1):
        w[i - 8] = w[i] ^ _aes256_temp(aes, i, w[i - 1])
    return struct.pack(">8I", *w[:8])


def _key_from_dec_schedule(aes, blob):
    """Key behind a natural-order equivalent-inverse (``key_dec``) schedule, else None."""
    dec = struct.unpack(">60I", blob)
    enc_last = list(dec[4:8])  # dec rk1 = InvMixColumns(enc rk13)
    tail = [_mix_word(word) for word in enc_last] + list(dec[0:4])  # dec rk0 = enc rk14
    key = aes256_key_from_last_round_keys(aes, tail)
    return key if aes.kernel_key_dec(key, "little") == blob else None


def aes_key_from_schedule(aes, blob):
    """``(key, encoding)`` for a 32-byte AES-256 key or a 240-byte schedule, else None.

    Encodings: ``key``; ``enc-natural`` / ``enc-swapped`` (the encryption schedule as
    ``aes.expand_key`` lays it out, or each 4-byte word byte-reversed as Go's generic code
    and the kernel's little-endian u32 store it); ``dec-natural`` / ``dec-swapped`` (the
    equivalent-inverse schedule as ``aes.kernel_key_dec``). A dec schedule is inverted
    (last two round keys, KeyExpansion backwards); every result is re-expanded and must
    reproduce the whole blob, so an inconsistent blob is None, never a guess.
    """
    blob = bytes(blob)
    if len(blob) == AES256_KEY_LEN:
        return blob, "key"
    if len(blob) != AES256_SCHEDULE_LEN:
        return None
    for order, data in (("natural", blob), ("swapped", aes.swap_words(blob))):
        if aes.expand_key(data[:AES256_KEY_LEN]) == data:
            return data[:AES256_KEY_LEN], "enc-" + order
        key = _key_from_dec_schedule(aes, data)
        if key is not None:
            return key, "dec-" + order
    return None


# --------------------------------------------------------------------------- vault reading


def _read_bytes(path, limit=None):
    with open(path, "rb") as handle:
        return handle.read() if limit is None else handle.read(limit)


def read_conf_flags(cipher_dir):
    """gocryptfs.conf FeatureFlags (a list of str), or None without a readable conf."""
    path = os.path.join(cipher_dir, CONF_NAME)
    try:
        flags = json.loads(_read_bytes(path).decode("utf-8")).get("FeatureFlags")
    except (OSError, ValueError, AttributeError):
        return None
    if not isinstance(flags, list) or not all(isinstance(f, str) for f in flags):
        return None
    return flags


def read_diriv(directory):
    """The 16-byte gocryptfs.diriv of ``directory``, or None."""
    path = os.path.join(directory, DIRIV_NAME)
    try:
        data = _read_bytes(path, DIRIV_LEN + 1)
    except OSError:
        return None
    return data if len(data) == DIRIV_LEN else None


def is_encrypted_name(name, raw64=True):
    """An entry that is an EME-encrypted short name (not conf/diriv/longname)."""
    if name in (CONF_NAME, DIRIV_NAME) or name.startswith(LONGNAME_PREFIX):
        return False
    return is_eme_ciphertext(b64_decode_name(name, raw64))


def read_dir_names(directory, max_names=8, raw64=True):
    """``(diriv or None, sorted encrypted names, at most max_names)`` of one directory."""
    try:
        entries = sorted(os.listdir(directory))
    except OSError:
        return None, []
    names = [name for name in entries if is_encrypted_name(name, raw64)]
    return read_diriv(directory), names[:max(0, int(max_names))]


def _is_content_file(path):
    name = os.path.basename(path)
    if name in (CONF_NAME, DIRIV_NAME) or os.path.islink(path) or not os.path.isfile(path):
        return False
    if name.startswith(LONGNAME_PREFIX) and name.endswith(".name"):
        return False
    if os.path.getsize(path) < FILE_HEADER_LEN + MIN_NONCE_LEN + TAG_LEN:
        return False
    return _read_bytes(path, 2) == struct.pack(">H", FILE_HEADER_VERSION)


def _block0_has_data(path):
    with open(path, "rb") as handle:
        handle.seek(FILE_HEADER_LEN)
        return bool(handle.read(MAX_NONCE_LEN + BLOCK_PLAINTEXT_MAX + TAG_LEN).strip(b"\x00"))


def find_content_file(cipher_dir):
    """The smallest v2 content file under ``cipher_dir`` whose block 0 is not a hole, or None."""
    candidates = []
    for root, dirs, files in os.walk(cipher_dir):
        dirs.sort()
        for name in sorted(files):
            path = os.path.join(root, name)
            if _is_content_file(path):
                candidates.append((os.path.getsize(path), path))
    for _, path in sorted(candidates):
        if _block0_has_data(path):
            return path
    return None


def read_vault_dir(cipher_dir, max_names=8):
    """What the derived-key checks need from a vault's cipher directory.

    ``{"flags", "raw64", "diriv", "names", "content_file"}``: conf FeatureFlags (or None),
    whether names are unpadded base64, the root diriv (or None), the root directory's
    encrypted names (sorted, capped) and the smallest usable content file (or None).
    """
    flags = read_conf_flags(cipher_dir)
    raw64 = True if flags is None else "Raw64" in flags
    diriv, names = read_dir_names(cipher_dir, max_names, raw64)
    return {"flags": flags, "raw64": raw64, "diriv": diriv, "names": names,
            "content_file": find_content_file(cipher_dir)}


# --------------------------------------------------------------------------- content block 0


def cipher_of_flags(flags):
    """The content cipher (aes-gcm | xchacha | aes-siv) gocryptfs uses for these flags."""
    flags = flags or ()
    if "XChaCha20Poly1305" in flags:
        return "xchacha"
    if "AESSIV" in flags:
        return "aes-siv"
    return "aes-gcm"


def nonce_len_of(cipher, flags):
    """Per-block nonce length: 24 (xchacha), 16 (aes-siv, GCMIV128) or 12 (legacy GCM)."""
    if cipher == "xchacha":
        return 24
    if cipher == "aes-siv" or "GCMIV128" in (flags or ()):
        return 16
    return 12


def content_block0(file_bytes, nonce_len):
    """``(file_id, nonce, sealed, aad)`` of block 0; ``aad = BE64(0) || file_id``.

    Raises ValueError for a file that is not gocryptfs v2 or holds no sealed plaintext.
    """
    data = bytes(file_bytes)
    if len(data) < FILE_HEADER_LEN + nonce_len + TAG_LEN + 1:
        raise ValueError("%d bytes is too short for a gocryptfs content file" % len(data))
    if data[:2] != struct.pack(">H", FILE_HEADER_VERSION):
        raise ValueError("not a gocryptfs v2 content file")
    file_id = data[2:FILE_HEADER_LEN]
    block = data[FILE_HEADER_LEN:FILE_HEADER_LEN + nonce_len + BLOCK_PLAINTEXT_MAX + TAG_LEN]
    return file_id, block[:nonce_len], block[nonce_len:], struct.pack(">Q", 0) + file_id


def prove_content_key(decrypt, block0, key):
    """Return the plaintext of block 0 if ``key`` authenticates it, or ``None``.

    ``decrypt(key, nonce, ciphertext, tag, aad)`` returns the plaintext or None on a bad
    tag (``aes.gcm_decrypt``, ``chacha.xchacha20_poly1305_decrypt``); ``block0`` is
    :func:`content_block0`'s tuple. Tag-last AEADs only (not AES-SIV).
    """
    _, nonce, sealed, aad = block0
    return decrypt(bytes(key), nonce, sealed[:-TAG_LEN], sealed[-TAG_LEN:], aad)

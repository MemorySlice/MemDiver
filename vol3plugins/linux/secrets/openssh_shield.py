"""OpenSSH shielded private keys (OpenSSH >= 8.1): find ``struct sshkey``, unshield, prove.

OpenSSH keeps every private key it holds for long (sshd host keys, ``ssh-agent`` identities)
*shielded* (``sshkey.c``: ``sshkey_shield_private``): a random 16 KiB pre-key is hashed with
SHA-512, the first 32 bytes are an AES-256-CTR key and the next 16 its IV, and the key's
private serialisation (``sshkey_private_serialize_opt``, padded 1, 2, 3, ... to 16 bytes) is
encrypted with them. ``struct sshkey`` then ends with four members (``sshkey.h``)::

    u_char *shielded_private;   size_t shielded_len;
    u_char *shield_prekey;      size_t shield_prekey_len;     /* always 16384 */

Both buffers live in the same process, so the shield protects against a partial read (a
Spectre / Rowhammer leak of a few bytes), not against a memory image: whoever holds the image
holds the pre-key. This module finds those four members, unshields the blob and PROVES the
result is a genuine key pair, from the image alone:

* the plaintext parses as exactly one OpenSSH private serialisation followed by the
  deterministic padding ``01 02 03 ...`` (shorter than one AES block), and
* the private part re-derives the public part: Ed25519 the public key from the 32-byte seed
  (and the stored secret key ends with that public key), ECDSA ``d * G == Q`` with ``Q`` on
  the named curve, RSA ``n == p * q``, ``e * d == 1 mod lcm(p-1, q-1)`` and
  ``iqmp * q == 1 mod p``.

Key types whose private part this module does not verify (DSA, XMSS, ``-cert-v01`` certificate
keys, FIDO ``sk-`` keys whose private key never leaves the authenticator) parse into a named
``unverified`` result; they are never ``proven``. Results carry the public-key blob and its
``SHA256:`` fingerprint (as ``ssh-keygen -l`` prints it); the private serialisation is
returned only for an explicitly requested export (:func:`openssh_private_key_file`).

Self-contained (see this package's ``__init__``): stdlib only, no sibling imports. The caller
passes the ``aes`` module (``ctr_crypt``), the ``ed25519`` module (``public_key``) and the
``nist_ec`` module (``public_point`` / ``is_on_curve``), as ``keyscan.scan`` takes its modules.
"""

import base64
import hashlib
import struct

PREKEY_LEN = 16384  # sshkey.c: SSHKEY_SHIELD_PREKEY_LEN
BLOCK = 16  # aes256-ctr block size: the shielded blob is a multiple of it
MAX_SHIELDED_LEN = 1 << 16  # an RSA-16384 key serialises to ~7 KiB
MEMBERS_LEN = 32  # the four trailing members of struct sshkey on a 64-bit process
USER_VA_LIMIT = 1 << 57  # x86_64 5-level paging user space ends below 2^56
PROVEN = "proven"
UNVERIFIED = "unverified"
REJECTED = "rejected"
STRUCT_PK = "struct-pk"  # the struct's own ed25519_pk member holds the derived public key

ED25519 = "ssh-ed25519"
RSA = "ssh-rsa"
ECDSA = ("ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521")
DSA = "ssh-dss"
SK_ED25519 = "sk-ssh-ed25519@openssh.com"
SK_ECDSA = "sk-ecdsa-sha2-nistp256@openssh.com"
XMSS = "ssh-xmss@openssh.com"
CERT_SUFFIX = "-cert-v01@openssh.com"
PLAIN_TYPES = (ED25519, RSA) + ECDSA + (DSA, SK_ED25519, SK_ECDSA, XMSS)
KEY_TYPES = PLAIN_TYPES + tuple(name[:-len("@openssh.com")] + CERT_SUFFIX if name.endswith(
    "@openssh.com") else name + CERT_SUFFIX for name in PLAIN_TYPES)
UNVERIFIED_REASONS = {
    DSA: "DSA private key: not verified (deprecated key type)",
    XMSS: "XMSS private key: not verified",
    SK_ED25519: "FIDO security key: only a key handle is in memory, the private key stays "
                "in the authenticator",
    SK_ECDSA: "FIDO security key: only a key handle is in memory, the private key stays "
              "in the authenticator",
}
CERT_REASON = "certificate key: the certified private key is not verified"

_SHIELD_MAX_STRING = 1 << 14
_SHIELD_PEM_BEGIN = "-----BEGIN OPENSSH PRIVATE KEY-----"
_SHIELD_PEM_END = "-----END OPENSSH PRIVATE KEY-----"
_SHIELD_AUTH_MAGIC = b"openssh-key-v1\x00"
_SHIELD_LINE = 70  # sshkey.c wraps the base64 body at 70 columns
_SHIELD_FILE_BLOCK = 8  # cipher "none" block size: the private section pads to it


def backend() -> str:
    """Always ``"pure-python"``: the speed lives in the ``aes`` module the caller passes in."""
    return "pure-python"


# --------------------------------------------------------------------------- finding the struct


def _shield_plausible(shielded: int, length: int, prekey: int) -> bool:
    """Pointer and length members a live ``struct sshkey`` can hold (malloc'd, 16-aligned)."""
    return (0 < shielded < USER_VA_LIMIT and 0 < prekey < USER_VA_LIMIT
            and not (shielded | prekey) & 15
            and BLOCK <= length <= MAX_SHIELDED_LEN and not length % BLOCK)


def candidates(data, base: int = 0) -> list:
    """The shield members of every plausible ``struct sshkey`` in ``data`` (64-bit LE).

    ``base`` is the virtual address of ``data[0]``. Each candidate is a dict: ``va`` (address
    of ``shielded_private``, the first of the four members), ``offset`` (the same in ``data``),
    ``shielded_va``, ``shielded_len`` and ``prekey_va``. A candidate is only a place to look:
    :func:`prove` decides whether it holds a key.
    """
    data = bytes(data)
    needle = struct.pack("<Q", PREKEY_LEN)
    found = []
    at = data.find(needle, 24)
    while at != -1:
        if not (base + at) % 8:
            shielded, length, prekey = struct.unpack_from("<QQQ", data, at - 24)
            if _shield_plausible(shielded, length, prekey):
                found.append({"va": base + at - 24, "offset": at - 24, "shielded_va": shielded,
                              "shielded_len": length, "prekey_va": prekey})
        at = data.find(needle, at + 1)
    return found


# --------------------------------------------------------------------------- unshielding


def key_and_iv(prekey: bytes) -> tuple:
    """``(aes256 key, ctr iv)``: SHA-512 of the 16 KiB pre-key, bytes 0-31 and 32-47."""
    digest = hashlib.sha512(bytes(prekey)).digest()
    return digest[:32], digest[32:48]


def unshield(aes, prekey: bytes, shielded: bytes) -> bytes:
    """The plaintext of a shielded blob (any prefix of it: CTR decrypts block by block)."""
    if len(prekey) != PREKEY_LEN:
        raise ValueError("the shield pre-key is %d bytes, not %d" % (len(prekey), PREKEY_LEN))
    key, iv = key_and_iv(prekey)
    return aes.ctr_crypt(key, iv, bytes(shielded))


def leads_with_key_type(first_block: bytes) -> bool:
    """Does a decrypted first block start like a private serialisation (a known type name)?

    The cheap test before a full decrypt: a wrong pre-key passes it with probability ~2^-90.
    """
    if len(first_block) < BLOCK:
        return False
    length = struct.unpack_from(">I", first_block)[0]
    head = bytes(first_block[4:4 + min(length, BLOCK - 4)])
    return any(len(name) == length and name.encode("ascii").startswith(head) for name in KEY_TYPES)


# --------------------------------------------------------------------------- SSH wire format


def _shield_string(buf: bytes, at: int, limit: int = _SHIELD_MAX_STRING) -> tuple:
    if at + 4 > len(buf):
        raise ValueError("truncated string length")
    size = struct.unpack_from(">I", buf, at)[0]
    if size > limit or at + 4 + size > len(buf):
        raise ValueError("string length %d out of bounds" % size)
    return bytes(buf[at + 4:at + 4 + size]), at + 4 + size


def _shield_mpint(buf: bytes, at: int) -> tuple:
    raw, at = _shield_string(buf, at)
    if raw and raw[0] & 0x80:
        raise ValueError("negative mpint")
    return int.from_bytes(raw, "big"), at


def _shield_u8(buf: bytes, at: int) -> tuple:
    if at >= len(buf):
        raise ValueError("truncated byte")
    return buf[at], at + 1


def sshstr(value: bytes) -> bytes:
    """An SSH ``string``: big-endian 32-bit length, then the bytes."""
    return struct.pack(">I", len(value)) + bytes(value)


def mpint(value: int) -> bytes:
    """An SSH ``mpint`` of a non-negative integer (a leading zero byte when the top bit is set)."""
    return sshstr(value.to_bytes((value.bit_length() + 8) // 8, "big") if value else b"")


def fingerprint(public_blob: bytes) -> str:
    """``SHA256:<base64, no padding>`` of a public-key blob, as ``ssh-keygen -l`` prints it."""
    digest = hashlib.sha256(bytes(public_blob)).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


def public_key_line(public_blob: bytes, comment: str = "") -> str:
    """The ``authorized_keys`` / ``.pub`` line of a public-key blob."""
    name, _at = _shield_string(public_blob, 0, 64)
    line = "%s %s" % (name.decode("ascii"), base64.b64encode(bytes(public_blob)).decode("ascii"))
    return line + (" " + comment if comment else "")


def _shield_padding_ok(rest: bytes) -> bool:
    """``01 02 03 ...``, shorter than one AES block (sshkey_shield_private's pad)."""
    return len(rest) < BLOCK and all(byte == index + 1 for index, byte in enumerate(rest))


# --------------------------------------------------------------------------- per key type


def _shield_ed25519(buf: bytes, at: int, ed25519) -> tuple:
    public, at = _shield_string(buf, at, 64)
    secret, at = _shield_string(buf, at, 128)
    sized = len(public) == 32 and len(secret) == 64
    checks = [("lengths", sized), ("sk-tail=pk", sized and secret[32:] == public),
              ("seed->pk", sized and ed25519.public_key(secret[:32]) == public)]
    return checks, sshstr(ED25519.encode()) + sshstr(public), "256", public, at


def _shield_ecdsa(name: str, buf: bytes, at: int, nist_ec) -> tuple:
    curve_raw, at = _shield_string(buf, at, 64)
    point, at = _shield_string(buf, at, 256)
    secret, at = _shield_mpint(buf, at)
    curve = curve_raw.decode("ascii", "replace")
    named = name == "ecdsa-sha2-" + curve and curve in nist_ec.CURVES
    on_curve = named and nist_ec.is_on_curve(curve, point)
    try:
        derived = named and nist_ec.public_point(curve, secret) == point
        in_range = named
    except ValueError:  # d outside [1, n-1]
        derived = in_range = False
    checks = [("curve", named), ("Q-on-curve", bool(on_curve)), ("d-range", bool(in_range)),
              ("dG=Q", bool(derived))]
    blob = sshstr(name.encode()) + sshstr(curve_raw) + sshstr(point)
    return checks, blob, curve, None, at


def _shield_rsa(buf: bytes, at: int) -> tuple:
    values = []
    for _ in range(6):
        value, at = _shield_mpint(buf, at)
        values.append(value)
    n, e, d, iqmp, p, q = values
    sane = p > 1 and q > 1 and n > 1
    lam = (p - 1) * (q - 1) // _shield_gcd(p - 1, q - 1) if sane else 0
    checks = [("n=pq", sane and n == p * q), ("ed=1-mod-lambda", sane and (e * d) % lam == 1),
              ("iqmp", sane and (iqmp * q) % p == 1)]
    return checks, sshstr(RSA.encode()) + mpint(e) + mpint(n), str(n.bit_length()), None, at


def _shield_gcd(a: int, b: int) -> int:
    while b:
        a, b = b, a % b
    return a


def _shield_unverified(name: str, buf: bytes, at: int) -> tuple:
    """Parse a type this module does not verify: ``(public blob, size, end)``; ``end`` is
    None when the private fields after the public part are left unparsed (certificates, XMSS)."""
    if name.endswith(CERT_SUFFIX):
        cert, at = _shield_string(buf, at, _SHIELD_MAX_STRING)
        return cert, "-", None
    if name == XMSS:
        parameter, at = _shield_string(buf, at, 64)
        public, at = _shield_string(buf, at, 256)
        return sshstr(name.encode()) + sshstr(parameter) + sshstr(public), "-", None
    if name == DSA:
        p, at = _shield_mpint(buf, at)
        fields = [p]
        for _ in range(4):
            value, at = _shield_mpint(buf, at)
            fields.append(value)
        blob = sshstr(name.encode()) + b"".join(mpint(v) for v in fields[:4])
        return blob, str(p.bit_length()), at
    if name in (SK_ED25519, SK_ECDSA):
        public = []
        if name == SK_ECDSA:
            curve, at = _shield_string(buf, at, 64)
            public.append(curve)
        point, at = _shield_string(buf, at, 256)
        application, at = _shield_string(buf, at, 1024)
        _flags, at = _shield_u8(buf, at)
        _handle, at = _shield_string(buf, at)
        _reserved, at = _shield_string(buf, at)
        blob = sshstr(name.encode()) + b"".join(sshstr(v) for v in public + [point, application])
        return blob, "256", at
    raise ValueError("%s is not parsed" % name)


def _shield_parse(name: str, buf: bytes, at: int, ed25519, nist_ec) -> tuple:
    """``(checks, public blob, size, raw public, end, unverified reason)`` of one key type."""
    if name == ED25519:
        return _shield_ed25519(buf, at, ed25519) + ("",)
    if name in ECDSA:
        return _shield_ecdsa(name, buf, at, nist_ec) + ("",)
    if name == RSA:
        return _shield_rsa(buf, at) + ("",)
    blob, size, end = _shield_unverified(name, buf, at)
    reason = CERT_REASON if name.endswith(CERT_SUFFIX) else UNVERIFIED_REASONS[name]
    return [], blob, size, None, end, reason


# --------------------------------------------------------------------------- the proof


def prove(plaintext: bytes, ed25519=None, nist_ec=None) -> dict:
    """Parse an unshielded plaintext and prove the key pair it holds.

    Returns a dict: ``type``, ``size`` (bits, or the curve name), ``verdict``
    (``proven`` / ``rejected`` / ``unverified``), ``checks`` (``[(name, passed)]``),
    ``public_blob``, ``fingerprint``, ``raw_public`` (the 32-byte Ed25519 key, for the
    struct cross-check; else None), ``private`` (the serialisation without padding: for an
    explicit export only) and ``detail``. Raises ``ValueError`` when the plaintext is not an
    OpenSSH private serialisation at all (a wrong pre-key, or not a shielded key).
    """
    buf = bytes(plaintext)
    raw_name, at = _shield_string(buf, 0, 64)
    name = raw_name.decode("ascii", "replace")
    if name not in KEY_TYPES:
        raise ValueError("not an OpenSSH key type")
    checks, blob, size, raw_public, end, reason = _shield_parse(name, buf, at, ed25519, nist_ec)
    if end is not None:
        padded = _shield_padding_ok(buf[end:])
        if not padded and reason:
            raise ValueError("no deterministic padding after the %s key" % name)
        checks = checks + [("padding", padded)]
    if reason:
        verdict, detail = UNVERIFIED, reason
    else:
        verdict = PROVEN if all(ok for _name, ok in checks) else REJECTED
        detail = ("the private part re-derives the public key" if verdict == PROVEN
                  else "decrypted %s key whose check(s) %s failed" % (
                      name, ", ".join(n for n, ok in checks if not ok)))
    return {"type": name, "size": size, "verdict": verdict, "checks": checks,
            "public_blob": blob, "fingerprint": fingerprint(blob), "raw_public": raw_public,
            "private": buf[:end] if verdict == PROVEN else b"", "detail": detail}


def checks_text(checks) -> str:
    """``name,name,!failed`` -- the passed checks, failed ones marked with ``!``."""
    return ",".join(name if ok else "!" + name for name, ok in checks)


def struct_public_offsets() -> tuple:
    """Byte distances from ``ed25519_pk`` forward to ``shielded_private`` in the OpenSSH
    ``struct sshkey`` layouts on 64-bit: 56 (8.1, before the FIDO members) and 88 (8.2+)."""
    return (88, 56)


def struct_public_matches(read, shield_va: int, raw_public: bytes):
    """Does the struct's own ``ed25519_pk`` member point at ``raw_public``?

    ``read(va, length)`` returns bytes or None. ``True`` when the pointer member of one of
    the known layouts holds that public key, ``False`` when it points at a different 32-byte
    value, ``None`` when no layout's member is a readable pointer (not available).
    """
    seen = False
    for distance in struct_public_offsets():
        field = read(shield_va - distance, 8)
        if not field or len(field) != 8:
            continue
        pointer = struct.unpack("<Q", field)[0]
        if not 0 < pointer < USER_VA_LIMIT:
            continue
        target = read(pointer, 32)
        if not target or len(target) != 32:
            continue
        if bytes(target) == bytes(raw_public):
            return True
        seen = True
    return False if seen else None


def examine(read, candidate: dict, aes, ed25519, nist_ec):
    """The key a :func:`candidates` entry holds, proven against memory, or None (not a key).

    ``read(va, length)`` returns bytes or None (unreadable). ``None`` when the pre-key or the
    blob cannot be read or the plaintext is not a private serialisation. Otherwise the
    :func:`prove` dict plus ``va``; for Ed25519 the struct's own ``ed25519_pk`` member is
    checked too (``struct-pk``): a different public key there turns ``proven`` into
    ``rejected``.
    """
    prekey = read(candidate["prekey_va"], PREKEY_LEN)
    blob = read(candidate["shielded_va"], candidate["shielded_len"])
    if not prekey or not blob or len(prekey) != PREKEY_LEN:
        return None
    try:
        key = prove(unshield(aes, prekey, blob), ed25519=ed25519, nist_ec=nist_ec)
    except ValueError:
        return None
    if key["raw_public"] is not None:
        matched = struct_public_matches(read, candidate["va"], key["raw_public"])
        if matched is not None:
            key["checks"].append((STRUCT_PK, matched))
        if matched is False and key["verdict"] == PROVEN:
            key["verdict"], key["private"] = REJECTED, b""
            key["detail"] = "the struct's ed25519_pk member holds a different public key"
    key["va"] = candidate["va"]
    return key


# --------------------------------------------------------------------------- export


def openssh_private_key_file(private: bytes, public_blob: bytes, comment: str = "") -> str:
    """An unencrypted ``openssh-key-v1`` private key file (what ``ssh-keygen`` writes).

    ``private`` is the ``private`` value of :func:`prove`. The two check integers are taken
    from the public key's SHA-256, so the same key always gives the same file.
    """
    check = hashlib.sha256(bytes(public_blob)).digest()[:4]
    section = check + check + bytes(private) + sshstr(comment.encode("utf-8"))
    pad = 0
    while len(section) % _SHIELD_FILE_BLOCK:
        pad += 1
        section += bytes([pad])
    body = (_SHIELD_AUTH_MAGIC + sshstr(b"none") + sshstr(b"none") + sshstr(b"")
            + struct.pack(">I", 1) + sshstr(public_blob) + sshstr(section))
    text = base64.b64encode(body).decode("ascii")
    lines = [text[at:at + _SHIELD_LINE] for at in range(0, len(text), _SHIELD_LINE)]
    return "\n".join([_SHIELD_PEM_BEGIN] + lines + [_SHIELD_PEM_END]) + "\n"

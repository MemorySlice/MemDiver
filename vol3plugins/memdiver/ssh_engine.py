"""Recover SSH session-key candidates from one process and report the available evidence.

This module is the analysis behind the ``memdiver.ssh.SSHKeys`` Volatility 3 plugin. It
works on plain bytes (a :class:`Memory` of ``(virtual address, bytes)`` segments), knows
nothing about Volatility, and imports only the standard library and the stdlib-only
primitives of ``vol3plugins/linux/secrets`` -- so it is unit-tested on synthetic memory
and runs unchanged under stock ``vol``.

Tiers (the ``Tier`` column of every row)
---------------------------------------
``A`` -- full KDF proof, memory only. A locator finds the key-exchange output the
         implementation keeps -- shared secret ``K``, exchange hash ``H``, ``session_id`` --
         the six RFC 4253 keys A..F are re-derived from it, and the derived keys are
         searched in the SAME memory. Two or more distinct letters found is a proof
         (``Proven = oracle:ssh-kdf-consistency``, the rule of the format oracle of that
         name). Locators: Go ``x/crypto/ssh`` (``kexResult`` slice header), Paramiko /
         CPython (``Transport.K`` int, or -- after NEWKEYS, ``self.K = None`` -- the encoded K
         its exchange-hash input left resident, + ``H``/``session_id`` bytes objects), libssh
         (``ssh_crypto_struct``: ``session_id_len, session_id, digest_len, secret_hash``
         + the ``shared_secret`` BIGNUM), wolfSSH (inline ``h``, ``k``, ``sessionId``), and a generic one for an encoded K that is still resident (an OpenSSH
         ``sshbuf`` holding ``mpint``/``string`` K next to the ``session_id`` sshbuf).
``B`` -- OpenSSH structural validation (the Fox-IT 2020 baseline): ``struct newkeys`` ->
         ``sshenc{name, cipher, enabled, key_len, iv_len, block_size, key, iv}`` whose
         name string, ``struct sshcipher`` and lengths agree; direction from the
         ``newkeys[MODE_MAX]`` pointer pair, the role (client/server) from the
         ``session_state`` around it (``server_side``, cross-checked by the receive/send
         cipher contexts' encrypt flags) when it reads cleanly, else from the process name. ``unverified``: OpenSSH wipes K after
         ``kex_derive_keys``. If K is still resident, the generic Tier A locator proves
         the same keys and the row is Tier A instead.
``C`` -- cipher-state consistency only (Dropbear/libtomcrypt, libssh2, OpenSSH built
         without OpenSSL): a ChaCha20 state pair (``"expand 32-byte k"`` + key words,
         rounds 20; the two 32-byte halves of the chacha20-poly1305@openssh.com key) or an
         AES key schedule that re-expands from its first round key. ``unverified``: it
         shows a cipher key in use, not which session derived it. A Dropbear SERVER's
         AES-CTR schedule inside its ``key_context`` (``ses.keys``) also gives the direction
         and the half's MAC key (:func:`dropbear_ctr_halves`, :func:`dropbear_mac_key`).

Tier B/C AES, ChaCha20-Poly1305 and HMAC-SHA2 keys are then tried by the memory-only
oracles (:mod:`ssh_memproof`, proof class D): the key's derived state (AES schedule,
ChaCha20 cached key-stream block of both halves, HMAC midstates) or a leftover packet it
authenticated, in the same process. IVs stay ``unverified``.
``Proven = oracle:derived-state`` / ``oracle:packet-residue`` means "a live key of this
algorithm in this process"; the tier, direction and role stay the structure's. Nothing
found leaves the row ``unverified``, never ``rejected``.

Tier A key lengths and algorithm names come from the negotiated algorithms the
implementation stored when they are found (libssh ``ssh_crypto_struct.kex_methods``, the
OpenSSH ``sshenc`` whose key buffer is the proven key), else they are inferred from the
cipher state in memory; the row detail says which (``lengths: negotiated(libssh)`` /
``lengths: inferred``).

``rejected`` is only ever produced by a trusted Tier A structure (K, H and the derived-key
buffers read from the SAME implementation struct) whose re-derived keys do not match; K must
come from the struct's own slot at a known layout offset (libssh
:data:`LIBSSH_SHARED_SECRET_BACK`), never from a nearby look-alike.

``peer-bound:<pid>`` (:func:`bind_peers`, one run over several processes): a process with no
Tier A proof of its own (no K left: a Paramiko server after NEWKEYS, a Dropbear session) holds a
key that another process of the same run proves by Tier A -- C/D as cipher state (AES schedule,
ChaCha20 blocks) or an unbound Tier C row, E/F as bytes, only for a session whose C or D is bound.
The row gets the peer key's letter and direction; it stays Tier C, never a KDF proof here.
"""
import array
import hashlib
import re
import struct
import sys
from bisect import bisect_right

from ..linux.secrets import aes, aes_scan, cpython_heap, ssh_kdf
from . import ssh_memproof

ORACLE_KIND = "ssh-kdf-consistency"
PROVEN = "oracle:" + ORACLE_KIND
#: Tier B/C rows proven from memory alone (proof class D, :mod:`ssh_memproof`).
PROVEN_MEMORY = (ssh_memproof.PROVEN_DERIVED, ssh_memproof.PROVEN_RESIDUE)
UNVERIFIED = "unverified"
REJECTED = "rejected"
HASH_SIZES = (20, 32, 48, 64)
CRYPTO_HASH_IDS = {3: "sha1", 5: "sha256", 6: "sha384", 7: "sha512"}  # Go crypto.Hash
MAX_POINTER = 1 << 56          # canonical user-space bound, 5-level paging included
MIN_POINTER = 0x10000
MAX_COMBINATIONS = 50000       # (K, H, session_id) triples evaluated per process
SERVER_NAMES = ("sshd", "sshd-session", "sshd-auth", "dropbear", "wolfsshd")
CLIENT_NAMES = ("ssh", "dbclient", "scp", "sftp")
CHACHA_CONSTANTS = b"expand 32-byte k"
SSHBUF_SIZE_MAX = 0x8000000    # OpenSSH sshbuf.h


def _pointer(value):
    return MIN_POINTER <= value < MAX_POINTER


def _distinct(blob):
    return len(set(blob))


def high_entropy(blob):
    """Screen keys and hashes by counting distinct bytes."""
    if not blob:
        return False
    need = {8: 6, 12: 9, 16: 11, 20: 13, 24: 15, 32: 19, 48: 26, 64: 33}
    return _distinct(blob) >= need.get(len(blob), max(6, int(len(blob) * 0.5)))


class Memory(object):
    """Readable bytes of one process: sorted, non-overlapping ``(va, bytes)`` segments."""

    def __init__(self, segments):
        runs = []   # [start va, [pieces], end va]: contiguous pieces are joined once, at the end
        for va, data in sorted((int(va), bytes(data)) for va, data in segments if data):
            if runs and runs[-1][2] == va:
                runs[-1][1].append(data)
                runs[-1][2] += len(data)
            else:
                runs.append([va, [data], va + len(data)])
        merged = [(va, pieces[0] if len(pieces) == 1 else b"".join(pieces))
                  for va, pieces, _end in runs]
        self.segments = merged
        self._starts = [va for va, _ in merged]

    @property
    def size(self):
        return sum(len(data) for _, data in self.segments)

    def read(self, va, length):
        """``length`` bytes at ``va`` from one segment, or ``None`` when not all readable."""
        index = bisect_right(self._starts, va) - 1
        if index < 0 or length < 0:
            return None
        start, data = self.segments[index]
        offset = va - start
        if offset + length > len(data):
            return None
        return data[offset:offset + length]

    def read_upto(self, va, length):
        """Read up to *length* bytes within the segment that contains *va*.

        Return ``None`` if the address is unreadable or the requested length
        is nonpositive. A short result ends at the segment boundary.
        """
        index = bisect_right(self._starts, va) - 1
        if index < 0 or length <= 0:
            return None
        start, data = self.segments[index]
        offset = va - start
        if offset >= len(data):
            return None
        return data[offset:offset + length]

    def qword(self, va):
        raw = self.read(va, 8)
        return None if raw is None else struct.unpack("<Q", raw)[0]

    def dword(self, va):
        raw = self.read(va, 4)
        return None if raw is None else struct.unpack("<I", raw)[0]

    def cstring(self, va, limit=64):
        raw = self.read(va, limit) if va else None
        if raw is None or b"\x00" not in raw:
            return None
        text = raw.split(b"\x00", 1)[0]
        try:
            return text.decode("ascii")
        except UnicodeDecodeError:
            return None

    def find_all(self, needle, limit=64):
        """Every VA where ``needle`` starts (at most ``limit``)."""
        hits = []
        for start, data in self.segments:
            if len(hits) >= limit:
                break
            position = data.find(needle)
            while position >= 0 and len(hits) < limit:
                hits.append(start + position)
                position = data.find(needle, position + 1)
        return hits

    def finditer(self, pattern, align=1, scout=None, lead=0):
        """``(va, match)`` for a compiled bytes regex, keeping ``va % align == 0``.

        With ``scout`` (a cheap regex for a distinctive field ``lead`` bytes into the
        struct), only scout hits are tried: ``pattern`` is then matched at ``hit - lead``.
        A pattern that starts with "any 8 bytes" costs a regex step at every byte; the
        scout starts with a literal or a narrow class and runs at C speed.
        """
        for start, data in self.segments:
            if scout is None:
                for match in pattern.finditer(data):
                    va = start + match.start()
                    if va % align == 0:
                        yield va, match
                continue
            for hit in scout.finditer(data):
                position = hit.start() - lead
                if position < 0 or (start + position) % align:
                    continue
                match = pattern.match(data, position)
                if match:
                    yield start + position, match


#: What every SSH session leaves in its process: the identification strings the exchange hash
#: covers (RFC 4253 4.2, kept for the session's life) and the negotiated KEX name. The pre-filter
#: of a widened ``--export`` scan (``memdiver.ssh``); the banner is tried first (most common).
SSH_MARKERS = (b"SSH-2.0-", b"SSH-1.99-", b"curve25519-sha256", b"diffie-hellman-group",
               b"ecdh-sha2-nistp", b"sntrup761x25519", b"mlkem768x25519")


def holds_ssh_marker(memory):
    """The process's memory holds an SSH identification string or KEX name (``bytes.find``
    over the readable segments: C speed, no regex; contiguous reads are one segment)."""
    return any(marker in data for marker in SSH_MARKERS for _start, data in memory.segments)


# --------------------------------------------------------------------------- findings


class KexTuple(object):
    """One (K, H, session_id) candidate and where it was read."""

    def __init__(self, implementation, k_options, exchange_hash, session_id, hash_name=None,
                 where=None, trusted_found=None, locator="", negotiated=None, trusted_k=None):
        self.implementation = implementation
        self.negotiated = negotiated            # Negotiated algorithms the struct stores, or None
        self.k_options = tuple(k_options)       # encoded K bytes (with the length prefix)
        self.exchange_hash = bytes(exchange_hash)
        self.session_id = bytes(session_id or exchange_hash)
        self.hash_name = hash_name
        self.where = dict(where or {})
        self.trusted_found = list(trusted_found or [])  # [(label, va, bytes)]
        # encoded K read from the struct's OWN shared-secret slot (layout-anchored), or None;
        # the only K a ``rejected`` verdict may rest on (k_options may hold look-alikes)
        self.trusted_k = trusted_k
        self.locator = locator

    def key(self):
        return (self.k_options, self.exchange_hash, self.session_id)


class Negotiated(object):
    """Algorithms an implementation stored for its session: ``{direction: (cipher, mac)}``
    (``mac`` may be None) and where they were read (``source``, e.g. ``libssh``)."""

    def __init__(self, source, by_direction):
        self.source = source
        self.by_direction = dict(by_direction)


class KeyRow(object):
    """One output row (a key, IV or MAC key) with its tier and verdict."""

    def __init__(self, implementation, tier, direction, kind, cipher, key, addresses,
                 proven, detail, letter="", locator="", session=None, context=""):
        self.implementation = implementation
        self.tier = tier
        self.direction = direction
        self.kind = kind
        self.cipher = cipher
        self.key = bytes(key)
        self.addresses = sorted(set(addresses))
        self.proven = proven
        self.detail = detail
        self.letter = letter
        self.locator = locator
        #: a Tier A row's ``session_id`` (groups the rows of one proof); never rendered
        self.session = session
        #: the per-process derivation context the row's keys came from (e.g. ``H 0x...``,
        #: ``newkeys[] 0x...``, ``key_context 0x...``): the c2s and s2c rows of one session in
        #: a process share it; "" when unknown
        self.context = context

    def as_dict(self):
        return {"implementation": self.implementation, "tier": self.tier,
                "direction": self.direction, "kind": self.kind, "letter": self.letter,
                "cipher": self.cipher, "key_hex": self.key.hex(), "length": len(self.key),
                "addresses": ["0x%x" % a for a in self.addresses], "proven": self.proven,
                "detail": self.detail, "locator": self.locator, "context": self.context}


# --------------------------------------------------------------------------- Tier A locators

# Every struct pattern is a lookahead: matches may overlap, and a look-alike that fails the
# Python-side checks must not swallow the real struct a few bytes later.
_GO_SCOUT = re.compile(rb"(?=[\x14\x20\x30\x40]\x00{7}[\s\S]{80}[\x03\x05\x06\x07]\x00{7})")
_GO_KEXRESULT = re.compile(
    rb"(?s)(?=(.{8})([\x14\x20\x30\x40]\x00{7})(.{8})"   # H ptr, len, cap
    rb"(.{8})(.{8})(.{8})"                               # K
    rb"(.{8})(.{8})(.{8})"                               # HostKey
    rb"(.{8})(.{8})(.{8})"                               # Signature
    rb"([\x03\x05\x06\x07]\x00{7})"                     # Hash crypto.Hash
    rb"(.{8})([\x14\x20\x30\x40]\x00{7})(.{8}))")        # SessionID


def _slice(memory, ptr, length, cap, max_len=1 << 16):
    if not _pointer(ptr) or not 0 < length <= cap or cap > max_len:
        return None
    return memory.read(ptr, length)


def find_go_kex_results(memory):
    """golang.org/x/crypto/ssh ``kexResult{H, K, HostKey, Signature, Hash, SessionID}``.

    Each field is a slice header ``(ptr, len, cap)``; ``Hash`` is a ``crypto.Hash``. K is
    already the encoded mpint (``marshalInt``), so its first 4 bytes equal its length - 4.
    """
    out = []
    for va, m in memory.finditer(_GO_KEXRESULT, 8, _GO_SCOUT, 8):
        q = [struct.unpack("<Q", g)[0] for g in m.groups()]
        h = _slice(memory, q[0], q[1], q[2], 64)
        k = _slice(memory, q[3], q[4], q[5], 1100)
        sid = _slice(memory, q[13], q[14], q[15], 64)
        if not (h and k and sid) or not ssh_kdf.is_encoded(k) or len(k) < 8:
            continue
        if not (high_entropy(h) and high_entropy(sid)):
            continue
        out.append(KexTuple("go-x/crypto/ssh", [k], h, sid, CRYPTO_HASH_IDS.get(q[12]),
                            {"kexResult": va, "K": q[3], "H": q[0], "session_id": q[13]},
                            locator="go:kexResult"))
    return out


def _pybytes_pattern(size):
    return re.compile(rb"(?s)(?=(.{8})(.{8})" + re.escape(struct.pack("<Q", size)) +
                      rb"(.{8})(.{%d})\x00)" % size)


_PY_BYTES = {size: _pybytes_pattern(size) for size in HASH_SIZES}
_PY_BYTES_SCOUT = {size: re.compile(rb"(?=" + re.escape(struct.pack("<Q", size)) + rb")")
                   for size in HASH_SIZES}
_PY_LONG_DIGITS = (9, 13, 18)   # 256-bit (x25519, P-256), P-384, P-521 shared secrets
_PY_LONG = {
    n: re.compile(rb"(?s)(?=(.{8})(.{8})(" + re.escape(struct.pack("<Q", n)) + rb"|" +
                  re.escape(struct.pack("<Q", n << 3)) + rb")((?:.{3}[\x00-\x3f]){%d}))" % n)
    for n in _PY_LONG_DIGITS
}


def _py_bytes_objects(memory):
    """``{type_ptr: [(va, data)]}`` of CPython bytes-object look-alikes of hash sizes."""
    found = {}
    for size, pattern in _PY_BYTES.items():
        for va, m in memory.finditer(pattern, 16, _PY_BYTES_SCOUT[size], 16):
            refcnt, type_ptr = struct.unpack("<QQ", m.group(1) + m.group(2))
            data = m.group(4)
            if 0 < refcnt < (1 << 32) and _pointer(type_ptr) and high_entropy(data):
                found.setdefault(type_ptr, []).append((va + 32, data))
    return found


def _py_long_values(memory):
    """``[(va, int)]`` of CPython int objects with 9/13/18 30-bit digits (3.11 and 3.12+)."""
    values = []
    for n, pattern in _PY_LONG.items():
        scout = re.compile(rb"(?=" + re.escape(struct.pack("<Q", n)) + rb"|" +
                           re.escape(struct.pack("<Q", n << 3)) + rb")")
        for va, m in memory.finditer(pattern, 16, scout, 16):
            refcnt, type_ptr = struct.unpack("<QQ", m.group(1) + m.group(2))
            if not (0 < refcnt < (1 << 32) and _pointer(type_ptr)):
                continue
            digits = struct.unpack("<%dI" % n, m.group(4))
            if digits[-1] == 0:
                continue
            value = 0
            for index, digit in enumerate(digits):
                value |= digit << (30 * index)
            if value.bit_length() >= 30 * (n - 1):
                values.append((va, value))
    return values


def python_hashes(memory):
    """``[(data va, bytes)]`` of the distinct hash-sized CPython bytes objects (live: refcount and
    type checked) of the bytes type, the type pointer most of the look-alikes share; ``[]`` when
    the process holds none. Paramiko keeps ``Transport.H`` and ``session_id`` as such objects."""
    by_type = _py_bytes_objects(memory)
    if not by_type:
        return []
    bytes_type = max(by_type, key=lambda t: len(by_type[t]))
    hashes = []
    seen = set()
    for va, data in by_type[bytes_type]:
        if data not in seen:
            seen.add(data)
            hashes.append((va, data))
    return hashes


#: Tier A locators of the CPython (Paramiko) tuples.
PY_ENCODED_K_LOCATOR = "cpython:encoded-K+bytes"
PY_INT_K_LOCATOR = "cpython:int+bytes"

#: Sizes of the field an exchange-hash input holds right before ``mpint(K)``: ``string(Q_S)``
#: of curve25519/X448 and NIST P-256/384/521 (RFC 8731, RFC 5656), or ``mpint(f)`` of a
#: 1024..8192-bit DH group (RFC 4253 8, RFC 4419), with and without its sign byte.
EXCHANGE_HASH_TAIL_FIELDS = (32, 56, 65, 97, 133, 128, 129, 256, 257, 384, 385, 512, 513, 768,
                             769, 1024, 1025)


def ends_exchange_hash_input(memory, va):
    """True when the encoded K at ``va`` ends an exchange-hash input: a length-prefixed
    ``Q_S``/``f`` field ends exactly at ``va`` (RFC 4253 8: ``... e, f, K`` / RFC 5656 4:
    ``... Q_C, Q_S, K``). Paramiko serialises that input into a ``Message`` before hashing it,
    and the buffer's tail outlives ``Transport.K = None``. A ranking hint only: every encoded
    K is still tried, this one first."""
    for size in EXCHANGE_HASH_TAIL_FIELDS:
        prefix = memory.read(va - 4 - size, 4)
        if prefix is not None and struct.unpack(">I", prefix)[0] == size:
            return True
    return False


def find_python_encoded_kex(memory, hashes, encoded=None):
    """CPython after NEWKEYS (Paramiko ``_parse_newkeys``: ``self.K = None``, the int is freed):
    every encoded K still resident (:func:`find_encoded_k`) x every hash-sized bytes object
    (:func:`python_hashes`; ``H`` and ``session_id`` stay live). K candidates that end an
    exchange-hash input (:func:`ends_exchange_hash_input`) come first (the candidate cap of
    :func:`prove` cuts from the end); the rest follow in address order. ``encoded`` is
    :func:`find_encoded_k` of ``memory`` when the caller already has it."""
    if not hashes:
        return []
    if encoded is None:
        encoded = find_encoded_k(memory)
    ranked = sorted(encoded, key=lambda found: not ends_exchange_hash_input(memory, found[0]))
    return [KexTuple("python/paramiko", [k], h, h, None, {"K": k_va, "H": h_va},
                     locator=PY_ENCODED_K_LOCATOR)
            for k_va, k in ranked for h_va, h in hashes]


def find_python_kex(memory, encoded=None):
    """CPython (Paramiko): ``[KexTuple]`` of the encoded-K tuples
    (:func:`find_python_encoded_kex`, FIRST) and then the live ``Transport.K`` int x
    ``H``/``session_id`` bytes objects (``cpython:int+bytes``).

    The bytes type is the type pointer most of the hash-sized bytes look-alikes share.
    Every big int is a K candidate and every hash-sized bytes object an H candidate.
    ``encoded`` is :func:`find_encoded_k` of ``memory`` when the caller already has it.
    """
    hashes = python_hashes(memory)
    if not hashes:
        return []
    out = find_python_encoded_kex(memory, hashes, encoded)
    longs = []
    seen_k = set()
    for va, value in _py_long_values(memory):
        if value not in seen_k:
            seen_k.add(value)
            longs.append((va, value))
    for k_va, value in longs:
        k_options = [ssh_kdf.encode_mpint(value)]
        for h_va, h in hashes:
            out.append(KexTuple("python/paramiko", k_options, h, h, None,
                                {"K": k_va, "H": h_va}, locator=PY_INT_K_LOCATOR))
    return out


_LIBSSH_CRYPTO = re.compile(
    rb"(?s)(?=([\x14\x20\x30\x40]\x00{7})(.{8})([\x14\x20\x30\x40]\x00{7})(.{8})(.{48}))")
_LIBSSH_LABELS = ("encryptIV", "decryptIV", "decryptkey", "encryptkey", "encryptMAC",
                  "decryptMAC")


def _openssl_bignum(memory, ptr):
    """The value of an OpenSSL ``BIGNUM {d, top, dmax, neg, flags}`` at ``ptr``, or None."""
    raw = memory.read(ptr, 24) if _pointer(ptr) else None
    if raw is None:
        return None
    d, top, dmax, neg, flags = struct.unpack("<QiiiI", raw)
    if not (_pointer(d) and 3 <= top <= 130 and top <= dmax <= 4 * top + 8 and neg in (0, 1)
            and flags < 0x100):
        return None
    limbs = memory.read(d, 8 * top)
    if limbs is None:
        return None
    value = int.from_bytes(limbs, "little")
    return value if value.bit_length() > 64 * (top - 1) else None


# Bytes from ``ssh_crypto_struct.shared_secret`` (the struct's first member) to its
# ``session_id_len``, per known build. 0xa8: libssh 0.10.x (GEX, ECDH, inline curve25519
# keys), measured on the S_libssh corpus capture and the in-repo libssh sample. A build whose
# layout is not listed still gets Tier A proofs (they are self-certifying) but never a
# ``rejected`` row.
LIBSSH_SHARED_SECRET_BACK = (0xa8,)
LIBSSH_KEX_METHODS = 10          # SSH_KEX_METHODS: kex, hostkey, cipher c2s/s2c, mac c2s/s2c, ...
LIBSSH_METHODS_WINDOW = 0x400    # kex_methods[] follows server_kex/client_kex in the struct


def _libssh_methods(memory, va):
    """``[name]`` of a ``char *[SSH_KEX_METHODS]`` at ``va``, or None (any slot unreadable)."""
    names = []
    for slot in range(LIBSSH_KEX_METHODS):
        ptr = memory.qword(va + 8 * slot)
        name = memory.cstring(ptr, 128) if ptr and _pointer(ptr) else None
        if name is None:
            return None
        names.append(name)
    return names


def _is_negotiated_methods(names):
    """True for the ELECTED ``kex_methods``: one name per slot, known ciphers and MACs (the
    ``server_kex``/``client_kex`` offers hold comma lists, at least for the kex)."""
    if names is None or any("," in name for name in names[:6]):
        return False
    ciphers, macs = names[2:4], names[4:6]
    return (all(c in ssh_kdf.CIPHERS for c in ciphers)
            and all(ssh_kdf.mac_key_length(m) is not None or ssh_kdf.CIPHERS[c][3]
                    for c, m in zip(ciphers, macs)))


def find_libssh_negotiated(memory, va, window=LIBSSH_METHODS_WINDOW):
    """libssh ``ssh_crypto_struct.kex_methods`` (the elected algorithms, heap ``strdup``s)
    within ``window`` bytes after ``session_id_len`` at ``va``, as :class:`Negotiated`.

    Found by shape, not by offset (the members before it depend on the build): ten string
    pointers whose c2s/s2c cipher and MAC slots are single known names. None when absent
    or when two such arrays disagree.
    """
    found = set()
    for at in range(va, va + window, 8):
        names = _libssh_methods(memory, at)
        if _is_negotiated_methods(names):
            found.add(tuple(names[2:6]))
    if len(found) != 1:
        return None
    c2s, s2c, mac_c2s, mac_s2c = found.pop()
    return Negotiated("libssh", {"c2s": (c2s, mac_c2s), "s2c": (s2c, mac_s2c)})


def _libssh_anchored_k(memory, va):
    """Encoded K from ``shared_secret`` at a known layout offset before ``session_id_len`` at
    ``va``, or None when no listed slot holds a valid BIGNUM (NULL, freed, not resident)."""
    found = set()
    for back in LIBSSH_SHARED_SECRET_BACK:
        value = _openssl_bignum(memory, memory.qword(va - back) or 0)
        if value is not None:
            found.add(ssh_kdf.encode_mpint(value))
    return found.pop() if len(found) == 1 else None


def find_libssh_kex(memory, lookback=0x400):
    """libssh ``ssh_crypto_struct``: ``session_id_len, session_id, digest_len, secret_hash``
    followed by six key pointers; K is the ``shared_secret`` BIGNUM pointed to from the
    start of the struct.

    K candidates for a PROOF are every BIGNUM pointer up to ``lookback`` bytes before
    ``session_id_len`` (a proof is self-certifying, so a look-alike can only fail to prove).
    Only the layout-anchored ``shared_secret`` slot (:data:`LIBSSH_SHARED_SECRET_BACK`) is
    ``trusted_k``, the K a ``rejected`` verdict may rest on; without it the struct's own keys
    are never rejected."""
    out = []
    for va, m in memory.finditer(_LIBSSH_CRYPTO, align=8):
        sid_len, sid_ptr, h_len, h_ptr = struct.unpack("<QQQQ", b"".join(m.groups()[:4]))
        key_ptrs = struct.unpack("<6Q", m.group(5))
        if sid_len != h_len or not all(_pointer(p) for p in (sid_ptr, h_ptr) + key_ptrs):
            continue
        sid, h = memory.read(sid_ptr, sid_len), memory.read(h_ptr, h_len)
        if not (sid and h and high_entropy(h)):
            continue
        trusted = []
        for label, ptr in zip(_LIBSSH_LABELS, key_ptrs):
            blob = memory.read_upto(ptr, 64)
            if blob and len(blob) >= 16:
                trusted.append((label, ptr, blob))
        k_options = []
        for back in range(8, lookback + 8, 8):
            value = _openssl_bignum(memory, memory.qword(va - back) or 0)
            if value is not None:
                k_options.append(ssh_kdf.encode_mpint(value))
        if k_options:
            out.append(KexTuple("libssh", k_options, h, sid, None,
                                {"crypto": va, "H": h_ptr, "session_id": sid_ptr},
                                trusted, locator="libssh:ssh_crypto_struct",
                                negotiated=find_libssh_negotiated(memory, va),
                                trusted_k=_libssh_anchored_k(memory, va)))
    return out


_WOLFSSH_SIZE = {size: re.compile(rb"(?=" + re.escape(struct.pack("<I", size)) + rb")")
                 for size in HASH_SIZES}
WOLFSSH_MAX_K_ARRAY = 2048


def find_wolfssh_kex(memory):
    """wolfSSH ``WOLFSSH`` (1.4.20, checked on a real capture)::

        byte h[64]; word32 hSz; byte k[...]; word32 kSz; byte sessionId[64]; word32 sessionIdSz;

    followed by the ``Keys`` structs holding the derived keys. Anchor: ``sessionIdSz`` ==
    ``hSz`` == L with the first L bytes of ``sessionId`` equal to ``h`` (first kex), ``h``
    at most ``WOLFSSH_MAX_K_ARRAY`` bytes before; K is ``k[:kSz]`` (raw magnitude).
    """
    out, seen = [], set()
    for size, pattern in _WOLFSSH_SIZE.items():
        for size_va, _m in memory.finditer(pattern, align=4):
            sid_va = size_va - 64
            sid = memory.read(sid_va, size)
            k_size = struct.unpack("<I", memory.read(sid_va - 4, 4) or b"\0" * 4)[0]
            if not sid or not 16 <= k_size <= WOLFSSH_MAX_K_ARRAY or not high_entropy(sid):
                continue
            window = memory.read(sid_va - 4 - WOLFSSH_MAX_K_ARRAY, WOLFSSH_MAX_K_ARRAY) or b""
            for at in _all_offsets(window, sid):
                h_va = sid_va - 4 - WOLFSSH_MAX_K_ARRAY + at
                if memory.read(h_va + 64, 4) != struct.pack("<I", size):
                    continue
                k_raw = memory.read(h_va + 68, k_size)
                if not k_raw or (h_va, sid_va) in seen or h_va + 68 + k_size > sid_va - 4:
                    continue
                seen.add((h_va, sid_va))
                out.append(KexTuple("wolfssh", [ssh_kdf.encode_mpint(k_raw)], sid, sid, None,
                                    {"h": h_va, "k": h_va + 68, "sessionId": sid_va},
                                    locator="wolfssh:WOLFSSH.h/k/sessionId"))
    return out


def _all_offsets(window, needle):
    position = window.find(needle)
    while position >= 0:
        yield position
        position = window.find(needle, position + 1)


_ENCODED_K = re.compile(rb"\x00\x00\x00(?:\x20|\x21\x00(?=[\x80-\xff])|\x40)")
_SSHBUF_SCOUT = re.compile(rb"(?=" + re.escape(struct.pack("<Q", SSHBUF_SIZE_MAX)) + rb")")
_SSHBUF = re.compile(rb"(?s)(?=(.{8})\1\x00{8}([\x14\x20\x30\x40]\x00{7})" +
                     re.escape(struct.pack("<Q", SSHBUF_SIZE_MAX)) + rb"(.{8}))")


def find_encoded_k(memory, limit=4096):
    """``[(va, encoded K)]``: length-prefixed 32/33/64-byte values (mpint or string K)."""
    out, seen = [], set()
    for va, m in memory.finditer(_ENCODED_K):
        length = struct.unpack(">I", m.group(0)[:4])[0]
        blob = memory.read(va, 4 + length)
        if blob is None or blob in seen or not high_entropy(blob[-32:]):
            continue
        if length == 0x20 and blob[4] == 0:   # not a canonical mpint, and no hash-K string
            continue
        seen.add(blob)
        out.append((va, blob))
        if len(out) >= limit:
            break
    return out


def find_sshbuf_hashes(memory):
    """``[(va, bytes)]``: OpenSSH ``struct sshbuf`` (d == cd, off 0, max_size 128 MiB)
    holding exactly a hash-sized value (``kex->session_id``)."""
    out = []
    for va, m in memory.finditer(_SSHBUF, 8, _SSHBUF_SCOUT, 32):
        d = struct.unpack("<Q", m.group(1))[0]
        size = struct.unpack("<Q", m.group(2))[0]
        alloc = struct.unpack("<Q", m.group(3))[0]
        if not (_pointer(d) and size <= alloc <= (1 << 20)):
            continue
        data = memory.read(d, size)
        if data and high_entropy(data):
            out.append((d, data))
    return out


def find_resident_k(memory, hashes, encoded=None):
    """Generic Tier A: an encoded K still resident, paired with every known H/session_id.
    ``encoded`` is :func:`find_encoded_k` of ``memory`` when the caller already has it."""
    out = []
    for k_va, k in (find_encoded_k(memory) if encoded is None else encoded):
        for h_va, h in hashes:
            out.append(KexTuple("resident-K", [k], h, h, None, {"K": k_va, "H": h_va},
                                locator="generic:encoded-K+session_id"))
    return out


# --------------------------------------------------------------------------- proof sweep


def _needles(material):
    """8-byte probes (as ints) for a 64-byte derivation: halves at 0 and 32, both orders."""
    for offset in (0, 32):
        chunk = material[offset:offset + 8]
        yield struct.unpack("<Q", chunk)[0], offset, False
        # ssh_kdf.swap_words(chunk) for exactly two words, by slicing (this runs per probe)
        yield struct.unpack("<Q", chunk[3::-1] + chunk[7:3:-1])[0], offset, True


def _derivations(kex, length=ssh_kdf.MAX_DERIVED):
    """``[(hash, encoded K, {letter: 64 bytes})]`` for every hash/encoding option of a tuple
    (``length`` < 64: only that prefix of each letter, e.g. the fast mode's first block)."""
    hashes = [kex.hash_name] if kex.hash_name else [ssh_kdf.guess_hash(kex.exchange_hash)]
    out = []
    for hash_name in hashes:
        if not hash_name:
            continue
        for k_encoded in kex.k_options:
            out.append((hash_name, k_encoded, ssh_kdf.derive_all(
                k_encoded, kex.exchange_hash, kex.session_id, length, hash_name)))
    return out


def _sweep(memory, probes, chunk=1 << 22):
    """``{probe: [va]}`` for every probe int found at a 4-aligned VA (set intersection)."""
    hits = {}
    for start, data in memory.segments:
        for shift in (0, 4):
            for base in range(shift, len(data), chunk):
                block = data[base:base + chunk + 8]
                usable = (len(block) // 8) * 8
                if usable == 0:
                    continue
                words = set(struct.unpack("<%dQ" % (usable // 8), block[:usable]))
                for probe in words & probes:
                    raw = struct.pack("<Q", probe)
                    position = block.find(raw)
                    while 0 <= position < usable:
                        if position % 8 == 0:
                            va = start + base + position
                            if va % 4 == 0 and va not in hits.setdefault(probe, []):
                                hits[probe].append(va)
                        position = block.find(raw, position + 1)
    return hits


class Evidence(object):
    """Matches of one derivation: ``{letter: [(va, offset, length, swapped)]}``."""

    def __init__(self, kex, hash_name, k_encoded, derived):
        self.kex = kex
        self.hash_name = hash_name
        self.k_encoded = k_encoded
        self.derived = derived
        self.matches = {}

    def add(self, letter, va, offset, length, swapped):
        entries = self.matches.setdefault(letter, [])
        if all(e[0] != va for e in entries):
            entries.append((va, offset, length, swapped))

    @property
    def letters(self):
        return "".join(sorted(self.matches))


def prove(memory, tuples, max_combinations=MAX_COMBINATIONS, *, fast=False):
    """Re-derive A..F for every tuple and find the derived keys in ``memory``.

    Returns ``[Evidence]`` with at least one match, best first. The final judgement is
    re-done by :func:`ssh_kdf.matched_letters` on the bytes actually read back, i.e. the
    exact rule of the ``ssh-kdf-consistency`` oracle.

    ``fast`` (opt-in, ``--fast``) screens the tuples first and runs this exact pipeline
    only on those that pass (:func:`_prove_fast`): faster, not exhaustive.
    """
    unique, seen = [], set()
    for kex in tuples:
        if kex.key() not in seen:
            seen.add(kex.key())
            unique.append(kex)
    if fast:
        return _prove_fast(memory, unique[:max_combinations])
    evidences = [Evidence(kex, hash_name, k_encoded, derived)
                 for kex in unique[:max_combinations]
                 for hash_name, k_encoded, derived in _derivations(kex)]
    return _prove_exact(memory, evidences)


def _prove_exact(memory, evidences):
    """Sweep for every evidence's 64-byte derivations; the matched evidences, best first."""
    probes, table = set(), {}
    for evidence in evidences:
        for letter, material in evidence.derived.items():
            for probe, offset, swapped in _needles(material):
                probes.add(probe)
                table.setdefault(probe, []).append((evidence, letter, offset, swapped))
    if not probes:
        return []
    for probe, vas in _sweep(memory, probes).items():
        for evidence, letter, offset, swapped in table[probe]:
            for va in vas:
                _extend(memory, evidence, letter, offset, swapped, va)
    _near_structs(memory, evidences)
    found = [e for e in evidences if e.matches]
    found.sort(key=lambda e: (-len(e.matches), e.kex.implementation))
    return found


def _extend(memory, evidence, letter, offset, swapped, va):
    """Record the match at ``va`` if at least ``MIN_MATCH`` bytes agree."""
    material = evidence.derived[letter][offset:]
    window = memory.read_upto(va, len(material)) or b""
    view = ssh_kdf.swap_words(window) if swapped else window
    length = ssh_kdf.match_length(material, view)
    if swapped:
        length -= length % 4
    if length >= ssh_kdf.MIN_MATCH:
        evidence.add(letter, va, offset, length, swapped)


NEAR_STRUCT = 0x2000
WINDOW_SCAN_NEEDLES = 256   # from this many needles per window, one positional pass is cheaper


def _anchor_window(memory, anchor):
    """``(base va, bytes)`` of the widest readable window around ``anchor``, or ``None``."""
    start = max(0, anchor - NEAR_STRUCT)
    for span in (2 * NEAR_STRUCT, NEAR_STRUCT, NEAR_STRUCT // 4):
        window = memory.read(start, span)
        if window:
            return start, window
        window = memory.read(anchor, span)
        if window:
            return anchor, window
    return None


def _near_structs(memory, evidences):
    """Unaligned search right around the struct each tuple came from: packed structs (wolfSSH
    ``Keys``) keep keys at odd offsets that the aligned sweep does not visit.

    Each anchor's window is read once and shared by every evidence that names it (Paramiko's
    K x H cross product repeats the same few hundred anchors across thousands of tuples).
    """
    by_anchor = {}
    for evidence in evidences:
        for anchor in set(evidence.kex.where.values()):
            by_anchor.setdefault(anchor, []).append(evidence)
    for anchor, sharing in by_anchor.items():
        found = _anchor_window(memory, anchor)
        if found is None:
            continue
        base, window = found
        needles = {}   # 12-byte prefix -> [(evidence, letter, offset)]
        for evidence in sharing:
            for letter, material in evidence.derived.items():
                for offset in (0, 32):
                    needles.setdefault(material[offset:offset + ssh_kdf.MIN_MATCH], []).append(
                        (evidence, letter, offset))
        for needle, at in _window_hits(window, needles):
            for evidence, letter, offset in needles[needle]:
                _extend(memory, evidence, letter, offset, False, base + at)


def _window_hits(window, needles):
    """``(needle, position)`` of every occurrence of every needle (all ``MIN_MATCH`` long).

    Few needles: one ``find`` scan each. Many: one pass over the window's positions with a
    dict lookup, which is cheaper than hundreds of scans of the same window.
    """
    if len(needles) < WINDOW_SCAN_NEEDLES:
        for needle in needles:
            for at in _all_offsets(window, needle):
                yield needle, at
        return
    width = ssh_kdf.MIN_MATCH
    for at in range(len(window) - width + 1):
        candidate = window[at:at + width]
        if candidate in needles:
            yield candidate, at


def verdict(evidence, memory):
    """``(proven, letters, detail)`` -- the oracle's rule on bytes read back from memory."""
    blobs = []
    for letter, entries in evidence.matches.items():
        for va, offset, length, swapped in entries:
            raw = memory.read(va, length)
            if raw:
                blobs.append(raw)
    letters = ssh_kdf.matched_letters(evidence.derived, blobs)
    status = ssh_kdf.proof_status(len(letters), trusted=False)
    return status, "".join(sorted(letters))


# --------------------------------------------------------------------------- fast mode (--fast)
#
# Opt-in; trades exhaustiveness for speed. Three steps, each documented below:
#   B. drop tuples whose H / session_id cannot come from the kex hash, try session_id == H first;
#   A. screen every tuple with the FIRST hash block of each letter only (6 hashes instead of the
#      64-byte expansion), and fully derive only the tuples whose prefix occurs in memory;
#   C. in batches of FAST_BATCH: once a tuple proves all six letters, later tuples of the same
#      (session_id, H) -- the same, settled exchange -- are skipped (a rekey has another H).
# The survivors then go through the exact pipeline (:func:`_prove_exact`), so their Evidence is
# what the default mode computes. Accepted loss: keys found only as their second 32-byte half
# (offset 32, e.g. a chacha20-poly1305 K1-only copy) and duplicate tuples of a settled exchange.

# Tuples screened per memory sweep. One batch per process: smaller batches let step C settle
# earlier but re-sweep memory and re-search every anchor window each batch, which on a real
# image (v2f, 32 SSH processes) cost more than the derivations they saved.
FAST_BATCH = MAX_COMBINATIONS
FIRST_BLOCK = ssh_kdf.MIN_MATCH   # bytes of K1 kept per letter (sha1's block is 20 >= 12)


def _prove_fast(memory, unique):
    """The fast-mode :func:`prove` over the de-duplicated, capped tuples."""
    queue = _fast_order(_drop_impossible(list(enumerate(unique))))
    settled, survivors = set(), []
    for start in range(0, len(queue), FAST_BATCH):
        batch = [(index, kex) for index, kex in queue[start:start + FAST_BATCH]
                 if _exchange_of(kex) not in settled]
        confirmed = _fully_derive(batch, _screen(memory, batch))
        settled |= _settled_exchanges(memory, confirmed)
        survivors.extend(confirmed)
    survivors.sort(key=lambda survivor: survivor[0])   # the default mode's tuple order
    return _prove_exact(memory, [Evidence(kex, *derivation)
                                 for _index, kex, derivations, _hits in survivors
                                 for derivation in derivations])


def _exchange_of(kex):
    """One key exchange: its session_id and H (a rekey keeps session_id, changes H)."""
    return kex.session_id, kex.exchange_hash


def _digest_size(hash_name):
    try:
        return hashlib.new(hash_name).digest_size
    except (ValueError, TypeError):
        return None


def _drop_impossible(indexed):
    """Step B: with a known kex hash, H and session_id must be one digest long."""
    kept = []
    for index, kex in indexed:
        size = _digest_size(kex.hash_name) if kex.hash_name else None
        if size is None or len(kex.exchange_hash) == len(kex.session_id) == size:
            kept.append((index, kex))
    return kept


def _fast_order(indexed):
    """Step B: tuples whose session_id is their own H (a first exchange) first; stable."""
    return sorted(indexed, key=lambda item: (item[1].session_id != item[1].exchange_hash,
                                             item[0]))


def _screen(memory, batch):
    """Step A: ``{index: [(letter, swapped, va)]}`` of the tuples whose first-block prefix
    of some letter occurs aligned in memory or unaligned around their own struct."""
    candidates = [(index, kex, prefixes) for index, kex in batch
                  for _hash, _k, prefixes in _derivations(kex, FIRST_BLOCK)]
    hits = {}
    _screen_aligned(memory, candidates, hits)
    _screen_near(memory, candidates, hits)
    return hits


def _prefix_needles(prefix):
    """The two 8-byte probes of a prefix at offset 0: natural and word-swapped."""
    chunk = prefix[:8]
    yield struct.unpack("<Q", chunk)[0], False
    yield struct.unpack("<Q", chunk[3::-1] + chunk[7:3:-1])[0], True


def _screen_aligned(memory, candidates, hits):
    table = {}   # probe -> [(index, letter, swapped)]
    for index, _kex, prefixes in candidates:
        for letter, prefix in prefixes.items():
            for probe, swapped in _prefix_needles(prefix):
                table.setdefault(probe, []).append((index, letter, swapped))
    if not table:
        return
    for probe, vas in _sweep(memory, set(table)).items():
        for index, letter, swapped in table[probe]:
            hits.setdefault(index, []).extend((letter, swapped, va) for va in vas)


def _screen_near(memory, candidates, hits):
    """The 12-byte prefixes searched around each anchor, as :func:`_near_structs` does."""
    by_anchor = {}
    for index, kex, prefixes in candidates:
        for anchor in set(kex.where.values()):
            by_anchor.setdefault(anchor, []).append((index, prefixes))
    for anchor, sharing in by_anchor.items():
        found = _anchor_window(memory, anchor)
        if found is None:
            continue
        needles = {}   # 12-byte prefix -> {index}
        for index, prefixes in sharing:
            for prefix in prefixes.values():
                needles.setdefault(prefix[:ssh_kdf.MIN_MATCH], set()).add(index)
        for needle, _at in _window_hits(found[1], needles):
            for index in needles[needle]:
                hits.setdefault(index, [])


def _fully_derive(batch, hits):
    """``[(index, kex, derivations, hits)]``: the full 64-byte derivations of screened tuples."""
    return [(index, kex, _derivations(kex), hits[index]) for index, kex in batch if index in hits]


def _settled_exchanges(memory, confirmed):
    """Step C: the exchanges a confirmed tuple proves with all six letters, judged by
    :func:`verdict` on the screen's hits and the near-struct search (a trial evidence)."""
    trial = []
    for _index, kex, derivations, hits in confirmed:
        evidences = [Evidence(kex, *derivation) for derivation in derivations]
        for letter, swapped, va in hits:
            for evidence in evidences:
                _extend(memory, evidence, letter, 0, swapped, va)
        trial.extend(evidences)
    _near_structs(memory, trial)
    return {_exchange_of(e.kex) for e in trial if e.matches and _proves_all_letters(e, memory)}


def _proves_all_letters(evidence, memory):
    status, letters = verdict(evidence, memory)
    return status == "proven" and letters == ssh_kdf.LETTERS


# --------------------------------------------------------------------------- Tier B (OpenSSH)


def _sshenc_pattern():
    alternatives = []
    for key_len, iv_len, block, _auth in set(ssh_kdf.CIPHERS.values()):
        alternatives.append(re.escape(struct.pack("<III", key_len, iv_len, block)))
    return re.compile(rb"(?s)(?=(.{8})(.{8})([\x00\x01]\x00{3})(" + b"|".join(alternatives) +
                      rb")(.{8})(.{8}))")


_SSHENC = _sshenc_pattern()
_SSHENC_SCOUT = re.compile(rb"(?=[\x00\x01]\x00{3}(?:" + b"|".join(
    re.escape(struct.pack("<III", k, i, b)) for k, i, b, _a in set(ssh_kdf.CIPHERS.values())) +
    rb"))")


class SshEnc(object):
    """One validated OpenSSH ``struct newkeys`` (its ``sshenc`` and ``sshmac``)."""

    def __init__(self, va, name, key, iv, mac_name, mac_key, key_ptr, cipher_checked):
        self.va, self.name, self.key, self.iv = va, name, key, iv
        self.mac_name, self.mac_key, self.key_ptr = mac_name, mac_key, key_ptr
        self.cipher_checked = cipher_checked


def _sshmac(memory, va):
    """``struct sshmac`` right after ``sshenc`` in ``struct newkeys`` (name, key)."""
    raw = memory.read(va, 32)
    if raw is None:
        return None, b""
    name_ptr, enabled, mac_len, key_ptr, key_len = struct.unpack("<QiIQI4x", raw)
    name = memory.cstring(name_ptr) if _pointer(name_ptr) else None
    expected = ssh_kdf.mac_key_length(name)
    if not name or expected is None or key_len != expected or not _pointer(key_ptr):
        return None, b""
    return name, memory.read(key_ptr, key_len) or b""


def find_openssh_newkeys(memory):
    """``[SshEnc]`` -- validated OpenSSH ``struct newkeys`` (sshenc + sshmac)."""
    out = []
    for va, m in memory.finditer(_SSHENC, 8, _SSHENC_SCOUT, 16):
        name_ptr, cipher_ptr = struct.unpack("<QQ", m.group(1) + m.group(2))
        key_len, iv_len, block = struct.unpack("<III", m.group(4))
        key_ptr, iv_ptr = struct.unpack("<QQ", m.group(5) + m.group(6))
        name = memory.cstring(name_ptr) if _pointer(name_ptr) else None
        if not name or ssh_kdf.CIPHERS.get(name, (None,))[:3] != (key_len, iv_len, block):
            continue
        if not _pointer(cipher_ptr):
            continue
        # ``struct sshcipher`` sits in the binary's RELRO (read-only) data, which a scan of
        # writable mappings does not hold: check it whenever it is readable.
        cipher = memory.read(cipher_ptr, 24)
        if cipher is not None:
            c_name, c_block, c_key, c_iv = struct.unpack("<QIII4x", cipher)
            if (memory.cstring(c_name) != name
                    or (c_block, c_key, c_iv) != (block, key_len, iv_len)):
                continue
        key = memory.read(key_ptr, key_len) if _pointer(key_ptr) else None
        if not key or not high_entropy(key[:32]):
            continue
        iv = (memory.read(iv_ptr, iv_len) or b"") if iv_len and _pointer(iv_ptr) else b""
        mac_name, mac_key = _sshmac(memory, va + 48)
        out.append(SshEnc(va, name, key, iv, mac_name, mac_key, key_ptr, cipher is not None))
    return out


def _aligned_pointers(memory, va, limit=16):
    """The 8-aligned slots among the first *limit* places that hold a pointer to *va*."""
    return [slot for slot in memory.find_all(struct.pack("<Q", va), limit=limit)
            if slot % 8 == 0]


def _aligned_pointers_of(memory, vas, limit=16):
    """``{va: _aligned_pointers(memory, va, limit)}`` for many *vas* in one pass over memory.

    One pass per segment over its 8-aligned qwords finds which *vas* have an aligned slot at
    all; :func:`_aligned_pointers` (whose *limit* also counts unaligned hits) then runs only
    for those (and for a va no qword can hold, which it rejects as before). A va without an
    aligned slot gets ``[]``, as it would from the search itself.
    """
    wanted = {va for va in vas if 0 <= va < 1 << 64}
    present = set()
    for start, data in memory.segments:
        if not wanted - present:
            break
        skew = (-start) % 8
        words = array.array("Q")
        words.frombytes(memoryview(data)[skew:len(data) - (len(data) - skew) % 8])
        if sys.byteorder != "little":
            words.byteswap()
        present.update(wanted.intersection(words))
    return {va: _aligned_pointers(memory, va, limit) if va in present or va not in wanted else []
            for va in vas}


def newkeys_slots(memory, encs):
    """``{sshenc va: [aligned slots pointing to it]}`` -- the ``newkeys[MODE_MAX]``
    candidates that :func:`openssh_modes` and :func:`openssh_structure_role` both read."""
    return {enc.va: _aligned_pointers(memory, enc.va) for enc in encs}


def openssh_modes(memory, encs, slots=None):
    """``{sshenc va: "in"|"out"}`` from ``newkeys[MODE_MAX]`` (two adjacent pointers).
    *slots* is :func:`newkeys_slots` of *encs* when the caller already has it."""
    addresses = {e.va for e in encs}
    if slots is None:
        slots = newkeys_slots(memory, encs)
    modes = {}
    for enc in encs:
        for slot_va in slots[enc.va]:
            after, before = memory.qword(slot_va + 8), memory.qword(slot_va - 8)
            if after in addresses and after != enc.va:
                modes.setdefault(enc.va, "in")
                modes.setdefault(after, "out")
            elif before in addresses and before != enc.va:
                modes.setdefault(enc.va, "out")
                modes.setdefault(before, "in")
    return modes


def openssh_newkeys_arrays(memory, encs, slots=None):
    """``{sshenc va: newkeys[MODE_MAX] va}``: the ``session_state.newkeys`` array (two adjacent
    pointers, ``in`` then ``out``) both sshenc of one session hang off, read like
    :func:`openssh_modes`. *slots* is :func:`newkeys_slots` of *encs* when known."""
    addresses = {e.va for e in encs}
    if slots is None:
        slots = newkeys_slots(memory, encs)
    arrays = {}
    for enc in encs:
        for slot_va in slots[enc.va]:
            after, before = memory.qword(slot_va + 8), memory.qword(slot_va - 8)
            if after in addresses and after != enc.va:
                arrays.setdefault(enc.va, slot_va)
                arrays.setdefault(after, slot_va)
            elif before in addresses and before != enc.va:
                arrays.setdefault(enc.va, slot_va - 8)
                arrays.setdefault(before, slot_va - 8)
    return arrays


def openssh_context(arrays, enc):
    """A Tier B row's context: its ``newkeys[MODE_MAX]`` array, else ``openssh``."""
    array = arrays.get(enc.va)
    return "newkeys[] 0x%x" % array if array is not None else "openssh"


# --------------------------------------------------------------------------- pinned layouts
# Every struct offset below is pinned to one build (x86_64); a different version needs its
# own values. ``ssh_packets`` reads its session-time offsets from here too.

#: OpenSSH 9.6p1 (WITH_ZLIB) ``struct session_state``, relative to the ``newkeys[MODE_MAX]``
#: slot: ``initialized`` and ``server_side`` ints before it, and the
#: ``receive_context``/``send_context`` pointers at the struct start (slot - 344 + 16/24).
SESSION_NEWKEYS_OFFSET = 344
SESSION_INITIALIZED_BACK = 28
SESSION_SERVER_SIDE_BACK = 20
SESSION_CONTEXTS = (16, 24)
#: ``session_state.rekey_time`` (``monotime()`` seconds), from the struct start.
OPENSSH_REKEY_TIME = 440
#: ``struct sshcipher_ctx {int plaintext; int encrypt; ...}``: receive 0, send 1.
CIPHER_CTX_FLAGS = struct.Struct("<ii")
#: Dropbear 2022.83 ``struct key_context``: ``recv`` then ``trans``
#: (``key_context_directional``, 4616 bytes each), the cipher state 40 bytes into each.
DROPBEAR_CIPHER_STATE = 40
DROPBEAR_DIRECTIONAL = 4616
#: Dropbear 2022.83: three equal monotonic-second fields around the ``ses.keys`` pointer
#: slot (session start / last key exchange; the field names are not confirmed).
DROPBEAR_TIME_SLOTS = (-0x30, -0x10, 0x90)
#: Dropbear 2022.83, AES in CTR mode (libtomcrypt ``symmetric_CTR``): the header ints
#: ``cipher, blocklen, padlen, mode, ctrlen`` at the cipher state (big-endian counter:
#: ``mode`` has 0x1000), the AES key schedule 0x140 bytes into each ``key_context`` half, and
#: the half's ``mackey[MAX_MAC_LEN]`` 0x10a0 bytes past the schedule (MAX_MAC_LEN 32 in a
#: build without hmac-sha2-512: ``mackey`` and ``valid`` fill the half's last 40 bytes).
DROPBEAR_CTR_HEADER = struct.Struct("<5i")
DROPBEAR_CTR_BIG_ENDIAN = 0x1000
DROPBEAR_CTR_SCHEDULE = 0x140
DROPBEAR_MAC_KEY = DROPBEAR_CTR_SCHEDULE + 0x10a0
DROPBEAR_MAX_MAC_LEN = 32
#: MAC key length -> name: the key is copied into a zeroed ``mackey``, so its length is the
#: buffer up to its all-zero tail (hmac-sha1 20 bytes, hmac-sha2-256 32 bytes).
DROPBEAR_MACS = ((20, "hmac-sha1"), (32, "hmac-sha2-256"))


def _session_state_role(memory, slot):
    """``"server"``/``"client"`` from the ``session_state`` around a ``newkeys`` slot, when
    ``initialized == 1``, ``server_side`` is 0/1 and the receive/send cipher contexts carry
    encrypt flags 0/1 (the layout cross-check); else None."""
    base = slot - SESSION_NEWKEYS_OFFSET
    initialized = memory.dword(slot - SESSION_INITIALIZED_BACK)
    server_side = memory.dword(slot - SESSION_SERVER_SIDE_BACK)
    if initialized != 1 or server_side not in (0, 1):
        return None
    flags = []
    for offset in SESSION_CONTEXTS:
        ptr = memory.qword(base + offset)
        raw = memory.read(ptr, CIPHER_CTX_FLAGS.size) if _pointer(ptr) else None
        if raw is None:
            return None
        flags.append(CIPHER_CTX_FLAGS.unpack(raw))
    if flags != [(0, 0), (0, 1)]:
        return None
    return "server" if server_side else "client"


def openssh_structure_role(memory, encs, slots=None):
    """``(role, session_state va)`` read from the ``session_state`` that holds the
    ``newkeys[MODE_MAX]`` pair of two validated sshenc, or None when no slot reads cleanly
    or two slots disagree. *slots* is :func:`newkeys_slots` of *encs*, when known."""
    addresses = {e.va for e in encs}
    if slots is None:
        slots = newkeys_slots(memory, encs)
    found = {}
    for enc in encs:
        for slot in slots[enc.va]:
            after = memory.qword(slot + 8)
            if after not in addresses or after == enc.va:
                continue
            role = _session_state_role(memory, slot)
            if role is not None:
                found.setdefault(role, slot - SESSION_NEWKEYS_OFFSET)
    if len(found) != 1:
        return None
    return next(iter(found.items()))


def resolve_role(process_name, structure):
    """``(role, source, note)``: the structure's role when it read cleanly, else the process
    name's. ``source`` (a stats value) is ``structure``, ``structure=name`` (both agree),
    ``process-name`` or ``unknown``. ``note`` is the row-detail suffix: set only when the
    structure decided what the name could not (no name role, or a different one), so rows
    whose role the name already gave keep their detail unchanged."""
    named = role_of(process_name)
    if structure is None:
        return named, "process-name" if named else "unknown", ""
    role, where = structure
    if named == role:
        return role, "structure=name", ""
    note = "; role %s from structure (session_state 0x%x: server_side, cipher-ctx encrypt " \
           "flags)" % (role, where)
    if named is not None:
        note += ", process name says %s" % named
    return role, "structure", note


# --------------------------------------------------------------------------- Tier C


def find_chacha_pairs(memory):
    """``[(va, 64-byte key, layout)]``: two adjacent ChaCha20 states whose keys form the
    chacha20-poly1305@openssh.com key (main ``K_2`` first, header ``K_1`` second).

    Layouts: libtomcrypt ``chacha_state`` (152 bytes: input[16], kstream[64], ksleft,
    ivlen, rounds == 20; Dropbear) and the 64-byte ``chacha_ctx`` of OpenSSH's own chacha.
    """
    out = []
    for va in memory.find_all(CHACHA_CONSTANTS, limit=4096):
        for layout, stride in (("libtomcrypt", 152), ("openssh-chacha_ctx", 64)):
            first, second = memory.read(va, 64), memory.read(va + stride, 64)
            if not (first and second and second.startswith(CHACHA_CONSTANTS)):
                continue
            if layout == "libtomcrypt":
                tail = memory.read(va + 128, 24) or b""
                tail2 = memory.read(va + stride + 128, 24) or b""
                if len(tail) < 24 or len(tail2) < 24:
                    continue
                ksleft, ivlen, rounds = struct.unpack("<QQi4x", tail)
                if rounds != 20 or ivlen not in (8, 12) or ksleft > 64:
                    continue
                if struct.unpack("<QQi4x", tail2)[2] != 20:
                    continue
            key = first[16:48] + second[16:48]
            if high_entropy(key[:32]) and high_entropy(key[32:]):
                out.append((va, key, layout))
                break
    return out


AES_WINDOW = 16 << 20
AES_WINDOW_OVERLAP = 240     # the longest schedule (AES-256): every hit is checked in-window
AES_SCAN_KEY_LENGTHS = (16, 24, 32)


def _aes_window_hits(image):
    """``{key length: {offset: key}}`` of the schedules in the little-endian word ``image``
    (``aes_scan.confirmed_schedules``, offsets a multiple of 4).

    Worked in ``AES_WINDOW`` slices that overlap by ``AES_WINDOW_OVERLAP`` bytes (a whole
    segment as one big integer costs several times its size in memory). A hit is kept only
    in its own window's first ``AES_WINDOW`` bytes, where its whole schedule is in the window,
    so the offsets are exactly those of the whole-segment computation.
    """
    found = {key_len: {} for key_len in AES_SCAN_KEY_LENGTHS}
    for base in range(0, len(image), AES_WINDOW):
        window = image[base:base + AES_WINDOW + AES_WINDOW_OVERLAP]
        for offset, key in aes_scan.confirmed_schedules(window, aes, AES_SCAN_KEY_LENGTHS, 4):
            if offset < AES_WINDOW:
                found[len(key)][base + offset] = key
    return found


def find_aes_schedules(memory, limit=256):
    """``[(va, key, byteorder)]``: AES encryption key schedules that re-expand exactly.

    The search is ``aes_scan.confirmed_schedules`` (the first derived word as a prefilter, then
    the whole schedule byte for byte) over each segment's 4-aligned words, read little-endian
    and word-swapped (a big-endian ``u32`` schedule). Order: segment, key length (AES-128
    first), address, little before big; one row per distinct high-entropy key, at most
    ``limit`` (checked per address).
    """
    out, seen = [], set()
    for start, data in memory.segments:
        skew = (-start) % 4
        by_order = {"little": _aes_window_hits(data[skew:]),
                    "big": _aes_window_hits(aes_scan.swap_words(data[skew:]))}
        for key_len in AES_SCAN_KEY_LENGTHS:
            hits = {order: found[key_len] for order, found in by_order.items()}
            for offset in sorted(set(hits["little"]) | set(hits["big"])):
                for byteorder in ("little", "big"):
                    key = hits[byteorder].get(offset)
                    if key is None or key in seen or not high_entropy(key):
                        continue
                    seen.add(key)
                    out.append((start + skew + offset, key, byteorder))
                if len(out) >= limit:
                    return out
    return out


# --------------------------------------------------------------------------- analysis


def program_name(process_name):
    """The program a process name or exe path names: its basename on ``/`` and ``\\``;
    a Windows image (``.exe`` in any case) loses the suffix and is lower-cased, so
    ``C:\\...\\OpenSSH\\ssh.exe`` and ``SSH.EXE`` both give ``ssh``."""
    name = re.split(r"[/\\]", process_name or "")[-1]
    if name.lower().endswith(".exe"):
        return name[:-4].lower()
    return name


def _libtomcrypt_process(process_name):
    """Dropbear (server or dbclient) keeps AES keys only as libtomcrypt schedules."""
    name = program_name(process_name)
    return name.startswith("dropbear") or name == "dbclient"


def role_of(process_name):
    name = program_name(process_name)
    if name in SERVER_NAMES or name.startswith("sshd"):
        return "server"
    if name in CLIENT_NAMES:
        return "client"
    return None


#: ``newkeys`` mode (in/out) / Dropbear ``key_context`` half (recv/trans) -> the
#: connection direction, per process role.
DIRECTIONS = {
    "client": {"out": "c2s", "in": "s2c", "trans": "c2s", "recv": "s2c"},
    "server": {"in": "c2s", "out": "s2c", "recv": "c2s", "trans": "s2c"},
}


def _direction(mode, role):
    """``newkeys`` mode (in/out) or Dropbear ``key_context`` half (recv/trans) -> c2s/s2c
    for a known role, else the raw mode."""
    if role in DIRECTIONS:
        return DIRECTIONS[role].get(mode, mode or "?")
    return mode or "?"


def dropbear_modes(pairs):
    """``{va: "recv"|"trans"}`` when exactly two libtomcrypt pairs exist: Dropbear's
    ``struct key_context`` holds ``recv`` before ``trans`` (same struct size apart)."""
    tomcrypt = sorted(va for va, _key, layout in pairs if layout == "libtomcrypt")
    if len(tomcrypt) != 2:
        return {}
    return {tomcrypt[0]: "recv", tomcrypt[1]: "trans"}



def dropbear_keys_modes(memory, pairs):
    """``({va: "recv"|"trans"}, {recv va: [ses.keys slots]})`` anchored on a pointer to the
    ``key_context`` (``ses.keys``): a pair at ``keys + 40`` is ``recv``, one at
    ``keys + 40 + 4616`` is ``trans``. A pair that both readings claim is left out. The
    second dict keeps, per ``recv`` pair, the aligned slots holding ``ses.keys``."""
    modes, recv_slots = {}, {}
    backs = (("recv", DROPBEAR_CIPHER_STATE), ("trans", DROPBEAR_CIPHER_STATE + DROPBEAR_DIRECTIONAL))
    tomcrypt = [va for va, _key, layout in pairs if layout == "libtomcrypt"]
    pointers = _aligned_pointers_of(memory, [va - back for va in tomcrypt for _mode, back in backs])
    for va in tomcrypt:
        slots = {mode: pointers[va - back] for mode, back in backs}
        claims = [mode for mode, found in slots.items() if found]
        if len(claims) == 1:
            modes[va] = claims[0]
            if claims[0] == "recv":
                recv_slots[va] = slots["recv"]
    return modes, recv_slots


def _dropbear_ctr_header(memory, half):
    """True when a ``key_context`` half's cipher state starts with a CTR header: 16-byte
    blocks and a big-endian counter (SSH's ``aes*-ctr``)."""
    raw = memory.read(half + DROPBEAR_CIPHER_STATE, DROPBEAR_CTR_HEADER.size)
    if raw is None:
        return False
    _cipher, blocklen, _padlen, mode, _ctrlen = DROPBEAR_CTR_HEADER.unpack(raw)
    return blocklen == 16 and bool(mode & DROPBEAR_CTR_BIG_ENDIAN)


def dropbear_ctr_halves(memory, schedules):
    """``{schedule va: (mode, half va)}`` of the AES schedules held in a Dropbear
    ``key_context`` half, anchored like :func:`dropbear_keys_modes`: a pointer to the
    ``key_context`` (``ses.keys``) at ``schedule - 0x140`` makes it ``recv``, one at
    ``schedule - 0x140 - 4616`` ``trans``; exactly one of the two, and the half's cipher state
    must carry a CTR header. *schedules* is :func:`find_aes_schedules`' list."""
    found = {}
    halves = [va - DROPBEAR_CTR_SCHEDULE for va, _key, _byteorder in schedules]
    pointers = _aligned_pointers_of(memory, [keys for half in halves
                                             for keys in (half, half - DROPBEAR_DIRECTIONAL)])
    for va, half in zip((va for va, _key, _byteorder in schedules), halves):
        claims = [mode for mode, keys in (("recv", half), ("trans", half - DROPBEAR_DIRECTIONAL))
                  if pointers[keys]]
        if len(claims) == 1 and _dropbear_ctr_header(memory, half):
            found[va] = (claims[0], half)
    return found


def dropbear_mac_key(memory, half):
    """``(mac name, key, va)`` of a ``key_context`` half's ``mackey``, or None: the length is
    the buffer up to its all-zero tail and must be a Dropbear HMAC's, the key high-entropy."""
    va = half + DROPBEAR_MAC_KEY
    raw = memory.read(va, DROPBEAR_MAX_MAC_LEN)
    if raw is None:
        return None
    for length, name in DROPBEAR_MACS:
        key = raw[:length]
        if not raw[length:].strip(b"\0") and high_entropy(key):
            return name, key, va
    return None


AES_KEY_LENGTHS = (32, 24, 16)
IV_LENGTHS = {"gcm": 12, "ctr|cbc": 16}
MAC_KEY_LENGTHS = ((64, "hmac-sha2-512"), (32, "hmac-sha2-256"), (20, "hmac-sha1"),
                   (16, "hmac-md5|umac"))


def _aes_schedule_resident(memory, key):
    """True when the rest of ``key``'s AES schedule (round key after the key) is in memory."""
    schedule = aes.expand_key(key)
    tail = schedule[len(key):len(key) + 16]
    return bool(memory.find_all(tail, limit=1) or
                memory.find_all(ssh_kdf.swap_words(schedule)[len(key):len(key) + 16], limit=1))


def _matched_lengths(evidence):
    """``{letter: bytes of derived material found}`` (an upper bound of the real length)."""
    return {letter: max(e[2] + e[1] for e in entries)
            for letter, entries in evidence.matches.items()}


def _resolve_lengths(memory, evidence):
    """``(cipher, mac, {letter: real length})`` for one proven derivation.

    A matched length is only an UPPER bound: implementations keep keys in buffers sized
    for the hash output (libssh derives 32-byte IVs and uses 16), so the match runs on.
    The real lengths come from the cipher: chacha20-poly1305 (a 32-byte half found, or
    >= 64 bytes) takes 64-byte keys and no IV/MAC; an AES key length is the one whose key
    schedule is resident (checked first, so a 64-byte buffer holding an AES key is not taken
    for chacha; else the largest standard length that matched); the AES mode is GCM (IV 12)
    when no MAC key (E/F) is found or the IV match is shorter than 16, else CTR/CBC (IV
    16); MAC keys take the largest HMAC key length that matched. Go, for one, keeps the
    whole 32-byte digest behind a 12-byte GCM nonce, so lengths never come from the match.
    """
    matched = _matched_lengths(evidence)
    half = any(e[1] == 32 for es in evidence.matches.values() for e in es)
    key_match = max(matched.get("C", 0), matched.get("D", 0))
    lengths = {}
    options = [n for n in AES_KEY_LENGTHS if n <= key_match] or [key_match]
    scheduled = next((n for n in options for c in "CD" if c in matched and n >= 16
                      and _aes_schedule_resident(memory, evidence.derived[c][:n])), None)
    if scheduled is None and (half or key_match >= 64):
        cipher, mac = "chacha20-poly1305@openssh.com", "<implicit>"
        lengths.update({c: 64 for c in "CD" if c in matched})
    else:
        key_len = scheduled or options[0]
        iv_match = max(matched.get("A", 0), matched.get("B", 0))
        # AES-GCM is an AEAD: no MAC key is ever derived. A non-AEAD AES mode always comes
        # with an HMAC key (E/F), which every implementation keeps for the session.
        has_mac = "E" in matched or "F" in matched
        mode = "gcm" if (iv_match and iv_match < 16) or not has_mac else "ctr|cbc"
        cipher = "aes%d-%s" % (key_len * 8, mode)
        mac = "<implicit>" if mode == "gcm" else "?"
        lengths.update({c: key_len for c in "CD" if c in matched})
        lengths.update({c: IV_LENGTHS[mode] for c in "AB" if c in matched})
    mac_match = max(matched.get("E", 0), matched.get("F", 0))
    for length, name in MAC_KEY_LENGTHS:
        if mac_match >= length:
            mac = name
            lengths.update({c: length for c in "EF" if c in matched})
            break
    for letter, length in matched.items():   # never longer than what was found
        lengths[letter] = min(lengths.get(letter, length), length)
    return cipher, mac, lengths


def openssh_negotiated(evidence, encs):
    """:class:`Negotiated` from the OpenSSH ``sshenc`` records whose key buffer IS a matched
    C/D key (the match starts at ``sshenc.key``): that record's ``name``/``sshmac`` are the
    algorithms of the letter's direction. None when no record is bound."""
    by_key = {enc.key_ptr: enc for enc in encs}
    by_direction = {}
    for letter in "CD":
        for va, offset, _length, swapped in evidence.matches.get(letter, ()):
            enc = None if swapped else by_key.get(va - offset)
            if enc is not None:
                by_direction[ssh_kdf.LETTER_ROLE[letter][1]] = (enc.name, enc.mac_name)
    return Negotiated("openssh", by_direction) if by_direction else None


def _negotiated_length(kind, cipher, mac):
    """``(algorithm name, length)`` of a key/iv/mac row from negotiated names, or None when
    they do not fix it (unknown name, an AEAD's MAC key, a cipher without IV)."""
    spec = ssh_kdf.CIPHERS.get(cipher)
    if spec is None:
        return None
    key_len, iv_len, _block, tag = spec
    if kind == "key":
        return cipher, key_len
    if kind == "iv":
        return (cipher, iv_len) if iv_len else None
    length = None if tag else ssh_kdf.mac_key_length(mac)
    return (mac, length) if length else None


def resolve_algorithms(memory, evidence, negotiated):
    """``({letter: (algorithm name, length)}, source)`` for one proven derivation.

    The negotiated algorithms an implementation stored win; letters they do not fix fall
    back to :func:`_resolve_lengths` (inference from the cipher state in memory). A length
    is never longer than what was found. ``source`` says which: ``negotiated(<where>)``,
    ``inferred``, or both with their letters.
    """
    matched = _matched_lengths(evidence)
    chosen = {}
    by_direction = negotiated.by_direction if negotiated is not None else {}
    for letter in matched:
        kind, direction = ssh_kdf.LETTER_ROLE[letter]
        pair = by_direction.get(direction)
        algorithm = _negotiated_length(kind, *pair) if pair else None
        if algorithm is not None:
            chosen[letter] = (algorithm[0], min(algorithm[1], matched[letter]))
    inferred = sorted(set(matched) - set(chosen))
    if inferred:
        cipher, mac, lengths = _resolve_lengths(memory, evidence)
        for letter in inferred:
            kind = ssh_kdf.LETTER_ROLE[letter][0]
            chosen[letter] = (mac if kind == "mac" else cipher, lengths[letter])
    if not inferred:
        source = "negotiated(%s)" % negotiated.source
    elif len(inferred) == len(matched):
        source = "inferred"
    else:
        source = "negotiated(%s) for %s, inferred for %s" % (
            negotiated.source, "".join(sorted(set(matched) - set(inferred))),
            "".join(inferred))
    return chosen, source


class Analysis(object):
    """Everything found in one process, as rows."""

    def __init__(self, rows, tuples_tried, evidence, stats, role=None, role_note="",
                 anchors=None):
        self.rows = rows
        self.role = role                  # the process's role (structure, else name) or None
        self.role_note = role_note        # resolve_role's note (on Tier B rows only)
        #: the structures the analysis located, keyed only when it searched for them:
        #: ``session_state`` -- :func:`openssh_structure_role`'s ``(role, va)`` or None;
        #: ``ses.keys`` -- :func:`dropbear_keys_modes`' ``{recv va: [slots]}``.
        self.anchors = anchors if anchors is not None else {}
        self.tuples_tried = tuples_tried
        self.evidence = evidence
        self.stats = stats


def _locate(memory, implementation):
    """Every Tier A tuple candidate, honouring an implementation filter. The encoded-K scan
    (:func:`find_encoded_k`) is shared by the Paramiko and the generic resident-K locators."""
    want = (implementation or "auto").lower()
    tuples, stats = [], {}
    encoded = find_encoded_k(memory) if want in ("auto", "paramiko", "openssh", "resident") \
        else []

    def run(name, finder, *args):
        if want in ("auto", name):
            found = finder(memory, *args)
            stats[name] = len(found)
            tuples.extend(found)

    run("go", find_go_kex_results)
    run("libssh", find_libssh_kex)
    if "libssh" in stats:
        stats["libssh-anchored-K"] = sum(1 for t in tuples if t.trusted_k is not None)
    run("wolfssh", find_wolfssh_kex)
    run("paramiko", find_python_kex, encoded)
    if "paramiko" in stats:
        stats["paramiko-encoded-K"] = sum(1 for t in tuples if t.locator == PY_ENCODED_K_LOCATOR)
    if want in ("auto", "openssh", "resident"):
        hashes = find_sshbuf_hashes(memory)
        hashes += [(t.where.get("H", 0), t.exchange_hash) for t in tuples
                   if t.locator not in (PY_INT_K_LOCATOR, PY_ENCODED_K_LOCATOR)][:64]
        found = find_resident_k(memory, hashes, encoded)
        stats["resident-K"] = len(found)
        stats["sshbuf-H"] = len(hashes)
        tuples.extend(found)
    return tuples, stats


def tier_a_context(where):
    """A Tier A row's context: the H address, else the first located field (sorted), else ""."""
    if "H" in where:
        return "H 0x%x" % where["H"]
    return "%s 0x%x" % sorted(where.items())[0] if where else ""


def _tier_a_rows(memory, evidences, encs=()):
    rows, proven_keys = [], set()
    used = set()
    for evidence in evidences:
        status, letters = verdict(evidence, memory)
        kex = evidence.kex
        if status != "proven":
            continue
        signature = kex.key()
        if signature in used:
            continue
        used.add(signature)
        negotiated = kex.negotiated or openssh_negotiated(evidence, encs)
        algorithms, source = resolve_algorithms(memory, evidence, negotiated)
        detail = ("tier A: keys %s re-derived (RFC 4253, %s, encoded K %d bytes) from "
                  "K/H/session_id at %s; lengths: %s"
                  % (letters, evidence.hash_name, len(evidence.k_encoded),
                     ", ".join("%s 0x%x" % kv for kv in sorted(kex.where.items())), source))
        for letter in sorted(evidence.matches):
            kind, direction = ssh_kdf.LETTER_ROLE[letter]
            name, length = algorithms[letter]
            key = evidence.derived[letter][:length]
            addresses = [entry[0] for entry in evidence.matches[letter]]
            rows.append(KeyRow(kex.implementation, "A", direction, kind, name, key, addresses,
                               PROVEN, detail, letter, kex.locator, kex.session_id,
                               tier_a_context(kex.where)))
            proven_keys.add(key[:16])
            for entry in evidence.matches[letter]:
                if entry[1] == 32:
                    proven_keys.add(evidence.derived[letter][32:48])
    return rows, proven_keys


def _trusted_rejections(memory, tuples, evidences):
    """Tier A ``rejected`` rows: trusted structs whose own keys match NO key derived from the
    struct's own, layout-anchored K (``trusted_k``). A struct whose K slot does not resolve
    is never rejected: an unrelated BIGNUM near it says nothing about its keys."""
    matched = {e.kex.key() for e in evidences}
    rows = []
    for kex in tuples:
        if not kex.trusted_found or kex.trusted_k is None or kex.key() in matched:
            continue
        blobs = [blob for _, _, blob in kex.trusted_found]
        any_letters = False
        for hash_name, k_encoded, derived in _derivations(kex):
            if ssh_kdf.matched_letters(derived, blobs):
                any_letters = True
        if any_letters:
            continue
        label, va, blob = kex.trusted_found[0]
        rows.append(KeyRow(kex.implementation, "A", "?", "key", "?", blob[:32], [va], REJECTED,
                           "tier A: K/H/session_id from %s do not derive the struct's own keys"
                           % kex.locator, "", kex.locator))
    return rows


def _tier_b_rows(memory, role, proven_keys, stats, encs=None, role_note="", slots=None):
    """Tier B: validated OpenSSH ``newkeys``/``sshenc`` whose key no Tier A row proved.
    ``role_note`` (from :func:`resolve_role`) ends the detail when the structure set the
    role; *slots* is :func:`newkeys_slots` of *encs* when known."""
    rows = []
    if encs is None:
        encs = find_openssh_newkeys(memory)
    stats["openssh-newkeys"] = len(encs)
    modes = openssh_modes(memory, encs, slots)
    arrays = openssh_newkeys_arrays(memory, encs, slots)
    for enc in encs:
        if enc.key[:16] in proven_keys:
            continue
        direction = _direction(modes.get(enc.va), role)
        halves = ""
        if enc.name.startswith("chacha20"):
            again = [len(memory.find_all(enc.key[i:i + 32], limit=3)) > 1 for i in (0, 32)]
            halves = "; both 32-byte halves also resident elsewhere" if all(again) else ""
        detail = ("tier B: OpenSSH newkeys/sshenc at 0x%x (%s, key_len %d, iv_len %d%s) "
                  "consistent; K not resident, no KDF proof%s%s"
                  % (enc.va, enc.name, len(enc.key), len(enc.iv),
                     ", sshcipher checked" if enc.cipher_checked else "", halves, role_note))
        context = openssh_context(arrays, enc)
        rows.append(KeyRow("openssh", "B", direction, "key", enc.name, enc.key,
                           [enc.key_ptr], UNVERIFIED, detail, "", "openssh:newkeys",
                           context=context))
        if enc.iv:
            rows.append(KeyRow("openssh", "B", direction, "iv", enc.name, enc.iv,
                               [], UNVERIFIED, detail, "", "openssh:newkeys",
                               context=context))
        if enc.mac_key:
            rows.append(KeyRow("openssh", "B", direction, "mac", enc.mac_name,
                               enc.mac_key, [], UNVERIFIED, detail, "", "openssh:newkeys",
                               context=context))
    return rows


def dropbear_key_context(mode, half):
    """The ``key_context`` (``ses.keys``) va of its ``recv``/``trans`` half at *half*."""
    return half - DROPBEAR_DIRECTIONAL if mode == "trans" else half


def chacha_contexts(pairs, modes, anchor):
    """``{pair va: context}`` of ChaCha20 state pairs: the Dropbear ``key_context`` a
    ``ses.keys``-anchored pair sits in; with the ``address order`` reading, the one
    ``key_context`` both pairs are taken from (at the ``recv`` pair); else ``dropbear`` /
    ``openssh`` (one per process)."""
    recv = [va for va, mode in modes.items() if mode == "recv"]
    contexts = {}
    for va, _key, layout in pairs:
        mode = modes.get(va)
        if layout != "libtomcrypt":
            contexts[va] = "openssh"
        elif mode and anchor == "ses.keys":
            half = va - DROPBEAR_CIPHER_STATE
            contexts[va] = "key_context 0x%x" % dropbear_key_context(mode, half)
        elif mode and len(recv) == 1:
            contexts[va] = "key_context 0x%x" % (recv[0] - DROPBEAR_CIPHER_STATE)
        else:
            contexts[va] = "dropbear"
    return contexts


def _tier_c_chacha_rows(memory, role, proven_keys, tier_b, stats, anchors=None):
    """Tier C: ChaCha20 state pairs not already a Tier A/B key. *anchors* (a dict) receives
    the ``ses.keys`` slots of the ``recv`` pairs."""
    rows = []
    pairs = find_chacha_pairs(memory)
    stats["chacha-pairs"] = len(pairs)
    modes, recv_slots = dropbear_keys_modes(memory, pairs)
    if anchors is not None:
        anchors["ses.keys"] = recv_slots
    anchor = "ses.keys"
    if not modes:
        modes, anchor = dropbear_modes(pairs), "address order"
    contexts = chacha_contexts(pairs, modes, anchor)
    for va, key, layout in pairs:
        if key[:16] in proven_keys or any(r.key[:32] == key[:32] for r in tier_b):
            continue
        impl = "dropbear" if layout == "libtomcrypt" else "openssh(no-openssl)"
        mode = modes.get(va)
        rows.append(KeyRow(impl, "C", _direction(mode, role), "key",
                           "chacha20-poly1305@openssh.com", key, [va], UNVERIFIED,
                           "tier C: %s ChaCha20 state pair at 0x%x (rounds 20) re-expands "
                           "to this 64-byte key%s; no KDF proof"
                           % (layout, va, (", key_context.%s (%s)" % (mode, anchor))
                              if mode else ""),
                           "", "chacha-state-pair", context=contexts[va]))
    return rows


def _tier_c_aes_rows(memory, proven_keys, earlier, stats, dropbear_role=None):
    """Tier C: AES key schedules whose key is no ``earlier`` (Tier A/B) row's key. With
    ``dropbear_role="server"`` a schedule in a Dropbear ``key_context`` half
    (:func:`dropbear_ctr_halves`) gives a directional ``aes*-ctr`` row plus the half's MAC
    key (:func:`_dropbear_ctr_rows`); every other schedule keeps its unbound row."""
    rows = []
    schedules = find_aes_schedules(memory)
    stats["aes-schedules"] = len(schedules)
    halves = dropbear_ctr_halves(memory, schedules) if dropbear_role == "server" else {}
    if halves:
        stats["dropbear-ctr-halves"] = len(halves)
    for va, key, byteorder in schedules:
        if key[:16] in proven_keys or any(r.key[:len(key)] == key for r in earlier):
            continue
        if va in halves:
            rows += _dropbear_ctr_rows(memory, dropbear_role, va, key, byteorder, halves[va])
            continue
        rows.append(KeyRow("?", "C", "?", "key", "aes%d" % (len(key) * 8), key, [va],
                           UNVERIFIED, "tier C: AES key schedule at 0x%x (%s-endian "
                           "words) re-expands from this key; not bound to SSH"
                           % (va, byteorder), "", "aes-schedule"))
    return rows


def _dropbear_ctr_rows(memory, role, va, key, byteorder, claim):
    """A Dropbear ``key_context`` half's Tier C rows: the AES-CTR key (direction from the
    half, ``recv``/``trans``, and the process role) and, when its bytes are key-like, the
    half's MAC key. Both stay ``unverified`` until a memory-only oracle proves them."""
    mode, half = claim
    direction = _direction(mode, role)
    where = "Dropbear key_context.%s at 0x%x (ses.keys, CTR header)" % (mode, half)
    context = "key_context 0x%x" % dropbear_key_context(mode, half)
    rows = [KeyRow("dropbear", "C", direction, "key", "aes%d-ctr" % (len(key) * 8), key, [va],
                   UNVERIFIED, "tier C: AES key schedule at 0x%x (%s-endian words) re-expands "
                   "from this key; %s; no KDF proof" % (va, byteorder, where),
                   "", "dropbear:key_context", context=context)]
    mac = dropbear_mac_key(memory, half)
    if mac is not None:
        name, mac_key, mac_va = mac
        rows.append(KeyRow("dropbear", "C", direction, "mac", name, mac_key, [mac_va],
                           UNVERIFIED, "tier C: mackey at 0x%x (%d bytes, zero tail) of %s; "
                           "no KDF proof" % (mac_va, len(mac_key), where),
                           "", "dropbear:key_context", context=context))
    return rows


def analyze(memory, process_name=None, implementation="auto", show_unbound=False,
            memory_proofs=True, fast=False):
    """Analyse one process's memory; returns an :class:`Analysis`.

    ``memory_proofs`` runs the memory-only oracles over the Tier B/C rows
    (:func:`ssh_memproof.upgrade`). ``fast``: the opt-in fast Tier A proof (:func:`prove`)."""
    tuples, stats = _locate(memory, implementation)
    evidences = prove(memory, tuples, fast=fast)
    want = (implementation or "auto").lower()
    # OpenSSH sshenc records: Tier B rows, and the negotiated cipher of a Tier A proof
    encs = find_openssh_newkeys(memory) if want in ("auto", "openssh") else []
    slots = newkeys_slots(memory, encs)
    anchors = {}
    if want in ("auto", "openssh"):
        anchors["session_state"] = openssh_structure_role(memory, encs, slots) if encs else None
    role, stats["role-source"], role_note = resolve_role(process_name,
                                                         anchors.get("session_state"))
    rows, proven_keys = _tier_a_rows(memory, evidences, encs)
    rows += _trusted_rejections(memory, tuples, evidences)
    tier_b = []
    if want in ("auto", "openssh"):
        tier_b = _tier_b_rows(memory, role, proven_keys, stats, encs, role_note, slots)
    rows += tier_b
    tier_c = []
    if want in ("auto", "dropbear", "libssh2", "openssh"):
        tier_c = _tier_c_chacha_rows(memory, role, proven_keys, tier_b, stats, anchors)
        if show_unbound or want in ("dropbear", "libssh2") or _libtomcrypt_process(process_name):
            dropbear_role = role if _libtomcrypt_process(process_name) else None
            tier_c += _tier_c_aes_rows(memory, proven_keys, rows, stats, dropbear_role)
    rows += tier_c
    if memory_proofs:
        ssh_memproof.upgrade(memory, tier_b + tier_c, UNVERIFIED, stats)
    stats["tuples"] = len(tuples)
    return Analysis(rows, len(tuples), evidences, stats, role, role_note, anchors)


def is_proven(verdict):
    """Any proof: the Tier A KDF, a memory-only Tier B/C proof, or a key bound to another
    process's Tier A proof (:func:`bind_peers`, never a KDF proof in this process)."""
    return verdict == PROVEN or verdict in PROVEN_MEMORY or is_peer_bound(verdict)


# --------------------------------------------------------------------------- peer binding (one run)

#: ``Proven`` prefix of a key bound to another process's Tier A proof, followed by its pid(s).
PEER_BOUND = "peer-bound:"
#: The letters a peer's Tier A proof binds: cipher keys C/D (to a key this process holds as
#: cipher state) and MAC keys E/F (bytes resident, of a session whose C or D is bound here).
PEER_CIPHER_LETTERS = "CD"
PEER_MAC_LETTERS = "EF"
PEER_FIND_LIMIT = 16


def is_peer_bound(verdict):
    return verdict.startswith(PEER_BOUND)


def _peer_sessions(entries, pid):
    """``{(peer pid, session_id): {letter: KeyRow}}`` of the Tier A rows (C-F) that the OTHER
    processes of the run prove."""
    sessions = {}
    for other, analysis in entries:
        if other == pid:
            continue
        for row in analysis.rows:
            if row.tier == "A" and row.proven == PROVEN and \
                    row.letter in PEER_CIPHER_LETTERS + PEER_MAC_LETTERS:
                sessions.setdefault((other, row.session), {})[row.letter] = row
    return sessions


def _peer_note(letter, pids, peer):
    return ("peer-bound: equals key %s (%s) that pid %s (%s) proves by %s (tier A); no K in "
            "this process, so no KDF proof here" % (letter, peer.direction,
                                                     ", ".join(str(p) for p in pids),
                                                     peer.implementation, PROVEN))


def peer_context(pids, peer):
    """A peer-bound row's context (when it has none of its own): the peer proof's, prefixed
    with its pid(s) -- shared by the rows of one peer session."""
    return "peer %s %s" % (",".join(str(p) for p in pids), peer.context or peer.locator)


def _bind(row, letter, pids, peer, resident):
    """Bind ``row`` (in place) to the peer key's letter, direction and algorithm."""
    row.kind, row.direction = ssh_kdf.LETTER_ROLE[letter]
    row.letter, row.cipher = letter, peer.cipher
    row.context = row.context or peer_context(pids, peer)
    row.proven = PEER_BOUND + ",".join(str(p) for p in pids)
    row.detail = (row.detail + "; " if row.detail else "tier C: ") + \
        _peer_note(letter, pids, peer) + ("; resident here: %s" % resident if resident else "")
    return row


def _cipher_state(prover, key):
    """The derived-state proof that ``key`` is live cipher state here (an AES schedule or a
    ChaCha20 cached block), or None. Packet residue is not tried (seconds per key)."""
    if len(key) == ssh_memproof.CHACHA_KEY_LENGTH:
        return prover.chacha_state(key)
    if len(key) in ssh_memproof.AES_LENGTHS:
        return prover.aes_state(key, None)
    return None


def cpython_bytes_state(heap, va, length):
    """``live``/``free``/``unknown`` when the ``length`` bytes at ``va`` are exactly the payload of a
    CPython ``bytes`` object at the start of a pymalloc block of ``heap``
    (:func:`cpython_heap.scan_pymalloc`), else None. A freed block keeps the object but its
    first word (the free-list link), so the payload of a freed ``bytes`` object still reads."""
    block = heap.block_at(va - cpython_heap.PYBYTES_SVAL_OFFSET)
    if block is None or block.va != va - cpython_heap.PYBYTES_SVAL_OFFSET:
        return None
    pool = heap.pool_at(block.va)
    found = cpython_heap.decode_bytes(pool.block_bytes(block), 0, block.va, block.size)
    if found is None or found.payload_va != va or found.length != length:
        return None
    return block.state


class _PeerProcess(object):
    """One process without a Tier A proof of its own, and its memory, read again on first use."""

    def __init__(self, analysis, read_memory):
        self.analysis = analysis
        self._read = read_memory
        self._prover = None
        self._heap = None
        self.bound = 0

    @property
    def prover(self):
        if self._prover is None:
            self._prover = ssh_memproof.MemoryProver(self._read())
        return self._prover

    def where(self, vas, length):
        """How the copies at ``vas`` are held: CPython ``bytes`` objects (live / freed pymalloc
        blocks) counted by state, any other copy as ``other``."""
        if self._heap is None:
            self._heap = cpython_heap.scan_pymalloc(self.prover.memory.segments)
        states = {}
        for va in vas:
            state = cpython_bytes_state(self._heap, va, length) if self._heap.pools else None
            label = "CPython bytes object (%s)" % state if state else "other"
            states[label] = states.get(label, 0) + 1
        return ", ".join("%d %s" % (n, label) for label, n in sorted(states.items()))

    def holds(self, key):
        """A row of this process already carries ``key`` with a direction (Tier B structure,
        a Dropbear ``key_context`` half, an earlier binding)."""
        return any(r.key == key and r.direction in ("c2s", "s2c") for r in self.analysis.rows)

    def unbound_row(self, key):
        return next((r for r in self.analysis.rows if r.key == key and r.direction == "?"
                     and r.kind == "key" and r.proven != REJECTED), None)

    def add(self, letter, pids, peer, addresses, resident):
        kind = ssh_kdf.LETTER_ROLE[letter][0]
        row = KeyRow("?", "C", "?", kind, peer.cipher, peer.key, addresses, UNVERIFIED, "",
                     "", "peer:" + peer.locator)
        self.analysis.rows.append(_bind(row, letter, pids, peer, resident))
        self.bound += 1

    def bind_cipher_key(self, letter, pids, peer):
        """C/D: an unbound row with the peer's key, else the key as cipher state here."""
        if self.holds(peer.key):
            return False
        row = self.unbound_row(peer.key)
        if row is not None:
            _bind(row, letter, pids, peer, "")
            self.bound += 1
            return True
        proof = _cipher_state(self.prover, peer.key)
        if proof is None:
            return False
        own = self.prover.memory.find_all(peer.key, limit=PEER_FIND_LIMIT)
        self.add(letter, pids, peer, own, proof.detail)
        return True

    def bind_mac_key(self, letter, pids, peer):
        """E/F: only when the MAC key's bytes are in this process."""
        if any(r.key == peer.key for r in self.analysis.rows):
            return
        found = self.prover.memory.find_all(peer.key, limit=PEER_FIND_LIMIT)
        if found:
            self.add(letter, pids, peer, found, "%d cop%s of the MAC key's bytes: %s" % (
                len(found), "y" if len(found) == 1 else "ies", self.where(found, len(peer.key))))


def bind_peers(entries, read_memory):
    """Bind, within one run, the keys of processes WITHOUT a Tier A proof of their own to the
    keys another process proves (e.g. a Paramiko server whose K is gone, and the libssh client
    of the same connection). ``entries`` is ``[(pid, Analysis)]``; ``read_memory(index)`` reads
    the memory of ``entries[index]`` again (only when needed). Rows change in place:

    * C/D -- an unbound row (Tier C, direction ``?``) with the peer's key, else the key as
      cipher state of this process (derived state: AES schedule / ChaCha20 cached blocks);
    * E/F -- of a session whose C or D got bound here, when the MAC key's bytes are present.

    A bound row gets the peer key's letter, direction and algorithm and ``Proven``
    ``peer-bound:<pid>[,<pid>]`` -- never a KDF proof (no K in this process), never Tier A.
    Keys a row already carries with a direction are left alone. Returns the rows bound."""
    total = 0
    for index, (pid, analysis) in enumerate(entries):
        if any(r.tier == "A" and r.proven == PROVEN for r in analysis.rows):
            continue        # it proves its own session(s)
        sessions = _peer_sessions(entries, pid)
        if not sessions:
            continue
        process = _PeerProcess(analysis, lambda index=index: read_memory(index))
        for (_peer_pid, session), letters in sorted(sessions.items(), key=lambda kv: kv[0][0]):
            pids = sorted({p for (p, s) in sessions if s == session})
            cipher = [process.bind_cipher_key(letter, pids, letters[letter])
                      for letter in PEER_CIPHER_LETTERS if letter in letters]
            if any(cipher):
                for letter in PEER_MAC_LETTERS:
                    if letter in letters:
                        process.bind_mac_key(letter, pids, letters[letter])
        total += process.bound
    return total


#: Keylog ``MODE`` of a raw (role-less) row direction: what the process sends is OUT.
NEWKEYS_RAW_MODES = {"out": "OUT", "in": "IN", "trans": "OUT", "recv": "IN"}
#: Keylog ``MODE`` of a row direction, relative to the process, derived from
#: :data:`DIRECTIONS`: what a client sends (c2s) is its OUT, what a server receives (c2s)
#: its IN.
NEWKEYS_MODES = {role: {direction: NEWKEYS_RAW_MODES[mode] for mode, direction in table.items()}
                 for role, table in DIRECTIONS.items()}


def newkeys_mode(direction, role=None):
    """``IN``/``OUT``/``UNKNOWN`` of a row direction for a process of *role* (None: the
    rows' direction is taken as a client's, as before roles were passed)."""
    by_role = NEWKEYS_MODES.get(role or "client", NEWKEYS_MODES["client"])
    return by_role.get(direction) or NEWKEYS_RAW_MODES.get(direction, "UNKNOWN")


def openssh_newkeys_lines(rows, timestamp=0, role=None):
    """KeyLifespan / OpenSSH keylog-patch lines: ``<ts> NEWKEYS MODE IN|OUT CIPHER <name>
    KEY <hex> IV <hex|unknown>`` -- one per direction with a cipher key. ``MODE`` is
    relative to the process: pass its *role* (``Analysis.role``) so that an sshd's c2s
    key is ``IN``."""
    lines = []
    by_direction = {}
    for row in rows:
        if row.proven == REJECTED:
            continue
        by_direction.setdefault(row.direction, {})[row.kind] = row
    for direction, kinds in sorted(by_direction.items()):
        key = kinds.get("key")
        if key is None:
            continue
        iv = kinds.get("iv")
        mode = newkeys_mode(direction, role)
        lines.append("%d NEWKEYS MODE %s CIPHER %s KEY %s IV %s" % (
            timestamp, mode, key.cipher, key.key.hex(), iv.key.hex() if iv else "unknown"))
    return lines



# --------------------------------------------------------------------------- Wireshark SHARED_SECRET export

#: ``SSH_MSG_KEXINIT``: ``byte 20, byte[16] cookie, name-list[10], boolean, uint32 0`` (RFC 4253 7.1).
MSG_KEXINIT = 20
COOKIE_SIZE = 16
KEXINIT_NAME_LISTS = 10
KEXINIT_MAX = 1 << 14           # a whole KEXINIT payload (OpenSSH's own offer is ~1.5 KiB)
#: libssh ``struct ssh_kex_struct {unsigned char cookie[16]; char *methods[SSH_KEX_METHODS];}``;
#: ``ssh_crypto_struct`` holds ``server_kex, client_kex, kex_methods[]`` in that order.
LIBSSH_KEX_STRUCT = COOKIE_SIZE + 8 * LIBSSH_KEX_METHODS
LIBSSH_KEX_SIDES = (("server", 2), ("client", 1))    # (side, ssh_kex_structs before kex_methods)
#: Elected ``kex_methods`` slots every offer must list: kex, host key, cipher c2s, cipher s2c.
LIBSSH_OFFER_SLOTS = (0, 1, 2, 3)
#: Bytes on either side of a reference to the proven K int object searched for references to a
#: KEXINIT bytes object: the same instance's attribute storage (CPython values array or entries).
PY_ATTRIBUTE_WINDOW = 0x400
#: Longest K Wireshark takes (packet-ssh.c ``ssh_kex_make_bignum``: 512 bytes).
WIRESHARK_MAX_SECRET = 512
KEXINIT_SIDES = ((("ext-info-c", "kex-strict-c-v00@openssh.com"), "client"),
                 (("ext-info-s", "kex-strict-s-v00@openssh.com"), "server"))


class KexCookie(object):
    """One KEXINIT cookie LOCATED in a process: Wireshark's lookup key for a session, never a
    proof (a wrong cookie matches no session in the capture, so nothing is decrypted)."""

    def __init__(self, side, cookie, va, source):
        self.side = side            # "server", "client" or "peer" (side not known)
        self.cookie = bytes(cookie)
        self.va = va                # where the 16 cookie bytes were read
        self.source = source        # the layout anchor, e.g. ``libssh:ssh_kex_struct``


class SharedSecret(object):
    """A K that a Tier A proof stands on, and the KEXINIT cookies located for its session."""

    def __init__(self, implementation, locator, k_encoded, where):
        self.implementation = implementation
        self.locator = locator
        self.k_encoded = bytes(k_encoded)
        self.where = dict(where)
        self.cookies = []           # [KexCookie]

    @property
    def secret(self):
        """K as Wireshark's ``SHARED_SECRET`` takes it: the encoding without its uint32 length.
        packet-ssh.c (``ssh_keylog_hash_write_secret``) re-adds the length, and a 0x00 only when
        the top bit is set -- an mpint body already carries that byte; a string K (sntrup761 /
        mlkem768 hybrids) is used as is. Either way Wireshark hashes exactly ``k_encoded``."""
        return self.k_encoded[4:]

    def fingerprint(self):
        """``sha256:`` and the first 16 hex digits of SHA-256 over :attr:`secret`."""
        return "sha256:" + hashlib.sha256(self.secret).hexdigest()[:16]

    def exportable(self):
        return bool(self.cookies) and len(self.secret) <= WIRESHARK_MAX_SECRET

    def lines(self):
        """``<cookie hex> SHARED_SECRET <K hex>``, one per located cookie (Wireshark looks the
        server's cookie up first, then the client's)."""
        if not self.exportable():
            return []
        return ["%s SHARED_SECRET %s" % (c.cookie.hex(), self.secret.hex()) for c in self.cookies]

    def add(self, cookies):
        for cookie in cookies:
            if all(c.cookie != cookie.cookie for c in self.cookies):
                self.cookies.append(cookie)


def _libssh_elected_vas(memory, va, window=LIBSSH_METHODS_WINDOW):
    return [at for at in range(va, va + window, 8)
            if _is_negotiated_methods(_libssh_methods(memory, at))]


def _offer_lists(offer, elected):
    """True when every elected kex/host-key/cipher name is in the offer's comma list."""
    return all(elected[slot] in offer[slot].split(",") for slot in LIBSSH_OFFER_SLOTS)


def find_libssh_cookies(memory, va, window=LIBSSH_METHODS_WINDOW):
    """``[KexCookie]`` of libssh ``ssh_crypto_struct.server_kex`` / ``client_kex``, the two
    ``ssh_kex_struct`` right before the elected ``kex_methods`` that :func:`find_libssh_negotiated`
    finds by shape after ``session_id_len`` at ``va``. A side counts only when its ten ``methods``
    are readable strings whose comma lists hold the elected kex, host-key and cipher names, and
    its cookie looks random. Nothing when the elected array is absent or not unique."""
    elected_at = _libssh_elected_vas(memory, va, window)
    if len(elected_at) != 1:
        return []
    elected = _libssh_methods(memory, elected_at[0])
    cookies = []
    for side, back in LIBSSH_KEX_SIDES:
        base = elected_at[0] - back * LIBSSH_KEX_STRUCT
        cookie = memory.read(base, COOKIE_SIZE)
        offer = _libssh_methods(memory, base + COOKIE_SIZE)
        if cookie and offer and high_entropy(cookie) and _offer_lists(offer, elected):
            cookies.append(KexCookie(side, cookie, base, "libssh:ssh_kex_struct"))
    return cookies


_NAME_LIST = re.compile(rb"[\x21-\x2b\x2d-\x7e]+(?:,[\x21-\x2b\x2d-\x7e]+)*")


def parse_kexinit(payload):
    """``(cookie, [10 name-lists])`` of exactly one whole ``SSH_MSG_KEXINIT`` payload, else None
    (the kex and cipher lists must not be empty; trailing bytes are refused)."""
    payload = bytes(payload)
    if len(payload) < 1 + COOKIE_SIZE + 4 * KEXINIT_NAME_LISTS + 5 or payload[0] != MSG_KEXINIT:
        return None
    at, lists = 1 + COOKIE_SIZE, []
    for _ in range(KEXINIT_NAME_LISTS):
        size = struct.unpack(">I", payload[at:at + 4])[0] if at + 4 <= len(payload) else -1
        text = payload[at + 4:at + 4 + size] if size >= 0 else b""
        if size < 0 or len(text) != size or (text and not _NAME_LIST.fullmatch(text)):
            return None
        lists.append(text.decode("ascii"))
        at += 4 + size
    if payload[at:] not in (b"\x00\x00\x00\x00\x00", b"\x01\x00\x00\x00\x00"):
        return None
    if not (lists[0] and lists[2] and lists[3]):
        return None
    return payload[1:1 + COOKIE_SIZE], lists


def kexinit_side(lists):
    """``client`` / ``server`` from the kex list's RFC 8308 / strict-kex marker, else ``peer``."""
    names = lists[0].split(",")
    for markers, side in KEXINIT_SIDES:
        if any(marker in names for marker in markers):
            return side
    return "peer"


_PY_KEXINIT_SCOUT = re.compile(rb"\x14(?s:.{16})\x00\x00[\x00-\x3f](?s:.)[\x21-\x7e]")


def find_python_kexinits(memory, bytes_type):
    """``{object va: (cookie, side)}`` of CPython bytes objects of type ``bytes_type`` (refcount,
    type, size, hash, data, NUL) whose data is one whole KEXINIT payload (Paramiko
    ``Transport.local_kex_init`` / ``remote_kex_init``)."""
    found = {}
    for start, data in memory.segments:
        for hit in _PY_KEXINIT_SCOUT.finditer(data):
            va = start + hit.start() - 32
            if va % 8 or va < start:
                continue
            refcnt, type_ptr, size = struct.unpack("<QQQ", data[va - start:va - start + 24])
            if type_ptr != bytes_type or not 0 < refcnt < (1 << 32) or not 0 < size <= KEXINIT_MAX:
                continue
            raw = memory.read(va + 32, size + 1)
            parsed = parse_kexinit(raw[:-1]) if raw and raw[-1:] == b"\x00" else None
            if parsed:
                found[va] = (parsed[0], kexinit_side(parsed[1]))
    return found


def _pointer_words(memory, va, span):
    """``(base, [qword])`` of the 8-aligned words within ``span`` bytes on either side of ``va``
    (clamped to its segment), or None."""
    base = (max(va - span, 0) // 8) * 8
    while base < va and memory.read(base, 8) is None:
        base += 8
    window = memory.read_upto(base, va - base + span + 8)
    if not window:
        return None
    usable = len(window) // 8 * 8
    return base, struct.unpack("<%dQ" % (usable // 8), window[:usable])


def find_python_cookies(memory, kex, cache, window=PY_ATTRIBUTE_WINDOW, anchor=None):
    """``[KexCookie]`` of KEXINIT bytes objects (same type as the tuple's H object) referenced
    within ``window`` bytes of an aligned reference to ``anchor`` -- by default the tuple's K
    int object: the same instance's attribute storage (Paramiko keeps ``K``, ``local_kex_init``
    and ``remote_kex_init`` until NEWKEYS)."""
    anchor_va = kex.where.get("K") if anchor is None else anchor
    h_va = kex.where.get("H")
    bytes_type = memory.qword(h_va - 24) if h_va else None
    if not (anchor_va and bytes_type):
        return []
    if bytes_type not in cache:
        cache[bytes_type] = find_python_kexinits(memory, bytes_type)
    objects = cache[bytes_type]
    cookies = []
    for ref in memory.find_all(struct.pack("<Q", anchor_va), limit=64) if objects else []:
        words = _pointer_words(memory, ref, window) if ref % 8 == 0 else None
        for va in sorted(set(words[1]) & set(objects)) if words else []:
            cookie, side = objects[va]
            cookies.append(KexCookie(side, cookie, va + 33, "cpython:kex_init bytes"))
    return cookies


def find_python_cookies_by_h(memory, kex, cache, window=PY_ATTRIBUTE_WINDOW):
    """:func:`find_python_cookies` anchored on the tuple's H bytes OBJECT (``Transport.H`` /
    ``session_id``) for an encoded-K tuple, whose K is no object any more (``self.K = None``):
    a KEXINIT bytes object the same attribute storage still references (live, refcount and type
    checked) names the session. A freed KEXINIT is referenced by nothing and gives no cookie."""
    h_va = kex.where.get("H")
    return find_python_cookies(memory, kex, cache, window, anchor=h_va - 32) if h_va else []


#: Cookie locators by Tier A locator: only an implementation whose own layout ties the cookies to
#: the proven tuple (Go, wolfSSH and the generic resident-K tuple have none after the KEX).
COOKIE_LOCATORS = {
    "libssh:ssh_crypto_struct": lambda memory, kex, cache: find_libssh_cookies(memory,
                                                                               kex.where["crypto"]),
    PY_INT_K_LOCATOR: find_python_cookies,
    PY_ENCODED_K_LOCATOR: find_python_cookies_by_h,
}


def shared_secrets(memory, analysis):
    """``[SharedSecret]``: one per K a Tier A proof stands on (the oracle's rule re-run on the
    bytes read back, as for the rows), with the KEXINIT cookies located for its session from the
    layout of the implementation its tuple came from (:data:`COOKIE_LOCATORS`). A proven K
    without a located cookie keeps ``cookies == []`` and gives no Wireshark line."""
    by_k, cache = {}, {}
    for evidence in analysis.evidence:
        if verdict(evidence, memory)[0] != "proven":
            continue
        kex = evidence.kex
        entry = by_k.get(evidence.k_encoded)
        if entry is None:
            entry = by_k[evidence.k_encoded] = SharedSecret(kex.implementation, kex.locator,
                                                            evidence.k_encoded, kex.where)
        locate = COOKIE_LOCATORS.get(kex.locator)
        cookies = locate(memory, kex, cache) if locate else []
        if cookies and not entry.cookies:   # the tuple whose layout anchors the cookies names it
            entry.implementation, entry.locator, entry.where = (kex.implementation, kex.locator,
                                                                dict(kex.where))
        entry.add(cookies)
    return list(by_k.values())


def keys_without_k(analysis, secrets):
    """Sorted implementations of a process's Tier B/C session-key rows when it has no proven K:
    sessions no ``SHARED_SECRET`` line can cover (OpenSSH and Dropbear free or zero K after the
    KEX). Empty when a K was proven or no session key was found."""
    if secrets:
        return []
    return sorted({r.implementation for r in analysis.rows
                   if r.tier in ("B", "C") and r.kind == "key" and r.proven != REJECTED})

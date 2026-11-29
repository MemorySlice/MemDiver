"""gocryptfs live keys found through Go interface values and proven against a vault (stdlib).

gocryptfs keeps both derived keys of a mounted vault behind Go interfaces:
``CryptoCore.AEADCipher`` (``cipher.AEAD``, the CONTENT key) and ``EMECipher`` ->
``cipher.Block`` (the EME FILENAME key, AES-256). :mod:`go_itab` turns the wanted
(interface, concrete) itabs into needles and finds the interface words; this module follows
each data pointer to the key and proves it with :mod:`..linux.secrets.gocryptfs_vault`.

Wanted itabs (matched on the runtime type strings, which carry the package NAME, not the
import path, so they survive Go's internal package moves)
--------------------------------------------------------------------------------------------
* ``cipher.AEAD`` whose concrete type contains ``xchacha20poly1305`` -> ``xchacha`` content key:
  the 32 key bytes are at the data pointer (``chacha20poly1305.xchacha20poly1305{key}``).
* ``cipher.AEAD`` whose concrete type contains ``gcm`` (``*aes.gcmAsm``, ``*cipher.gcm``,
  ``*gcm.GCM``, ...) -> ``aes-gcm`` content key;
* ``cipher.Block`` whose concrete type names ``aes`` (``*aes.aesCipherGCM``, ``*aes.Block``,
  ...) -> the EME filename key.

AES keys are recovered from a 240-byte AES-256 key schedule, never from 32 loose bytes. The
hop from the object to its schedule differs between Go releases (Go 1.22 amd64: data word 0
is ``ks []uint32`` / ``enc []uint32``; Go 1.24+ keeps ``[60]uint32`` inline), so it is NOT
hard-coded: the target of each of the first :data:`POINTER_WORDS` pointer-looking words of
the object (offset 0), then a bounded window at the data pointer, then windows at those
targets and one level deeper, are scanned in 4-byte steps. A cheap XOR prefilter (``w[i] = w[i-1] ^ w[i-8]`` of an encryption schedule,
the InvMixColumns image of it in an equivalent-inverse one; byte order does not matter for
XOR) picks the offsets that :func:`gocryptfs_vault.aes_key_from_schedule` then decides
exactly, in any of its four encodings (a re-expanded schedule must reproduce all 240 bytes).

Proof (per deduplicated key, against every vault given)
-------------------------------------------------------
* EME (AES keys): :func:`gocryptfs_vault.check_names` on the vault root's encrypted names ->
  ``proven`` / ``rejected`` / ``undecided`` (evidence bits, see that module).
* content: the vault's block 0 opened with the key (AES-GCM for an AES key on an aes-gcm
  vault, XChaCha20-Poly1305 for an xchacha key on an xchacha vault); a valid tag proves it.
  AES-SIV vaults are not supported (the key is 64 bytes and is not found here).

Verdicts: ``oracle:gocryptfs-eme-names`` / ``oracle:gocryptfs-content`` (Detail names the
vault), ``rejected`` only when a vault was given and every applicable check on every vault
rejected the key, else ``unverified`` (Detail says why: no vault, undecided, no applicable
check). A non-Go process or one without the module gives zero rows and a ``reason``.
"""
import os
import struct
import time
from collections import namedtuple

from ..linux.secrets import aes, chacha
from ..linux.secrets import gocryptfs_vault as gv
from . import go_itab

PROVEN_EME = "oracle:gocryptfs-eme-names"
PROVEN_CONTENT = "oracle:gocryptfs-content"
REJECTED = "rejected"
UNVERIFIED = "unverified"
PROVEN = (PROVEN_EME, PROVEN_CONTENT)

ROLE_CONTENT = "content"
ROLE_EME = "eme-names"
CIPHER_GCM = "aes-gcm"
CIPHER_XCHACHA = "xchacha"
CIPHER_AES = "aes"

#: Bytes scanned for a schedule at the data pointer (Go 1.24+ keeps it inline).
DATA_WINDOW = 512
#: Bytes scanned for a schedule at each followed pointer.
POINTER_WINDOW = 256
#: Pointer-looking words of an object that are followed, per level.
POINTER_WORDS = 8
#: Levels of pointers followed below the data pointer.
POINTER_DEPTH = 2
KEY_LEN = gv.AES256_KEY_LEN
SCHEDULE_LEN = gv.AES256_SCHEDULE_LEN

Candidate = namedtuple("Candidate", "key role cipher iface concrete word_va key_va encoding")
Vault = namedtuple("Vault", "path info cipher block0 reason")
Analysis = namedtuple("Analysis", "rows stats reason")


class Row(object):
    """One deduplicated key: where it was found, its role hint and the proof outcome."""

    def __init__(self, candidate):
        self.candidate = candidate
        self.copies = [candidate.word_va]
        self.proven = UNVERIFIED
        self.role = candidate.role
        self.vault = None
        self.detail = ""

    def __getattr__(self, name):
        if name == "candidate":
            raise AttributeError(name)
        return getattr(self.candidate, name)

    def as_dict(self, with_key):
        return {"role": self.role, "role_hint": self.candidate.role, "cipher": self.cipher,
                "interface": self.iface, "concrete": self.concrete, "address": self.word_va,
                "key_address": self.key_va, "encoding": self.encoding, "copies": self.copies,
                "proven": self.proven, "vault": self.vault, "detail": self.detail,
                "key": self.key.hex() if with_key else None}


# --------------------------------------------------------------------------- itabs


def classify(iface, concrete):
    """``(role hint, cipher)`` of a wanted (interface, concrete) itab, else None."""
    name = concrete.lstrip("*").lower()
    if iface == "cipher.AEAD":
        if "xchacha20poly1305" in name:
            return ROLE_CONTENT, CIPHER_XCHACHA
        if "gcm" in name:
            return ROLE_CONTENT, CIPHER_GCM
    elif iface == "cipher.Block" and "aes" in name:
        return ROLE_EME, CIPHER_AES
    return None


def wanted(iface, concrete):
    """The :func:`go_itab.itabs_named` predicate of :func:`classify`."""
    return classify(iface, concrete) is not None


# --------------------------------------------------------------------------- keys


def schedule_shaped(blob, offset=0):
    """Cheap test: the 240 bytes at *offset* satisfy the AES-256 schedule XOR relations."""
    w = struct.unpack_from("<16I", blob, offset)
    if w[0] == w[1] == w[2] == w[3]:
        return False  # zero / constant fill satisfies every XOR relation
    enc = w[9] == w[8] ^ w[1] and w[10] == w[9] ^ w[2] and w[11] == w[10] ^ w[3]
    dec = w[5] == w[4] ^ w[13] and w[6] == w[5] ^ w[14] and w[7] == w[6] ^ w[15]
    return enc or dec


def _schedule_in(memory, va, size):
    """``(key, key VA, encoding)`` of the first schedule in ``[va, va + size)``, else None."""
    data = memory.read(va, size + SCHEDULE_LEN)
    if data is None:
        data = memory.read(va, SCHEDULE_LEN)
        if data is None:
            return None
    for offset in range(0, len(data) - SCHEDULE_LEN + 1, 4):
        if schedule_shaped(data, offset):
            found = gv.aes_key_from_schedule(aes, data[offset:offset + SCHEDULE_LEN])
            if found is not None:
                return found[0], va + offset, found[1]
    return None


def _pointers(memory, va):
    """Targets of the first :data:`POINTER_WORDS` readable, 8-aligned pointer words at *va*."""
    raw = memory.read(va, 8 * POINTER_WORDS) or b""
    words = struct.unpack("<%dQ" % (len(raw) // 8), raw[:len(raw) - len(raw) % 8])
    return [w for w in words if w and w % 8 == 0 and memory.readable(w)]


def aes_schedule_key(memory, data_ptr):
    """``(key, key VA, encoding)`` of the AES-256 schedule an AES object leads to, else None.

    Most specific first: a schedule exactly at a pointer of the object (a ``[]uint32`` slice),
    then the data pointer window (inline arrays), then followed pointers' windows, breadth
    first (see the module doc) -- so a neighbour's schedule inside a window loses to the
    object's own pointer."""
    for target in _pointers(memory, data_ptr):
        found = _schedule_in(memory, target, 0)
        if found is not None:
            return found
    found = _schedule_in(memory, data_ptr, DATA_WINDOW)
    level, seen = [data_ptr], {data_ptr}
    for _ in range(POINTER_DEPTH):
        if found is not None:
            return found
        targets = []
        for va in level:
            for target in _pointers(memory, va):
                if target not in seen:
                    seen.add(target)
                    targets.append(target)
        for target in targets:
            found = _schedule_in(memory, target, POINTER_WINDOW)
            if found is not None:
                return found
        level = targets
    return found


def xchacha_key(memory, data_ptr):
    """``(key, key VA, "key")``: the 32 bytes at the data pointer, None if blank/unreadable."""
    raw = memory.read(data_ptr, KEY_LEN)
    if raw is None or len(set(raw)) < 8:
        return None
    return raw, data_ptr, "key"


def candidates(memory, values):
    """One :class:`Candidate` per interface value whose key could be extracted."""
    found = []
    for value in values:
        role, cipher = classify(value.iface, value.concrete)
        if cipher == CIPHER_XCHACHA:
            key = xchacha_key(memory, value.data_ptr)
        else:
            key = aes_schedule_key(memory, value.data_ptr)
        if key is not None:
            found.append(Candidate(key[0], role, cipher, value.iface, value.concrete,
                                   value.word_va, key[1], key[2]))
    return found


def dedup(cands):
    """One :class:`Row` per distinct key (first word VA kept, the others as copies)."""
    rows = {}
    for cand in cands:
        row = rows.get(cand.key)
        if row is None:
            rows[cand.key] = Row(cand)
        else:
            row.copies.append(cand.word_va)
    return list(rows.values())


# --------------------------------------------------------------------------- vaults


def load_vault(path):
    """A :class:`Vault` of a host cipher directory (``reason`` set when unusable)."""
    if not os.path.isdir(path):
        return Vault(path, None, None, None, "not a directory")
    info = gv.read_vault_dir(path)
    cipher = gv.cipher_of_flags(info["flags"])
    notes = [] if info["flags"] is not None else ["no gocryptfs.conf (aes-gcm, Raw64 assumed)"]
    block0 = None
    if cipher == "aes-siv":
        notes.append("aes-siv content: not supported")
    elif info["content_file"] is None:
        notes.append("no content file with data")
    else:
        size = gv.FILE_HEADER_LEN + gv.MAX_NONCE_LEN + gv.BLOCK_PLAINTEXT_MAX + gv.TAG_LEN
        try:
            with open(info["content_file"], "rb") as handle:
                data = handle.read(size)
            block0 = gv.content_block0(data, gv.nonce_len_of(cipher, info["flags"]))
        except (OSError, ValueError) as err:
            notes.append("content file unusable: %s" % err)
    if info["diriv"] is None or not info["names"]:
        notes.append("no diriv/encrypted names in the root")
    return Vault(path, info, cipher, block0, "; ".join(notes))


def _eme_check(row, vault):
    info = vault.info
    if info["diriv"] is None or not info["names"]:
        return "undecided", "eme: no names"
    pair = gv.aes_block_pair(aes, row.key)
    result = gv.check_names(pair[0], pair[1], info["diriv"], info["names"], info["raw64"])
    return result["status"], "eme: %s (%d name(s), %.0f bits)" % (
        result["status"], result["checked"], result["bits"])


def _content_check(row, vault):
    """``(status, note)`` of the block-0 open, or None when the key's cipher does not apply."""
    if vault.cipher == "aes-siv":
        return "unsupported", "content: aes-siv not supported"
    if (row.cipher == CIPHER_XCHACHA) != (vault.cipher == CIPHER_XCHACHA):
        return None
    if vault.block0 is None:
        return "undecided", "content: no block 0"
    decrypt = chacha.xchacha20_poly1305_decrypt if vault.cipher == CIPHER_XCHACHA \
        else aes.gcm_decrypt
    plain = gv.prove_content_key(decrypt, vault.block0, row.key)
    status = "proven" if plain is not None else "rejected"
    return status, "content(%s): %s" % (vault.cipher, status)


def checks(row, vault):
    """``[(kind, status, note)]`` of every check that applies to *row*'s key on *vault*."""
    if vault.info is None:
        return []
    found = []
    if row.cipher != CIPHER_XCHACHA:
        found.append((ROLE_EME,) + _eme_check(row, vault))
    content = _content_check(row, vault)
    if content is not None:
        found.append((ROLE_CONTENT,) + content)
    return found


def prove(row, vaults):
    """Set ``proven`` / ``role`` / ``vault`` / ``detail`` of *row* from every vault."""
    notes, statuses = [], []
    for vault in vaults:
        results = checks(row, vault)
        statuses.extend(status for _, status, _ in results)
        notes.append("%s: %s" % (vault.path, ", ".join(n for _, _, n in results) or (
            vault.reason or "no applicable check")))
        for kind, status, _ in results:
            if status == "proven" and row.proven == UNVERIFIED:
                row.proven = PROVEN_EME if kind == ROLE_EME else PROVEN_CONTENT
                row.role, row.vault = kind, vault.path
    if row.proven in PROVEN:
        hint = "" if row.role == row.candidate.role else " (hint was %s)" % row.candidate.role
        row.detail = "; ".join(notes) + hint
    elif statuses and all(status == "rejected" for status in statuses):
        row.proven = REJECTED
        row.detail = "every check rejected it; " + "; ".join(notes)
    elif not vaults:
        row.detail = "no --vault given; schedule-consistent key only" if \
            row.encoding != "key" else "no --vault given; 32 bytes at the data pointer"
    else:
        row.detail = ("not proven: " + "; ".join(notes)) if notes else "no applicable check"
    return row


# --------------------------------------------------------------------------- driver


def analyze(memory, readonly_ranges=None, writable_ranges=None, vaults=()):
    """:class:`Analysis` of one process (a :class:`go_itab.SegmentMemory`).

    *vaults* are host cipher-directory paths or :class:`Vault` records.
    """
    began = time.time()
    stats = {}
    module, reason = go_itab.find_module_or_reason(memory, readonly_ranges, writable_ranges)
    stats["t_module"] = round(time.time() - began, 3)
    if module is None:
        return Analysis([], stats, reason)
    stats.update(module="%#x" % module.va, layout=module.layout, itabs_total=len(module.itabs))
    mark = time.time()
    itabs = go_itab.itabs_named(memory, module, wanted)
    values = go_itab.interface_values(memory, module, itabs, writable_ranges)
    stats.update(itabs=len(itabs), values=len(values), t_values=round(time.time() - mark, 3))
    mark = time.time()
    rows = dedup(candidates(memory, values))
    stats.update(keys=len(rows), t_keys=round(time.time() - mark, 3))
    mark = time.time()
    loaded = [v if isinstance(v, Vault) else load_vault(v) for v in vaults or ()]
    for row in rows:
        prove(row, loaded)
    stats["t_proof"] = round(time.time() - mark, 3)
    if not itabs:
        reason = "Go module found, but no wanted cipher.AEAD / cipher.Block itab"
    elif not rows:
        reason = "%d interface value(s), no key extracted" % len(values)
    return Analysis(rows, stats, reason)


__all__ = ["analyze", "classify", "wanted", "candidates", "dedup", "load_vault", "checks",
           "prove", "aes_schedule_key", "xchacha_key", "schedule_shaped", "Analysis",
           "Candidate", "Row", "Vault", "PROVEN_EME", "PROVEN_CONTENT", "REJECTED",
           "UNVERIFIED"]

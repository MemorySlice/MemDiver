"""Find AES encryption key schedules in raw memory and pair them the way dm-crypt keeps them.

Used by ``linux.dmcrypt --nosymbols``: when the device-mapper structures cannot be walked, the
volume keys are still in physical memory as the ``key_enc`` schedules of the cipher transforms
(``struct crypto_aes_ctx``).  This module does the symbol-free part:

* ``confirmed_schedules`` -- ``candidate_offsets`` + the full-schedule confirmation
  (``schedule_key_at``) with the caller's ``aes`` module; the one AES key-schedule search
  behind ``linux.dmcrypt`` (ctx scan) and ``memdiver.ssh`` (process memory).
* ``candidate_offsets`` -- a stdlib-only, chunk-at-a-time prefilter for schedule starts.  The
  first derived schedule word obeys ``w[Nk] = w[0] ^ SubWord(RotWord(w[Nk-1])) ^ Rcon[1]``;
  bytes 0..2 of that relation are evaluated for EVERY offset at once as one big-integer XOR of
  three shifted copies of the buffer (one through ``bytes.translate(SBOX)``) and the offsets
  whose result reads ``01 00 00`` are found with ``re``; byte 3 is checked per hit.  All work
  is done by C loops inside CPython, so a 16 MiB chunk costs a few tens of milliseconds per key
  size.  The caller confirms every hit with the full schedule (a 2**-24 prefilter is not a
  proof).
* ``pair_xts`` -- XTS keeps two schedules (data + tweak) a FIXED distance apart inside one
  driver context (x86 AES-NI ``aesni_xts_ctx``: tweak @0, data @496; arm64 CE
  ``crypto_aes_xts_ctx``: data @0, tweak @488); the distances come from the caller.
* ``pair_essiv`` -- ESSIV keeps the data key and an IV key that is ``hash(data key)``.
* ``build_candidates`` -- de-duplicated candidate keys (copies of one key in several places
  count once), and the schedules no pair used.

Every hit and candidate carries its block ``cipher`` (default ``"aes"``): the pairing and the
de-duplication also serve keys recovered from Serpent / Twofish contexts, which never pair
across ciphers.

Self-contained like every module in this directory: stdlib only at module level, no sibling
or relative import, no ``__file__``; ``backend()`` is always ``"pure-python"`` (the numpy
accelerator lives in the plugin, which imports MemDiver lazily).
"""

import array
import hashlib
import re
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, NamedTuple, Optional, Sequence, Tuple

AES_KEY_LENGTHS = (32, 24, 16)  # longest first: the caller's confirmation prefers it
_WORD_TYPECODE = "I" if array.array("I").itemsize == 4 else "L"
ESSIV_HASHES = ("sha256",)  # the IV key is the digest, so it must be a valid AES key length
_AESSCAN_PATTERN = re.compile(b"\x01\x00\x00")


def backend() -> str:
    """Always ``"pure-python"``: the prefilter needs nothing beyond the standard library."""
    return "pure-python"


# --------------------------------------------------------------------------- prefilter


def candidate_offsets(image: bytes, sbox: bytes, key_lengths: Sequence[int] = AES_KEY_LENGTHS,
                      stride: int = 4) -> List[Tuple[int, int]]:
    """``(offset, key_length)`` of every place in ``image`` whose first derived schedule word
    is consistent with the key words before it, offsets a multiple of ``stride``.

    ``image`` is the little-endian byte image of the schedule words (on a big-endian kernel
    the caller swaps each word first); ``sbox`` is the 256-byte AES S-box.
    """
    data = bytes(image)
    subbed = data.translate(sbox)
    found = []
    for key_len in key_lengths:
        width = len(data) - key_len - 3  # T[o] needs data[o + key_len + 2]; byte 3 one more
        if width <= 0:
            continue
        shift = key_len - 3
        mixed = (int.from_bytes(data[:width], "big")
                 ^ int.from_bytes(subbed[shift:shift + width], "big")
                 ^ int.from_bytes(data[key_len:key_len + width], "big")).to_bytes(width, "big")
        for match in _AESSCAN_PATTERN.finditer(mixed):
            offset = match.start()
            if offset % stride == 0 and _aesscan_byte3_ok(data, sbox, offset, key_len):
                found.append((offset, key_len))
    return sorted(found)


def _aesscan_byte3_ok(data: bytes, sbox: bytes, offset: int, key_len: int) -> bool:
    """Byte 3 of the first derived word: ``w0[3] ^ S[w(Nk-1)[0]] == w(Nk)[3]``."""
    return data[offset + 3] ^ sbox[data[offset + key_len - 4]] == data[offset + key_len + 3]


def first_word_ok(image: bytes, sbox: bytes, offset: int, key_len: int) -> bool:
    """The prefilter of ``candidate_offsets`` at ONE offset (for offsets another finder proposed)."""
    if offset < 0 or offset + key_len + 4 > len(image):
        return False
    last = offset + key_len - 4
    nxt = offset + key_len
    return (image[offset] ^ sbox[image[last + 1]] ^ 1 == image[nxt]
            and image[offset + 1] ^ sbox[image[last + 2]] == image[nxt + 1]
            and image[offset + 2] ^ sbox[image[last + 3]] == image[nxt + 2]
            and _aesscan_byte3_ok(image, sbox, offset, key_len))


# --------------------------------------------------------------------------- confirmation
#
# The AES primitives are the CALLER's ``aes`` module (``expand_key`` + ``SBOX``), passed in the
# way ``keyscan.scan(aes=...)`` receives it: this module imports no sibling.


def schedule_key_at(image: bytes, offset: int, key_len: int, aes) -> Optional[bytes]:
    """The ``key_len``-byte key at ``offset`` when ``image`` holds its whole expanded schedule
    there (``aes.expand_key(key)`` byte for byte), else None."""
    key = image[offset:offset + key_len]
    if len(key) != key_len:
        return None
    schedule = aes.expand_key(key)
    return key if image[offset:offset + len(schedule)] == schedule else None


def confirmed_schedules(image: bytes, aes, key_lengths: Sequence[int] = AES_KEY_LENGTHS,
                        stride: int = 4) -> List[Tuple[int, bytes]]:
    """``(offset, key)`` of every schedule in ``image`` (the little-endian word image): each
    ``candidate_offsets`` hit confirmed by the full schedule.  Ascending offset; at one offset,
    the keys in ``key_lengths`` order.  Overlapping schedules are all reported: a caller that
    consumes a schedule's bytes skips the offsets it covers itself."""
    found = []
    for offset, key_len in sorted(candidate_offsets(image, aes.SBOX, key_lengths, stride),
                                  key=lambda hit: (hit[0], key_lengths.index(hit[1]))):
        key = schedule_key_at(image, offset, key_len, aes)
        if key is not None:
            found.append((offset, key))
    return found


def swap_words(data: bytes) -> bytes:
    """``data``'s u32 words with their bytes reversed (a big-endian schedule image to the
    little-endian one); a trailing partial word is dropped."""
    words = array.array(_WORD_TYPECODE, data[:len(data) - len(data) % 4])
    words.byteswap()
    return words.tobytes()


# --------------------------------------------------------------------------- pairing


class ScheduleHit(NamedTuple):
    """One confirmed schedule: where it is, its key, and whether the whole kernel
    ``crypto_aes_ctx`` (``key_enc || key_dec || key_length``) matched (O1)."""

    address: int
    key: bytes
    full_ctx: bool
    cipher: str = "aes"


class XtsLayout(NamedTuple):
    """Two schedules ``distance`` bytes apart in one driver context.

    ``first_role`` is the role of the LOWER address (``data`` or ``tweak``); ``order_known``
    is False for a layout that only says "adjacent" (the half order is then a guess).
    """

    distance: int
    first_role: str
    name: str
    order_known: bool = True


@dataclass
class Candidate:
    """A candidate volume key built from schedules found in memory.

    ``kind`` is ``xts`` (data || tweak), ``essiv`` (the data key; the IV key is its hash) or
    ``single``.  ``addresses`` are the schedule addresses of the first copy (data first);
    ``copies`` counts every place the same key was found the same way.
    """

    kind: str
    key: bytes
    layout: str
    addresses: Tuple[int, ...]
    order_known: bool = True
    o1_full: bool = False
    copies: int = 1
    extra: Dict[str, str] = field(default_factory=dict)
    cipher: str = "aes"


def pair_xts(hits: Sequence[ScheduleHit], layouts: Iterable[XtsLayout]) -> List[Candidate]:
    """XTS candidates: two same-length schedules exactly ``layout.distance`` apart."""
    by_address = {hit.address: hit for hit in hits}
    found = []
    layouts = list(layouts)
    for low in sorted(hits):
        for layout in layouts:
            high = by_address.get(low.address + layout.distance)
            if high is None or len(high.key) != len(low.key) or high.cipher != low.cipher:
                continue
            data, tweak = (low, high) if layout.first_role == "data" else (high, low)
            found.append(Candidate("xts", data.key + tweak.key, layout.name, (data.address, tweak.address),
                                   layout.order_known, data.full_ctx and tweak.full_ctx, cipher=data.cipher))
    return found


def pair_essiv(hits: Sequence[ScheduleHit], hash_names: Sequence[str] = ESSIV_HASHES) -> List[Candidate]:
    """ESSIV candidates: a schedule whose key hashes to the key of another schedule."""
    by_key: Dict[Tuple[str, bytes], List[ScheduleHit]] = {}
    for hit in hits:
        by_key.setdefault((hit.cipher, hit.key), []).append(hit)
    found = []
    for data in sorted(hits):
        for name in hash_names:
            ivs = by_key.get((data.cipher, hashlib.new(name, data.key).digest()), [])
            if ivs:
                found.append(Candidate("essiv", data.key, "essiv:" + name, (data.address, ivs[0].address),
                                       True, data.full_ctx and ivs[0].full_ctx, extra={"hash": name},
                                       cipher=data.cipher))
    return found


def _aesscan_dedup(candidates: Iterable[Candidate]) -> List[Candidate]:
    """One candidate per ``(cipher, kind, key)``: the first found, counting its copies."""
    unique: Dict[Tuple[str, str, bytes], Candidate] = {}
    for candidate in candidates:
        identity = (candidate.cipher, candidate.kind, candidate.key)
        known = unique.get(identity)
        if known is None:
            unique[identity] = candidate
        else:
            known.copies += 1
            known.o1_full = known.o1_full or candidate.o1_full
            known.order_known = known.order_known or candidate.order_known
    return list(unique.values())


def build_candidates(hits: Sequence[ScheduleHit], layouts: Iterable[XtsLayout],
                     hash_names: Sequence[str] = ESSIV_HASHES) -> Tuple[List[Candidate], List[Candidate]]:
    """``(paired, singles)``: de-duplicated XTS + ESSIV candidates (known half order first),
    and one ``single`` candidate per distinct key of every schedule no pair used."""
    paired = pair_xts(hits, layouts) + pair_essiv(hits, hash_names)
    used = {address for candidate in paired for address in candidate.addresses}
    singles = [Candidate("single", hit.key, "single", (hit.address,), True, hit.full_ctx, cipher=hit.cipher)
               for hit in sorted(hits) if hit.address not in used]
    paired = _aesscan_dedup(paired)
    paired.sort(key=lambda c: (not c.order_known, c.addresses))
    return paired, _aesscan_dedup(singles)


def swap_halves(key: bytes) -> bytes:
    half = len(key) // 2
    return key[half:] + key[:half]


def key_variants(candidate: Candidate) -> List[bytes]:
    """The keys a candidate may stand for: itself, and its swapped halves when the XTS half
    order is unknown."""
    if candidate.kind == "xts" and not candidate.order_known:
        return [candidate.key, swap_halves(candidate.key)]
    return [candidate.key]


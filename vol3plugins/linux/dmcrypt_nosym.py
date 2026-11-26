"""``linux.dmcrypt --nosymbols``: dm-crypt volume keys from the physical layer alone.

Used when the device-mapper structures cannot be walked (no symbol table, no dm_mod
symbols, no ``crypt_config`` offsets).  One pass over the physical layer finds every AES
encryption key schedule (``struct crypto_aes_ctx.key_enc``), every Serpent / Twofish kernel
context (``struct serpent_ctx`` / ``struct twofish_ctx``, inverted to its key) and every LUKS
magic / LUKS2 JSON start; the AES schedules are paired the way dm-crypt keeps them (XTS
data/tweak, ESSIV data/IV key) and each pair is offered to the resident LUKS headers.  A LUKS
digest match (O2) is the only way to ``proven``; every other pair is ``unverified:nosymbols``.
O3 is not attempted: it needs the backing device's page cache, which only the walk reaches.

Serpent / Twofish XTS has no fixed pairing distance: x86 v6.8 has no serpent/twofish XTS glue,
so ``xts(serpent)`` is the generic ``crypto/xts.c`` template whose data key (child ``ecb``
skcipher) and tweak key (``crypto_cipher``) live in two separate tfm allocations.  Those keys
are therefore paired only against a resident LUKS header of that cipher: every two recovered
keys of half the volume key size, both half orders, one PBKDF2 (O2) each, nearest first.

The plugin (``dmcrypt.DmCrypt``) imports this module lazily: it imports ``dmcrypt`` itself.
"""

import array
import functools
import logging
import operator
import os
import struct
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterator, List, NamedTuple, Optional, Sequence, Tuple, Union

from volatility3.framework import interfaces, renderers
from volatility3.framework.renderers import format_hints

from .dmcrypt import (AES_CTX_SIZE, LUKS_SCAN_NEEDLES, NONE, O3_NA, PROVEN, UNVERIFIED, LuksIndex, Verdict,
                      _schedule_at, build_luks_index, proof_label, prove_o2)
from .kernel_common import SafeReader
from .secrets import aes, aes_scan, luks, serpent, twofish
from .secrets import offsets as dm_offsets

vollog = logging.getLogger(__name__)

NOSYM_STRIDE = 4  # crypto_aes_ctx.key_enc is a u32 array: its start is 4-byte aligned
NOSYM_OVERLAP = 1024  # bytes read twice per scan chunk: a 484-byte ctx starting in the chunk
NOSYM_MAX_SCHEDULES = 200000  # confirmed schedules kept per scan (each ~200 bytes of RAM)
NOSYM_MAX_O2_TRIES = 64  # key variants (one LUKS PBKDF2 each) tried per resident LUKS UUID
NOSYM_SOURCE = "phys-schedule"
NOSYM_UNVERIFIED = "unverified:nosymbols"
# The tfm ctx (``crypto_tfm.__crt_ctx``) is CRYPTO_MINALIGN (= ARCH_KMALLOC_MINALIGN, 8 on x86-64
# and arm64 since v6.5) aligned inside a slab object, so every context starts 8-byte aligned.
# The scan tests every 4-byte offset anyway (the u32 alignment of the ctx words): the
# lane-parallel prefilters below evaluate every word position at once, so the finer step is
# nearly free and also covers a ctx embedded at a 4-aligned offset of some driver struct.
NOSYM_CTX_STRIDE = 4
NOSYM_CTX_CACHE = 4096  # recovered contexts remembered per scan (copies are inverted once)
NOSYM_SEPARATE_TFMS = "separate-tfms"  # layout name of a crypto/xts.c data/tweak pair
_NO_PAGE_CACHE = ("n/a", "nosymbols: no page cache", "")


# --------------------------------------------------------------------------- the scan


def nosym_xts_layouts() -> List[aes_scan.XtsLayout]:
    """XTS schedule pairs to look for: every two-slot data/tweak driver ctx of
    ``AES_CTX_LAYOUTS`` (x86 AES-NI 496, arm64 CE 488) plus two packed ``crypto_aes_ctx``
    (``adjacent``, 484 bytes apart, half order unknown)."""
    layouts: Dict[Tuple[int, str], aes_scan.XtsLayout] = {}
    for driver, (_alignment, slots) in sorted(dm_offsets.AES_CTX_LAYOUTS.items()):
        roles = dict(slots)
        if set(roles) != {"data", "tweak"}:
            continue
        low_role = min(slots, key=lambda slot: slot[1])[0]
        distance = abs(roles["data"] - roles["tweak"])
        layouts.setdefault((distance, low_role), aes_scan.XtsLayout(distance, low_role, driver))
    layouts.setdefault((AES_CTX_SIZE, "data"), aes_scan.XtsLayout(AES_CTX_SIZE, "data", "adjacent", False))
    return sorted(layouts.values())


def _stdlib_schedule_offsets(image: bytes, stride: int) -> List[int]:
    return sorted({offset for offset, _len in aes_scan.candidate_offsets(image, aes.SBOX, stride=stride)})


def _numpy_or_none() -> Any:
    """numpy, unless unavailable or disabled by ``MEMDIVER_PUREPY_CRYPTO=1``."""
    if os.environ.get("MEMDIVER_PUREPY_CRYPTO", "").strip().lower() in ("1", "true", "yes", "on"):
        return None
    try:
        import numpy
    except Exception:  # ImportError, or a broken numpy: the stdlib prefilters give the same hits
        return None
    return numpy


def numpy_schedule_finder() -> Optional[Callable[[bytes, int], List[int]]]:
    """MemDiver's vectorised ``find_aes_schedules`` as an offset finder, when importable and
    not disabled by ``MEMDIVER_PUREPY_CRYPTO=1``; else None (the stdlib prefilter is used)."""
    if _numpy_or_none() is None:
        return None
    try:
        from memdiver.algorithms.keyfinders.aes_schedule import find_aes_schedules as np_find
    except Exception:  # ImportError, or a broken numpy: the stdlib path gives the same hits
        return None

    def offsets(image: bytes, stride: int) -> List[int]:
        matches = np_find(image, key_bits=(128, 192, 256), orientations=("forward",),
                          byte_orders=("natural",), stride=stride, min_confidence=0.99)
        return sorted({match.offset for match in matches})
    return offsets


_WORD_TYPECODE = "I" if array.array("I").itemsize == 4 else "L"


def le_word_image(data: bytes, byteorder: str) -> bytes:
    """Return the schedule words as little-endian bytes.

    For big-endian input, swap each complete 32-bit word and omit
    any partial word. Little-endian input passes through.
    """
    if byteorder == "little":
        return data
    words = array.array(_WORD_TYPECODE, data[:len(data) - len(data) % 4])
    words.byteswap()
    return words.tobytes()


class NeedleHit(NamedTuple):
    """A LUKS magic / LUKS2 JSON start found by the same pass."""

    address: int
    needle: bytes


def find_needles(data: bytes, needles: Sequence[bytes], limit: int) -> List[Tuple[int, bytes]]:
    """``(offset, needle)`` of every non-overlapping occurrence starting before ``limit``,
    in offset order (what ``MultiStringScanner`` reports for needles that cannot overlap)."""
    found = []
    for needle in needles:
        position = data.find(needle)
        while 0 <= position < limit:
            found.append((position, needle))
            position = data.find(needle, position + len(needle))
    return sorted(found)


# --------------------------------------------------------------------------- Serpent / Twofish


def _lane_count(image: bytes, limit: int, words_needed: int) -> int:
    """Word positions to test: 4-aligned offsets below ``limit`` with ``words_needed`` words."""
    return max(0, min(len(image) // 4 - words_needed + 1, -(-limit // 4)))


def _zero_positions(data: bytes) -> List[int]:
    found, position = [], data.find(0)
    while position >= 0:
        found.append(position)
        position = data.find(0, position + 1)
    return found


# Serpent: ``serpent_ctx.expkey`` holds the subkeys K_g = S_{(3-g) mod 8}(w_4g..w_4g+3) of the
# prekeys w_i = rol32(w_{i-8} ^ w_{i-5} ^ w_{i-3} ^ w_{i-1} ^ PHI ^ i, 11).  The S-boxes are
# bitsliced (bit column j of the four words in, bit column j out), so inverting them is pure
# AND/XOR on whole words: the prefilter evaluates recurrence i = 8 -- the 12 ctx words at
# every word position at once, as numpy arrays or as lane-packed Python ints -- a 32-bit filter
# that ``serpent.looks_like_ctx`` (128 bits) and ``serpent.key_from_ctx`` (3968 bits) confirm.
_SERPENT_EQ8_CONST = serpent.PHI ^ 8
_SERPENT_PREFILTER_WORDS = 12


def _serpent_prekey_bits(words: Sequence[Any], group: int, bits: Sequence[int], ones: Any) -> List[Any]:
    """Prekeys ``w_4g+bit`` for ``bit`` in ``bits``: the inverse setkey S-box of group ``group``
    as its algebraic normal form over the four subkey word streams ``words``."""
    anf = serpent.inverse_subkey_anf(group)
    monomials: Dict[int, Any] = {0: ones}

    def monomial(mask: int) -> Any:
        if mask not in monomials:
            low = mask & -mask
            monomials[mask] = (words[low.bit_length() - 1] if mask == low
                               else monomial(low) & monomial(mask ^ low))
        return monomials[mask]
    return [functools.reduce(operator.xor, map(monomial, anf[bit])) for bit in bits]


def _serpent_eq8_mixed(words: Sequence[Any], ones: Any, const: Any) -> Any:
    """``w0 ^ w3 ^ w5 ^ w7 ^ PHI ^ 8`` from ctx words 0..7 (recurrence i = 8 before the rol)."""
    w0, w3 = _serpent_prekey_bits(words[0:4], 0, (0, 3), ones)
    w5, w7 = _serpent_prekey_bits(words[4:8], 1, (1, 3), ones)
    return w0 ^ w3 ^ w5 ^ w7 ^ const


def _serpent_eq8_w8(group2: Sequence[Any], ones: Any) -> Any:
    """Prekey ``w8`` from ctx words 8..11 (subkey group 2)."""
    return _serpent_prekey_bits(group2, 2, (0,), ones)[0]


_NP_BLOCK = 1 << 16  # word positions per numpy block (keeps the temporaries in cache)


def _np_serpent_byte_filter(np: Any, planes: Sequence[Any], start: int, end: int) -> Any:
    """Stage 1, 8 bits of recurrence i = 8 on byte planes: bits 0..7 of the mixed words
    rotate into ``w8`` bits 11..18 (bits 3..7 of byte plane 1, bits 0..2 of plane 2)."""
    one = np.uint8(0xFF)
    mixed = _serpent_eq8_mixed([planes[0][start + k:end + k] for k in range(8)], one,
                               np.uint8(_SERPENT_EQ8_CONST & 0xFF))
    w8_b1 = _serpent_eq8_w8([planes[1][start + k:end + k] for k in range(8, 12)], one)
    w8_b2 = _serpent_eq8_w8([planes[2][start + k:end + k] for k in range(8, 12)], one)
    return (((w8_b1 >> np.uint8(3)) == (mixed & np.uint8(0x1F)))
            & ((w8_b2 & np.uint8(7)) == (mixed >> np.uint8(5))))


def np_serpent_offsets(image: bytes, limit: int) -> List[int]:
    """Serpent ctx candidates (4-byte aligned, below ``limit``): an 8-bit byte-plane stage,
    then the full 32-bit recurrence on its survivors (numpy)."""
    import numpy as np  # only called when _numpy_or_none() found it
    count, lanes = len(image) // 4, _lane_count(image, limit, _SERPENT_PREFILTER_WORDS)
    if lanes == 0:
        return []
    by_byte = np.frombuffer(image, np.uint8, count * 4).reshape(-1, 4)
    planes = [np.ascontiguousarray(by_byte[:, b]) for b in range(3)]
    stage1 = [start + np.flatnonzero(_np_serpent_byte_filter(np, planes, start, min(lanes, start + _NP_BLOCK)))
              for start in range(0, lanes, _NP_BLOCK)]
    survivors = np.concatenate(stage1)
    words = np.frombuffer(image, "<u4", count)
    stream = [words[survivors + k] for k in range(_SERPENT_PREFILTER_WORDS)]
    one = np.uint32(0xFFFFFFFF)
    mixed = _serpent_eq8_mixed(stream, one, np.uint32(_SERPENT_EQ8_CONST))
    rolled = (mixed << np.uint32(11)) | (mixed >> np.uint32(21))
    return (survivors[rolled == _serpent_eq8_w8(stream[8:12], one)] * 4).tolist()


def _lanes_of(word: int, lanes: int) -> int:
    return int.from_bytes(struct.pack("<I", word) * lanes, "little")


def int_serpent_offsets(image: bytes, limit: int) -> List[int]:
    """``np_serpent_offsets`` with the stdlib only: word k of every position is one 32-bit
    lane of a big little-endian int, shifted by whole words; AND/XOR stay lane-local."""
    lanes = _lane_count(image, limit, _SERPENT_PREFILTER_WORDS)
    if lanes == 0:
        return []
    packed = int.from_bytes(image[:4 * (lanes + _SERPENT_PREFILTER_WORDS - 1)], "little")
    stream = [packed >> (32 * k) for k in range(_SERPENT_PREFILTER_WORDS)]  # high lanes: masked below
    ones = (1 << (32 * lanes)) - 1
    mixed = _serpent_eq8_mixed(stream, ones, _lanes_of(_SERPENT_EQ8_CONST, lanes))
    rolled = ((mixed << 11) & _lanes_of(0xFFFFF800, lanes)) | ((mixed >> 21) & _lanes_of(0x7FF, lanes))
    diff = (rolled ^ _serpent_eq8_w8(stream[8:12], ones)) & ones
    diff |= diff >> 16
    diff |= diff >> 8  # byte 0 of every lane: the OR of the lane's four bytes
    return [4 * lane for lane in _zero_positions(diff.to_bytes(4 * lanes, "little")[0::4])]


def serpent_key(ctx: bytes) -> Optional[bytes]:
    """The dm-crypt key (16, 24 or 32 bytes) behind a ``serpent_ctx``, or None."""
    for key_len in serpent.KEY_SIZES:  # shortest first: a shorter key's padding is checked
        key = serpent.key_from_ctx(ctx, key_len)
        if key is not None:
            return key
    return None


# Twofish: ``twofish_ctx.s[0]`` is a permutation of the 256 words ``mds[0][q(.)]``, and the low
# byte of such a word fixes the other three.  A position is a candidate when two consecutive
# words are members (48 bits) and differ (no constant fill passes); ``twofish.looks_like_ctx``
# then checks all four S-box rows (only a real row start passes: ~255 candidates per ctx).
_TWOFISH_ROW0 = sorted(struct.unpack_from("<256I", twofish.kernel_ctx(bytes(16))), key=lambda w: w & 0xFF)
_TWOFISH_BYTE_OF = [bytes((w >> (8 * k)) & 0xFF for w in _TWOFISH_ROW0) for k in range(4)]
_TWOFISH_ZERO_FLAG = bytes([1] + [0] * 255)


def np_twofish_offsets(image: bytes, limit: int) -> List[int]:
    """Twofish ctx candidates (4-byte aligned, below ``limit``), numpy."""
    import numpy as np  # only called when _numpy_or_none() found it
    lanes = _lane_count(image, limit, 2)
    if lanes == 0:
        return []
    words = np.frombuffer(image, "<u4", lanes + 1)
    member = words == np.array(_TWOFISH_ROW0, dtype=np.uint32)[words & np.uint32(0xFF)]
    hit = member[:-1] & member[1:] & (words[:-1] != words[1:])
    return (np.flatnonzero(hit) * 4).tolist()


def std_twofish_offsets(image: bytes, limit: int) -> List[int]:
    """``np_twofish_offsets`` with the stdlib only (``bytes.translate`` + big-int XOR)."""
    lanes = _lane_count(image, limit, 2)
    if lanes == 0:
        return []
    size = 4 * lanes
    data = image[:size + 4]
    head = data[:size + 1]
    mismatch = 0
    for k in (1, 2, 3):  # byte k of the word at o must be byte_of[k][byte 0]
        mismatch |= int.from_bytes(head.translate(_TWOFISH_BYTE_OF[k]), "little") ^ int.from_bytes(
            data[k:k + size + 1], "little")
    mismatch |= mismatch >> 32  # ... and so must the next word's
    equal = int.from_bytes((int.from_bytes(data[:size], "little") ^ int.from_bytes(
        data[4:size + 4], "little")).to_bytes(size, "little").translate(_TWOFISH_ZERO_FLAG), "little")
    flags = ((mismatch | equal) & ((1 << (8 * size)) - 1)).to_bytes(size, "little")
    return [4 * lane for lane in _zero_positions(flags[0::4])]


class CtxFinder(NamedTuple):
    """How the scan finds one cipher's kernel contexts and inverts them to keys.

    ``offsets(image, limit)`` proposes ctx starts in the little-endian word image,
    ``looks_like_ctx(image, offset)`` is the cipher module's cheap check and ``recover(ctx)``
    the self-checking inverse (None for memory that is no such context).
    """

    cipher: str
    ctx_size: int
    offsets: Callable[[bytes, int], List[int]]
    looks_like_ctx: Callable[[bytes, int], bool]
    recover: Callable[[bytes], Optional[bytes]]


def nosym_ctx_finders(use_numpy: Optional[bool] = None) -> List[CtxFinder]:
    """The Serpent and Twofish finders (numpy prefilters when available)."""
    fast = _numpy_or_none() is not None if use_numpy is None else use_numpy
    return [CtxFinder(serpent.NAME, serpent.KERNEL_CTX_SIZE, np_serpent_offsets if fast else int_serpent_offsets,
                      serpent.looks_like_ctx, serpent_key),
            CtxFinder(twofish.NAME, twofish.KERNEL_CTX_SIZE, np_twofish_offsets if fast else std_twofish_offsets,
                      twofish.looks_like_ctx, twofish.key_from_ctx)]


class ScheduleScanner(interfaces.layers.ScannerInterface):
    """Yields an ``aes_scan.ScheduleHit`` for every AES encryption schedule in the layer, one
    (with its ``cipher``) for every Serpent / Twofish context of ``ctx_finders``, and a
    ``NeedleHit`` for every occurrence of ``needles`` (one physical pass for all).

    ``finder(image, stride)`` proposes offsets (numpy or the stdlib prefilter); each one is
    confirmed by the full schedule (``_schedule_at``), which also runs O1 on the whole
    ``crypto_aes_ctx``.  A context hit is confirmed by inverting the whole context to its key
    (``CtxFinder.recover``; Serpent/Twofish O1).  Hits in the chunk overlap are left to the
    next chunk; the overlap grows to the largest context only when a finder needs it.
    """

    thread_safe = True

    def __init__(self, byteorder: str = "little", stride: int = NOSYM_STRIDE,
                 finder: Optional[Callable[[bytes, int], List[int]]] = None,
                 needles: Sequence[bytes] = (), ctx_finders: Sequence[CtxFinder] = ()) -> None:
        super().__init__()
        self.overlap = max([NOSYM_OVERLAP] + [f.ctx_size for f in ctx_finders])
        self.byteorder, self.stride = byteorder, stride
        self.finder = finder or _stdlib_schedule_offsets
        self.needles = tuple(needles)
        self.ctx_finders = tuple(ctx_finders)
        self.schedules = True  # cleared once the caller has enough schedules
        self._recovered: Dict[Tuple[str, bytes], Optional[bytes]] = {}

    def __call__(self, data: bytes, data_offset: int) -> Iterator[Union[aes_scan.ScheduleHit, NeedleHit]]:
        data = bytes(data)
        for offset, needle in find_needles(data, self.needles, self.chunk_size):
            yield NeedleHit(data_offset + offset, needle)
        if not self.schedules and not self.ctx_finders:
            return
        image = le_word_image(data, self.byteorder)
        if self.schedules:
            yield from self._schedule_hits(data, image, data_offset)
        for ctx_finder in self.ctx_finders:
            yield from self._ctx_hits(ctx_finder, image, data_offset)

    def _schedule_hits(self, data: bytes, image: bytes, data_offset: int) -> Iterator[aes_scan.ScheduleHit]:
        for offset in self.finder(image, self.stride):
            if offset >= self.chunk_size:
                continue
            hit = _schedule_at(data, image, offset, self.byteorder)
            if hit is not None:
                yield aes_scan.ScheduleHit(data_offset + offset, hit.key, hit.full_ctx)

    def _ctx_hits(self, ctx_finder: CtxFinder, image: bytes, data_offset: int) -> Iterator[aes_scan.ScheduleHit]:
        for offset in ctx_finder.offsets(image, self.chunk_size):
            if offset >= self.chunk_size or not ctx_finder.looks_like_ctx(image, offset):
                continue
            key = self._recover(ctx_finder, image[offset:offset + ctx_finder.ctx_size])
            if key is not None:
                yield aes_scan.ScheduleHit(data_offset + offset, key, True, ctx_finder.cipher)

    def _recover(self, ctx_finder: CtxFinder, ctx: bytes) -> Optional[bytes]:
        """``ctx_finder.recover(ctx)``, once per distinct context (Twofish-256 costs ~1 s)."""
        memo = (ctx_finder.cipher, ctx)
        if memo not in self._recovered:
            if len(self._recovered) >= NOSYM_CTX_CACHE:
                self._recovered.clear()
            self._recovered[memo] = ctx_finder.recover(ctx)
        return self._recovered[memo]


@dataclass
class ScanResult:
    """One pass over the physical layer: schedules, LUKS needle hits and what was scanned."""

    schedules: List[aes_scan.ScheduleHit]
    luks_hits: List[Tuple[int, bytes]]
    backend: str
    size: int
    ctx_keys: List[aes_scan.ScheduleHit] = field(default_factory=list)  # Serpent / Twofish


def scan_physical(context: Any, physical: Any, byteorder: str = "little", max_bytes: int = 0,
                  progress: Optional[Callable] = None) -> ScanResult:
    """Scan up to the requested physical byte limit for schedules, contexts, and LUKS markers."""
    finder = numpy_schedule_finder()
    size = physical.maximum_address - physical.minimum_address + 1
    if max_bytes and max_bytes < size:
        vollog.warning("--nosymbols-max-bytes: scanning %d of %d bytes", max_bytes, size)
        size = max_bytes
    scanner = ScheduleScanner(byteorder, NOSYM_STRIDE, finder, LUKS_SCAN_NEEDLES, nosym_ctx_finders())
    result = ScanResult([], [], "numpy" if finder is not None else "stdlib", size)
    seen, seen_ctx = set(), set()
    for hit in physical.scan(context, scanner, progress_callback=progress,
                             sections=[(physical.minimum_address, size)]):
        if isinstance(hit, NeedleHit):
            result.luks_hits.append((int(hit.address), bytes(hit.needle)))
        elif hit.cipher != "aes":
            if hit.address not in seen_ctx:
                seen_ctx.add(hit.address)
                result.ctx_keys.append(hit)
        elif scanner.schedules and hit.address not in seen:
            seen.add(hit.address)
            result.schedules.append(hit)
            if len(result.schedules) >= NOSYM_MAX_SCHEDULES:
                vollog.warning("--nosymbols: %d schedules found, schedule scan stopped at %#x",
                               len(result.schedules), hit.address)
                scanner.schedules = False
    return result


# --------------------------------------------------------------------------- O2 binding


@dataclass
class LuksTarget:
    """A resident LUKS header the nosymbols mode binds a candidate key to."""

    uuid_hex: str
    address: int
    header: Any
    cipher: str = ""
    kind: str = ""  # xts | essiv | single ('' = a cipher no scan finds keys of: no candidate fits)
    key_bytes: int = 0
    sector_size: Optional[int] = None
    ivmode: str = ""
    block_cipher: str = ""  # aes | serpent | twofish: the scan hits a candidate must come from


NOSYM_CIPHERS = ("aes", serpent.NAME, twofish.NAME)  # block ciphers the scan recovers keys of


def luks_target(uuid_hex: str, address: int, header: Any) -> LuksTarget:
    """The cipher, key size and candidate kind a LUKS header asks for."""
    target = LuksTarget(uuid_hex, address, header)
    try:
        segment = luks.segment_crypto(header)[0]
        spec = luks.parse_cipher_spec(segment["cipher"] or "", segment["key_bytes"])
    except (IndexError, luks.LuksParseError, ValueError, TypeError):
        return target
    target.cipher, target.key_bytes = segment["cipher"] or "", segment["key_bytes"] or 0
    target.sector_size = segment["sector_size"]
    target.ivmode = (spec.ivmode or "") + (":" + spec.ivopts if spec.ivopts else "")
    if spec.cipher in NOSYM_CIPHERS:
        target.block_cipher = spec.cipher
        target.kind = "xts" if spec.chainmode == "xts" else "essiv" if spec.ivmode == "essiv" else "single"
    return target


def luks_targets(index: LuksIndex) -> List[LuksTarget]:
    """One target per resident LUKS UUID (its first parsed header copy)."""
    return [luks_target(uuid_hex, *index.for_uuid(uuid_hex)[0]) for uuid_hex in sorted(index.headers)]


def separate_tfm_pairs(target: LuksTarget, singles: Sequence[aes_scan.Candidate]) -> List[aes_scan.Candidate]:
    """XTS candidates of a cipher whose data and tweak keys live in two separate tfm
    allocations (generic ``crypto/xts.c``: no fixed distance): every two distinct recovered
    keys of ``target``'s cipher and half its key size, nearest addresses first, half order
    unknown (``key_variants`` tries both)."""
    half = target.key_bytes // 2
    keys = [c for c in singles if c.cipher == target.block_cipher and len(c.key) == half]
    pairs = sorted(((a, b) for n, a in enumerate(keys) for b in keys[n + 1:]),
                   key=lambda pair: (abs(pair[0].addresses[0] - pair[1].addresses[0]), pair[0].addresses[0]))
    return [aes_scan.Candidate("xts", a.key + b.key, NOSYM_SEPARATE_TFMS, (a.addresses[0], b.addresses[0]),
                               False, a.o1_full and b.o1_full, cipher=target.block_cipher)
            for a, b in pairs if a.key != b.key]


def _pool(target: LuksTarget, paired: Sequence[aes_scan.Candidate],
          singles: Sequence[aes_scan.Candidate]) -> List[aes_scan.Candidate]:
    """Candidates that fit ``target``: its cipher, pair kind and key length (ESSIV falls back to
    the unpaired schedules); kernel ctx (full O1) first, then known half order.  A Serpent /
    Twofish XTS header pairs that cipher's unpaired keys (``separate_tfm_pairs``)."""
    fits = [c for c in paired if c.cipher == target.block_cipher and c.kind == target.kind
            and len(c.key) == target.key_bytes]
    if target.kind in ("essiv", "single"):
        fits += [c for c in singles if c.cipher == target.block_cipher and len(c.key) == target.key_bytes]
    if target.kind == "xts" and target.block_cipher != "aes":
        fits += separate_tfm_pairs(target, singles)
    return sorted(fits, key=lambda c: (not c.o1_full, not c.order_known))


@dataclass
class Binding:
    """The outcome for one LUKS target: the candidate (and key variant) its digest accepted."""

    target: LuksTarget
    candidate: Optional[aes_scan.Candidate] = None
    key: Optional[bytes] = None
    o2: Tuple[str, str, Optional[int]] = ("n/a", "", None)
    tries: int = 0
    untried: int = 0


def bind_luks(index: LuksIndex, target: LuksTarget, paired: Sequence[aes_scan.Candidate],
              singles: Sequence[aes_scan.Candidate], max_tries: int = NOSYM_MAX_O2_TRIES) -> Binding:
    """Test fitting candidate variants against a resident LUKS header.

    Try both XTS half orders when the order is unknown. Stop at the
    first digest match or after the candidate limit. Record the
    variants left untried.
    """
    binding = Binding(target)
    if not target.kind:
        binding.o2 = ("n/a", "cipher %s: no AES schedule or Serpent/Twofish context can hold its key"
                      % (target.cipher or "?"), None)
        return binding
    dm_uuid = "CRYPT-LUKS%d-%s-" % (getattr(target.header, "version", 2), target.uuid_hex)
    variants = [(c, key) for c in _pool(target, paired, singles) for key in aes_scan.key_variants(c)]
    binding.untried = max(0, len(variants) - max_tries)
    last: Tuple[str, str, Optional[int]] = ("n/a", "no %d-byte %s candidate in memory" % (
        target.key_bytes, target.kind), None)
    for candidate, key in variants[:max_tries]:
        binding.tries += 1
        result = prove_o2(index, dm_uuid, key)
        if result[0] == "pass":
            binding.candidate, binding.key, binding.o2 = candidate, key, result
            return binding
        last = result if result[0] == "fail" or last[0] != "fail" else last
    if last[0] == "fail":
        last = ("fail", "%d candidate key(s) tried, no digest matched: %s" % (binding.tries, last[1]), last[2])
    binding.o2 = last
    return binding


# --------------------------------------------------------------------------- rows


@dataclass
class NosymRow:
    """One output row: a resident LUKS header (proven / none) or an unbound candidate pair."""

    name: str
    uuid: str
    address: int
    verdict: Verdict
    detail: str
    cipher: Optional[str] = None
    iv: Optional[str] = None
    sector_size: Optional[int] = None
    key_size: Optional[int] = None
    driver: Optional[str] = None


def _candidate_detail(candidate: aes_scan.Candidate) -> str:
    where = ", ".join("%#x" % a for a in candidate.addresses)
    things = "schedules" if candidate.cipher == "aes" else "%s contexts" % candidate.cipher
    detail = "%s pair %s (%s @%s)" % (candidate.kind, candidate.layout, things, where)
    if candidate.kind == "single":
        detail = "single %s @%s" % (things[:-1], where)
    if candidate.copies > 1:
        detail += ", %d copies" % candidate.copies
    if not candidate.order_known:
        detail += ", xts half order unknown"
    return detail


def _o1_of(candidate: aes_scan.Candidate) -> str:
    return "O1:schedule" if candidate.o1_full else "O1:key_enc"


def binding_row(binding: Binding) -> NosymRow:
    """The row of one resident LUKS header: proven key, or none (and why)."""
    target, candidate = binding.target, binding.candidate
    row = NosymRow("luks%d-%s" % (getattr(target.header, "version", 2), target.uuid_hex[:8]),
                   target.header.uuid, target.address, Verdict(NONE, "none", None, "", binding.o2), "",
                   target.cipher or None, target.ivmode or None, target.sector_size, target.key_bytes or None)
    if candidate is None:
        row.detail = "resident LUKS header @%#x; %s" % (target.address, binding.o2[1])
        if binding.untried:
            row.detail += "; %d candidate key(s) not tried (cap %d)" % (binding.untried, NOSYM_MAX_O2_TRIES)
        return row
    row.address, row.driver = candidate.addresses[0], candidate.layout
    row.verdict = Verdict(PROVEN, proof_label(_o1_of(candidate), [("O2", "luks-digest")]), binding.key,
                          NOSYM_SOURCE, binding.o2, _NO_PAGE_CACHE)
    row.detail = _candidate_detail(candidate)
    if binding.key != candidate.key:
        row.detail += "; O2 settled the half order (swapped)"
    return row


_NOSYM_CIPHER = {"xts": ("xts(%(cipher)s)", None), "essiv": ("essiv(cbc(%(cipher)s),%(hash)s)", "essiv:%(hash)s"),
                 "single": ("%(cipher)s", None)}


def candidate_row(number: int, candidate: aes_scan.Candidate) -> NosymRow:
    """The row of a candidate no resident LUKS header accepted: never proven."""
    cipher, iv = _NOSYM_CIPHER[candidate.kind]
    names = {"cipher": candidate.cipher, "hash": candidate.extra.get("hash", "")}
    label = candidate.kind if candidate.cipher == "aes" else "%s-%s" % (candidate.cipher, candidate.kind)
    verdict = Verdict(UNVERIFIED, NOSYM_UNVERIFIED, candidate.key, NOSYM_SOURCE,
                      ("n/a", "no resident LUKS header accepted this key", None), _NO_PAGE_CACHE)
    return NosymRow("nosym-%s-%d" % (label, number), "", candidate.addresses[0], verdict,
                    _candidate_detail(candidate), cipher % names, iv % names if iv else None, None,
                    len(candidate.key), candidate.layout)


def _bound_keys(bindings: Sequence[Binding]) -> set:
    """Keys a binding used: the proven key, its candidate's, and -- for a Serpent / Twofish
    XTS pair -- each half (one recovered context key each)."""
    bound = {key for b in bindings if b.candidate for key in (b.key, b.candidate.key)}
    for b in bindings:
        if b.candidate and b.candidate.cipher != "aes" and b.candidate.kind == "xts":
            half = len(b.key) // 2
            bound.update((b.key[:half], b.key[half:]))
    return bound


def nosym_rows(bindings: Sequence[Binding], paired: Sequence[aes_scan.Candidate],
               ctx_singles: Sequence[aes_scan.Candidate] = ()) -> List[NosymRow]:
    """Proven/none rows per LUKS header, then every paired candidate not bound to one, then
    every Serpent / Twofish context key not bound to one (no fixed XTS distance pairs them)."""
    rows = [binding_row(b) for b in bindings]
    bound = _bound_keys(bindings)
    leftovers = [c for c in list(paired) + list(ctx_singles) if c.key not in bound]
    return rows + [candidate_row(n, c) for n, c in enumerate(leftovers, 1)]


def collect(context: Any, physical: Any, byteorder: str = "little", max_bytes: int = 0,
            progress: Optional[Callable] = None) -> Tuple[List[NosymRow], Dict[str, Any]]:
    """``(rows, summary)`` of the nosymbols mode on ``physical``."""
    started = time.monotonic()
    scan = scan_physical(context, physical, byteorder, max_bytes, progress)
    scanned = time.monotonic() - started
    paired, singles = aes_scan.build_candidates(scan.schedules, nosym_xts_layouts())
    ctx_paired, ctx_singles = aes_scan.build_candidates(scan.ctx_keys, ())
    paired, singles = paired + ctx_paired, singles + ctx_singles
    reader = SafeReader(physical, 8, byteorder)
    index = build_luks_index(reader.read, scan.luks_hits, None)
    bindings = [bind_luks(index, target, paired, singles) for target in luks_targets(index)]
    for binding in bindings:
        if binding.untried:
            vollog.warning("LUKS %s: %d candidate keys not tried (cap %d PBKDF2 runs)",
                           binding.target.uuid_hex, binding.untried, NOSYM_MAX_O2_TRIES)
    kinds = [c.kind for c in paired]
    ctx_ciphers = [hit.cipher for hit in scan.ctx_keys]
    summary = {
        "layer": physical.name, "backend": scan.backend, "bytes": scan.size, "seconds": scanned,
        "schedules": len(scan.schedules), "xts": kinds.count("xts"), "essiv": kinds.count("essiv"),
        "serpent": ctx_ciphers.count(serpent.NAME), "twofish": ctx_ciphers.count(twofish.NAME),
        "singles": len(singles), "luks": len(bindings),
        "pbkdf2": sum(b.tries for b in bindings), "total_seconds": time.monotonic() - started,
    }
    vollog.info("--nosymbols: %s", summary_text(summary))
    return nosym_rows(bindings, paired, ctx_singles), summary


# --------------------------------------------------------------------------- output


def summary_text(s: Dict[str, Any]) -> str:
    return ("scanned %d MiB of %s in %.1f s (%s): %d AES schedules, %d serpent + %d twofish contexts, "
            "%d xts + %d essiv pairs, %d unpaired keys; %d resident LUKS UUIDs, %d PBKDF2 runs; %.1f s total"
            % (s["bytes"] >> 20, s["layer"], s["seconds"], s["backend"], s["schedules"], s.get("serpent", 0),
               s.get("twofish", 0), s["xts"], s["essiv"], s["singles"], s["luks"], s["pbkdf2"],
               s["total_seconds"]))


def _verbose_tail(status: str, driver: Any, detail: str, o2: Tuple, o3: Tuple) -> List[Any]:
    return [status, driver, detail, "%s: %s" % (o2[0], o2[1]) if o2[1] else o2[0],
            "%s: %s" % (o3[0], o3[1]) if o3[1] else o3[0]]


def row_values(row: NosymRow, verbose: bool) -> Tuple:
    """``row`` in the plugin's columns (``DmCrypt._columns``)."""
    na = renderers.NotApplicableValue()
    key = row.verdict.key
    values = [row.name, row.uuid or na, na, na, row.cipher or na, row.iv or na, row.sector_size or na, na,
              row.key_size or na, key.hex() if key else na, row.verdict.source if key else na,
              row.verdict.oracle, format_hints.Hex(row.address)]
    if verbose:
        values += _verbose_tail(row.verdict.status, row.driver or na, row.detail, row.verdict.o2, row.verdict.o3)
    return tuple(values)


def mode_values(summary: Dict[str, Any], verbose: bool) -> Tuple:
    """The leading ``mode: nosymbols`` row: what was scanned, how, and how long it took."""
    na = renderers.NotApplicableValue()
    text = summary_text(summary)
    values = ["mode: nosymbols", na, na, na, na, na, na, summary["layer"], na, na, text, "n/a", na]
    if verbose:
        values += _verbose_tail("mode", summary["backend"], text, ("n/a", "", None), O3_NA)
    return tuple(values)


def json_entry(row: NosymRow) -> Dict[str, Any]:
    """``row`` in the ``--export json`` report shape of the walk."""
    verdict, key = row.verdict, row.verdict.key
    return {
        "name": row.name, "uuid": row.uuid, "dm": "", "crypt_config": row.address, "cipher": row.cipher,
        "key_hex": key.hex() if key else None, "status": verdict.status,
        "source": verdict.source if key else None, "oracle": verdict.oracle,
        "o2": {"verdict": verdict.o2[0], "detail": verdict.o2[1]},
        "o3": {"verdict": verdict.o3[0], "detail": verdict.o3[1], "evidence": verdict.o3[2]},
        "dmsetup": None, "detail": row.detail,
    }

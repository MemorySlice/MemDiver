"""Scan for AES and ChaCha20 keys and verify them against adjacent cryptographic state (class D).

:func:`scan` walks ``(va, bytes)`` runs once -- the captured runs of a .msl region, the
readable pages of a process VMA -- and reports every key whose OWN stored state proves it:
bytes next to the key that can be recomputed from the key alone match byte for byte. No
symbols, protocol, pcap or keylog is needed; which session or peer a key serves is not
known, so every row says "role unknown".

Families:

* ``aes`` -- AES-128/192/256 encryption key schedules, 4-byte aligned, ``natural`` (the
  FIPS-197 byte image: kernel ``crypto_aes_ctx.key_enc``, AES-NI round keys) or ``swapped``
  (every 32-bit word byte-reversed: a schedule kept as native u32 words, e.g. wolfCrypt).
  Prefilter: the first derived word ``w[Nk] = w[0] ^ SubWord(RotWord(w[Nk-1])) ^ Rcon[1]``,
  bytes 0..2 for every offset at once as one big-integer XOR (as ``aes_scan`` does for
  dm-crypt), byte 3 per hit. Proof: the whole 176/208/240-byte schedule re-expands exactly.
* ``chacha-sigma`` -- ChaCha20 states led by ``expand 32-byte k``, key from the state. Proof:
  the cached key-stream block beside it (``chacha_proof.libtomcrypt_hit`` / ``openssl_hit``).
  A constant-led state with no matching block is reported ``unverified`` only when its
  structure says it is a cipher state -- a libtomcrypt ``chacha_state`` trailer (ksleft <= 64,
  ivlen 8 or 12, rounds 20) or an OpenSSH ``chacha_ctx`` pair (two states 64 bytes apart);
  a bare constant before random bytes is noise and not reported at all.
* ``chacha-openssl-prov`` -- OpenSSL 3 ``PROV_CHACHA20_CTX`` (no constant: key, counter[4],
  buf[64], partial_len), key 8-byte aligned. Prefilter on strided columns: partial_len <= 64,
  block counter < 2**16, nonzero first/last key and buf words; then entropy. Proof: buf is
  the block of the counter, the one before, or counter 0 (``chacha_proof.openssl_hit``).

Not scanned: HMAC/SHA-2 midstates. They are not self-checking -- any 32 or 64 bytes are a
valid midstate and nothing stored beside one can be recomputed from it alone.

Keys every library self-test uses (consecutive bytes ``00 01 02 ...``, the SP 800-38A AES
keys) are kept as rows but flagged ``test_vector``; they are never reported as live keys.

Self-contained like every module in this directory: stdlib only, no sibling or relative
import, no ``__file__``. The primitives are passed in: ``aes`` (``expand_key``), ``chacha``
(``chacha20_block``) and ``chacha_proof`` (``chacha_state_proof``). A family whose
primitive is missing is skipped and named in ``stats["skipped"]``.
"""
import re
import struct
import time

PROOF_CLASS = "D"
PROVEN = "proven"
UNVERIFIED = "unverified"
FAMILIES = ("aes", "chacha-sigma", "chacha-openssl-prov")
LIVE_KEY = "live key, role unknown"
CANDIDATE_KEY = "candidate key, role unknown"
TEST_VECTOR_KEY = "test-vector key, not a live key"
SIGMA = b"expand 32-byte k"
AES_KEY_LENGTHS = (16, 24, 32)
#: Bytes per scan step. The deadline is checked between steps; the AES prefilter's big
#: integers stay a small multiple of this.
WINDOW = 4 << 20

_KS_TEST_VECTOR_KEYS = frozenset(bytes.fromhex(text) for text in (
    "2b7e151628aed2a6abf7158809cf4f3c",                                  # FIPS-197 A.1
    "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",                  # SP 800-38A
    "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",  # SP 800-38A
))
_KS_ENTROPY_NEED = {16: 11, 24: 15, 32: 19, 64: 33}   # distinct byte values per length
_KS_RCON_HIT = re.compile(b"\x01\x00\x00")
_KS_ZERO = re.compile(b"\x00")
# chacha_state_proof's window: constant | key | counter/nonce | block | ksleft, ivlen.
_KS_STATE = 144
_KS_TRAILER = struct.Struct("<QQi")                    # libtomcrypt ksleft, ivlen, rounds
_KS_PROV_SPAN = 116                                    # key | counter[4] | buf | partial_len
_KS_PROV_PHASES = (0, 8)                               # key VA mod 16 (8-aligned key union)
_KS_PROV_ZERO_COLUMNS = (34, 35, 113, 114, 115)        # counter[0] < 2**16, partial_len < 256
_KS_PROV_NONZERO_WORDS = (0, 28, 48, 108)              # key w0, w7; buf w0, w15
_KS_UPTO_64 = bytes(0 if value <= 64 else 1 for value in range(256))
_KS_IS_ZERO = bytes([1]) + bytes(255)


def _ks_sbox():
    """The AES S-box (FIPS-197 5.1.1): inverse in GF(2^8), then the affine map."""
    exp, log, x = [0] * 255, [0] * 256, 1
    for power in range(255):
        exp[power], log[x] = x, power
        x ^= (x << 1) ^ (0x11B if x & 0x80 else 0)    # x * 3
    box = bytearray(256)
    for value in range(256):
        inverse = exp[-log[value] % 255] if value else 0
        mixed = inverse
        for _ in range(4):
            inverse = ((inverse << 1) | (inverse >> 7)) & 0xFF
            mixed ^= inverse
        box[value] = mixed ^ 0x63
    return bytes(box)


_KS_SBOX = _ks_sbox()


def is_test_vector(key):
    """True for a published test key: consecutive bytes (``00 01 02 ...``) or SP 800-38A."""
    key = bytes(key)
    if key in _KS_TEST_VECTOR_KEYS:
        return True
    return all((key[index] - key[0]) & 0xFF == index for index in range(1, len(key)))


def merge_runs(segments):
    """``[(va, bytes)]`` sorted, with runs that touch (end == next start) joined into one."""
    runs = []
    for va, data in sorted((int(va), bytes(data)) for va, data in segments if data):
        if runs and runs[-1][2] == va:
            runs[-1][1].append(data)
            runs[-1][2] += len(data)
        else:
            runs.append([va, [data], va + len(data)])
    return [(va, b"".join(pieces)) for va, pieces, _end in runs]


def _ks_high_entropy(blob):
    need = _KS_ENTROPY_NEED.get(len(blob), max(6, len(blob) // 2))
    return len(set(blob)) >= need


def _ks_swap_words(blob):
    """*blob* (a multiple of 4 bytes long) with every 32-bit word byte-reversed."""
    out = bytearray(len(blob))
    for index in range(4):
        out[index::4] = blob[3 - index::4]
    return bytes(out)


# --------------------------------------------------------------------------- AES


def _ks_aes_offsets(image, subbed, key_len):
    """4-aligned offsets of *image* whose first derived schedule word fits the key before it."""
    width = len(image) - key_len - 3
    if width <= 0:
        return []
    shift = key_len - 3
    mixed = (int.from_bytes(image[:width], "big")
             ^ int.from_bytes(subbed[shift:shift + width], "big")
             ^ int.from_bytes(image[key_len:key_len + width], "big")).to_bytes(width, "big")
    found = []
    for match in _KS_RCON_HIT.finditer(mixed):
        at = match.start()
        if at % 4 == 0 and image[at + 3] ^ _KS_SBOX[image[at + key_len - 4]] == image[at + key_len + 3]:
            found.append(at)
    return found


def _ks_scan_aes(state, data, va, base, end):
    first = base + (-(va + base)) % 4
    stop = min(end + 36, len(data))                    # room for the derived word after a key
    if stop - first < 4 * 5:                           # not even a key and one derived word
        return
    stop -= (stop - first) % 4
    natural = data[first:stop]
    for encoding, image in (("natural", natural), ("swapped", _ks_swap_words(natural))):
        subbed = image.translate(_KS_SBOX)
        for key_len in AES_KEY_LENGTHS:
            for at in _ks_aes_offsets(image, subbed, key_len):
                if first + at >= end:
                    break
                _ks_aes_confirm(state, data, va, first + at, image[at:at + key_len], encoding)


def _ks_aes_confirm(state, data, va, pos, key, encoding):
    state.count("aes", "candidates")
    if not _ks_high_entropy(key):
        return
    state.count("aes", "checked")
    stored = state.aes.expand_key(key)
    if encoding == "swapped":
        stored = _ks_swap_words(stored)
    if data[pos:pos + len(stored)] == stored:
        state.add("aes", va + pos, "aes", key, encoding, "aes-schedule", PROVEN)


# --------------------------------------------------------------------------- ChaCha20


def _ks_scan_sigma(state, data, va, base, end):
    limit = min(end + len(SIGMA) - 1, len(data))       # a constant STARTING in [base, end)
    at = data.find(SIGMA, base, limit)
    while at != -1:
        if (va + at) % 4 == 0:
            _ks_sigma_state(state, data, va, at)
        at = data.find(SIGMA, at + 1, limit)


def _ks_sigma_state(state, data, va, at):
    key = data[at + 16:at + 48]
    state.count("chacha-sigma", "candidates")
    if len(key) != 32 or not _ks_high_entropy(key):
        return
    state.count("chacha-sigma", "checked")
    window = data[at:at + _KS_STATE]
    hit = None
    if len(window) == _KS_STATE:
        proof = state.chacha_proof
        hit = (proof.libtomcrypt_hit(state.chacha, key, window)
               or proof.openssl_hit(state.chacha, key, window))
    if hit is not None:
        state.add("chacha-sigma", va + at + 16, "chacha20", key, "natural", hit["layout"], PROVEN)
        return
    layout = _ks_cipher_state_layout(data, at)
    if layout is not None:
        state.add("chacha-sigma", va + at + 16, "chacha20", key, "natural", layout, UNVERIFIED)


def _ks_cipher_state_layout(data, at):
    """Layout of a constant-led state without a cached block, or None when it is noise."""
    trailer = data[at + 128:at + 128 + _KS_TRAILER.size]
    if len(trailer) == _KS_TRAILER.size:
        ksleft, ivlen, rounds = _KS_TRAILER.unpack(trailer)
        if rounds == 20 and ivlen in (8, 12) and ksleft <= 64:
            return "libtomcrypt"
    for other in (at + 64, at - 64):                   # chachapoly_ctx: main_ctx, header_ctx
        if other >= 0 and data[other:other + 16] == SIGMA \
                and _ks_high_entropy(data[other + 16:other + 48]):
            return "openssh-chacha_ctx"
    return None


def _ks_column(data, start, count):
    return int.from_bytes(data[start:start + 16 * count:16], "little")


def _ks_prov_offsets(data, first, count):
    """``first + 16 * i`` (``i < count``) that pass the ``PROV_CHACHA20_CTX`` prefilter."""
    bad = 0
    for off in _KS_PROV_ZERO_COLUMNS:
        bad |= _ks_column(data, first + off, count)
    partial = data[first + 112:first + 112 + 16 * count:16].translate(_KS_UPTO_64)
    bad |= int.from_bytes(partial, "little")
    for word in _KS_PROV_NONZERO_WORDS:
        either = 0
        for off in range(word, word + 4):
            either |= _ks_column(data, first + off, count)
        bad |= int.from_bytes(either.to_bytes(count, "little").translate(_KS_IS_ZERO), "little")
    return [first + 16 * m.start() for m in _KS_ZERO.finditer(bad.to_bytes(count, "little"))]


def _ks_scan_prov(state, data, va, base, end):
    last = min(end - 1, len(data) - _KS_PROV_SPAN)
    for phase in _KS_PROV_PHASES:
        first = base + (phase - (va + base)) % 16
        if last < first:
            continue
        for at in _ks_prov_offsets(data, first, (last - first) // 16 + 1):
            _ks_prov_confirm(state, data, va, at)


def _ks_prov_confirm(state, data, va, at):
    state.count("chacha-openssl-prov", "candidates")
    key, buf = data[at:at + 32], data[at + 48:at + 112]
    if not (_ks_high_entropy(key) and _ks_high_entropy(buf)):
        return
    state.count("chacha-openssl-prov", "checked")
    window = bytes(16) + data[at:at + 112]             # 16 bytes where the constant would sit
    hit = state.chacha_proof.openssl_hit(state.chacha, key, window)
    if hit is not None:
        state.add("chacha-openssl-prov", va + at, "chacha20", key, "natural", hit["layout"], PROVEN)


# --------------------------------------------------------------------------- the scan


class _KsScan(object):
    """Primitives, counters and every proven/unverified occurrence of one :func:`scan`."""

    def __init__(self, aes, chacha, chacha_proof):
        self.aes, self.chacha, self.chacha_proof = aes, chacha, chacha_proof
        self.found = {}                                # (algorithm, va) -> occurrence
        self.counters = dict((family, {"candidates": 0, "checked": 0}) for family in FAMILIES)
        self.steps = []
        if aes is not None:
            self.steps.append(("aes", _ks_scan_aes))
        if chacha is not None and chacha_proof is not None:
            self.steps.append(("chacha-sigma", _ks_scan_sigma))
            self.steps.append(("chacha-openssl-prov", _ks_scan_prov))

    def count(self, family, what):
        self.counters[family][what] += 1

    def add(self, family, va, algorithm, key, encoding, layout, proof):
        """Record one occurrence; a proven one replaces an unverified one at the same VA."""
        old = self.found.get((algorithm, va))
        if old is not None and (old["proof"] == PROVEN or proof != PROVEN):
            return
        self.found[(algorithm, va)] = {
            "va": va, "key": bytes(key), "algorithm": algorithm, "bits": 8 * len(key),
            "encoding": encoding, "layout": layout, "family": family, "proof": proof,
            "proof_class": PROOF_CLASS, "test_vector": is_test_vector(key)}


def _ks_detail(row):
    if row["test_vector"]:
        lead = TEST_VECTOR_KEY
    else:
        lead = LIVE_KEY if row["proof"] == PROVEN else CANDIDATE_KEY
    where = row["layout"] + (" " + row["encoding"] if row["algorithm"] == "aes" else "")
    if row["proof"] != PROVEN:
        where += " structure, no cached key-stream block"
    return "%s (%s)" % (lead, where)


def _ks_rows(found):
    """One row per distinct (algorithm, key): a proven occurrence first, then the lowest VA;
    ``copies`` are the VAs of the others."""
    groups = {}
    for occurrence in sorted(found.values(), key=lambda item: item["va"]):
        groups.setdefault((occurrence["algorithm"], occurrence["key"]), []).append(occurrence)
    rows = []
    for occurrences in groups.values():
        best = min(occurrences, key=lambda item: (item["proof"] != PROVEN, item["va"]))
        row = dict(best, copies=[item["va"] for item in occurrences if item is not best])
        row["detail"] = _ks_detail(row)
        rows.append(row)
    return sorted(rows, key=lambda row: row["va"])


def _ks_stats(state, runs, scanned, stopped, seconds, rows):
    families = {}
    for family in FAMILIES:
        counts = dict(state.counters[family])
        for proof in (PROVEN, UNVERIFIED):
            counts[proof] = sum(1 for item in state.found.values()
                                if item["family"] == family and item["proof"] == proof)
        families[family] = counts
    live = [row for row in rows if not row["test_vector"]]
    return {
        "bytes_total": sum(len(data) for _va, data in runs), "bytes_scanned": scanned,
        "runs": len(runs), "seconds": round(seconds, 3), "complete": stopped is None,
        "stopped": stopped, "families": families,
        "skipped": [family for family in FAMILIES if family not in dict(state.steps)],
        "keys": {"proven": sum(1 for row in live if row["proof"] == PROVEN),
                 "unverified": sum(1 for row in live if row["proof"] != PROVEN),
                 "test_vectors": len(rows) - len(live)},
    }


def _ks_walk(state, runs, deadline, clock, window):
    """Scan every window of every run; ``(bytes scanned, "deadline" or None)``."""
    scanned = 0
    for va, data in runs:
        for base in range(0, len(data), window):
            end = min(base + window, len(data))
            for _family, step in state.steps:
                if deadline is not None and clock() >= deadline:
                    return scanned, "deadline"
                step(state, data, va, base, end)
            scanned += end - base
    return scanned, None


def scan(segments, aes=None, chacha=None, chacha_proof=None, deadline=None, clock=None,
         window=WINDOW):
    """``(hits, stats)`` for the keys in ``segments`` (iterable of ``(va, bytes)`` runs).

    ``hits``: one dict per distinct key, sorted by ``va`` -- ``va``, ``key``, ``algorithm``
    (``aes`` / ``chacha20``), ``bits``, ``encoding``, ``layout``, ``copies`` (VAs of the same
    key elsewhere), ``proof`` (``proven`` / ``unverified``), ``proof_class`` ``"D"``,
    ``test_vector`` and ``detail``. Runs that touch are joined first, so a key straddling
    them is found. ``deadline`` is a ``clock()`` value (default ``time.monotonic``): the scan
    stops at the first window step after it, and ``stats`` says so (``complete`` False,
    ``stopped`` ``"deadline"``, ``bytes_scanned`` = whole windows finished).
    """
    started = time.perf_counter()
    runs = merge_runs(segments)
    state = _KsScan(aes, chacha, chacha_proof)
    scanned, stopped = _ks_walk(state, runs, deadline, clock or time.monotonic, int(window))
    rows = _ks_rows(state.found)
    return rows, _ks_stats(state, runs, scanned, stopped, time.perf_counter() - started, rows)

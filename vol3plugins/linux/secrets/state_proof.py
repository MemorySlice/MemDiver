"""Derived-state proof: a key is proven by the state its own software derived from it.

This is the ONE implementation behind the ``derived-state`` format oracle
(``oracles/formats/derived_state.py``) and the memory-only tier of ``memdiver.ssh``.

Software that uses a key keeps derived state beside it: an AES implementation keeps the
expanded key schedule, an HMAC implementation the SHA-2 chaining states after ``K^ipad`` and
``K^opad`` (the "midstates"), an HKDF user the PRK's HMAC midstates and the keys it expanded.
Each of these is a one-way function of the key, so finding one in the memory the key was
found in shows the key was used there. Proof class D, "key self-consistency (memory only)".

Self-contained (see ``__init__``): standard library only, no sibling import. The two
primitives it needs are passed in by the caller (dependency injection): ``aes`` is the
``aes`` module (``expand_key``, ``swap_words``), ``hkdf`` the ``hkdf_midstate`` module
(``hmac_sha256_midstates``, ``midstates_from_key``, ``pack_state``, ``hkdf_extract``,
``hkdf_expand``). Both are this directory's modules, wherever they were loaded from.

Functions
---------
* :func:`aes_needles`, :func:`hmac_needles`, :func:`hkdf_needles` -- ``[(encoding, needle)]``
  to search for (:func:`chain_needles` dispatches by chain name).
* :func:`search` -- ``{encoding: hit count}`` of the needles found outside the candidate's
  own bytes, given ``find(needle) -> [position]``.
* :func:`detail` -- the ``derived-state:<chain>:<encodings>; <n> hit(s)`` proof detail.
* :class:`NeedleSweep` -- ``find`` for a known needle set by ONE pass over the memory (a
  large pass: hundreds of candidates, each with its needles), stopping at a deadline.
* :func:`deadline_passed` -- the deadline check (``time.monotonic``) a caller's pass uses.
* :func:`schedule_is_consistent` -- a 176/208/240-byte blob that IS an AES schedule
  (FIPS-197 recurrence over its own bytes, natural or word-swapped).
"""
import re
import time

AES_KEY_LENGTHS = (16, 24, 32)
#: Whole-schedule lengths (recurrence mode) -> the key length they expand from.
AES_SCHEDULE_LENGTHS = {176: 16, 208: 24, 240: 32}
#: Schedule bytes searched after round key 0 (two round keys: 2^-256 by chance).
SCHEDULE_NEEDLE_BYTES = 32
#: The oracle name a proof detail starts with.
DERIVED_STATE = "derived-state"
#: :class:`NeedleSweep` indexes each needle by this many leading bytes.
SWEEP_PREFIX_BYTES = 8
#: A pass with at least this many needles sweeps its memory once (~0.2 us/byte) instead of
#: one ``bytes.find`` per needle (~0.2 ns/byte/needle).
SWEEP_MIN_NEEDLES = 512
#: :class:`NeedleSweep` checks its deadline every this many positions (~0.1 s).
SWEEP_CHECK_BYTES = 1 << 19
_NONZERO = re.compile(b"[^\\x00]")


def schedule_needles(aes, key, prefix=""):
    """``[(encoding, needle)]``: the schedule after round key 0, natural and word-swapped."""
    schedule = aes.expand_key(key)
    tail = schedule[len(key): len(key) + SCHEDULE_NEEDLE_BYTES]
    swapped = aes.swap_words(schedule)[len(key): len(key) + SCHEDULE_NEEDLE_BYTES]
    return [(prefix + "natural", tail), (prefix + "word-swapped", swapped)]


def aes_needles(aes, key):
    """The candidate's schedule needles, plus those of a word-swapped candidate
    (encoding ``swapped-candidate``: libtomcrypt keeps only ``rk[]``)."""
    needles = schedule_needles(aes, key)
    unswapped = aes.swap_words(key)
    swapped_schedule = aes.swap_words(aes.expand_key(unswapped))
    tail = swapped_schedule[len(key): len(key) + SCHEDULE_NEEDLE_BYTES]
    return needles + [("swapped-candidate", tail)]


def midstate_needles(hkdf, states, word_bytes, prefix=""):
    """``[(encoding, needle)]`` for an ``(inner, outer)`` pair, LE and BE words."""
    out = []
    for order, label in (("little", "le"), ("big", "be")):
        for state in states:
            out.append((prefix + label, hkdf.pack_state(state, order, word_bytes)))
    return out


def hmac_needles(hkdf, key, hash_name):
    """The HMAC ipad/opad midstates of *key* (``hash_name`` ``sha256`` or ``sha512``)."""
    if hash_name == "sha256":
        return midstate_needles(hkdf, hkdf.hmac_sha256_midstates(key), 4)
    return midstate_needles(hkdf, hkdf.midstates_from_key(key), 8)


def hkdf_needles(aes, hkdf, master, infos, length):
    """PRK midstates plus every expanded key (raw and, AES-sized, its schedules)."""
    prk = hkdf.hkdf_extract(None, master, "sha256")
    needles = midstate_needles(hkdf, hkdf.hmac_sha256_midstates(prk), 4, "prk-")
    for index, info in enumerate(infos):
        derived = hkdf.hkdf_expand(prk, info.encode("utf-8"), length, "sha256")
        prefix = "key%d-" % index
        needles.append((prefix + "raw", derived))
        if len(derived) in AES_KEY_LENGTHS:
            needles.extend(schedule_needles(aes, derived, prefix))
    return needles


def chain_needles(aes, hkdf, chain, key, infos=(), length=32):
    """The needles of *chain* (``aes``, ``hkdf-sha256``, ``hmac-sha256``/``hmac-sha512``)."""
    if chain == "aes":
        if len(key) not in AES_KEY_LENGTHS:
            raise ValueError("an AES key is 16, 24 or 32 bytes, got %d" % len(key))
        return aes_needles(aes, key)
    if chain == "hkdf-sha256":
        return hkdf_needles(aes, hkdf, key, infos, length)
    return hmac_needles(hkdf, key, chain.split("-")[1])


def schedule_is_consistent(aes, blob):
    """The encoding (``natural``/``word-swapped``) under which *blob* is an AES schedule."""
    key_length = AES_SCHEDULE_LENGTHS.get(len(blob))
    if key_length is None:
        return None
    for encoding, schedule in (("natural", blob), ("word-swapped", aes.swap_words(blob))):
        if aes.expand_key(schedule[:key_length]) == schedule:
            return encoding
    return None


def foreign_hits(hits, needle_length, own_start, own_length):
    """Hits not lying wholly inside the candidate's own bytes ``[own_start, +own_length)``."""
    if own_start is None:
        return list(hits)
    own_end = own_start + own_length
    return [h for h in hits if not (own_start <= h and h + needle_length <= own_end)]


def search(find, needles, own_start, own_length):
    """``{encoding: hit count}`` of every needle found outside the candidate's bytes."""
    counts = {}
    for encoding, needle in needles:
        hits = foreign_hits(find(needle) or (), len(needle), own_start, own_length)
        if hits:
            counts[encoding] = counts.get(encoding, 0) + len(hits)
    return counts


def deadline_passed(deadline, clock=None):
    """Whether *deadline* (a ``clock()`` value, default ``time.monotonic``; None = never)
    has passed: the clock of every deadline a derived-state pass is given."""
    return deadline is not None and (clock or time.monotonic)() >= deadline


def detail(chain, counts):
    """``derived-state:<chain>:<enc>[+<enc>...]; <n> hit(s)`` of :func:`search`'s counts."""
    return "%s:%s:%s; %d hit(s)" % (DERIVED_STATE, chain, "+".join(sorted(counts)),
                                    sum(counts.values()))


class NeedleSweep(object):
    """``find(needle) -> [position]`` for a known needle set, by ONE pass over the runs.

    The same positions as one ``bytes.find`` loop per needle over ``[(start, bytes)]``
    runs: run order, overlapping hits, at most *limit* per needle. ``find`` returns
    ``None`` for a needle it was not built with (or one shorter than SWEEP_PREFIX_BYTES):
    the caller falls back to its own find. Zero runs are skipped unless a needle starts
    with SWEEP_PREFIX_BYTES zero bytes.

    *deadline* (a ``clock()`` value, default clock ``time.monotonic``) is checked every
    SWEEP_CHECK_BYTES positions; once it passes the sweep stops and ``complete`` is False:
    its hits are then partial, so a caller must not take a missing hit as an absence.
    """

    def __init__(self, runs, needles, limit, deadline=None, clock=None):
        self._groups = {}
        for needle in set(bytes(n) for n in needles):
            if len(needle) >= SWEEP_PREFIX_BYTES:
                self._groups.setdefault(needle[:SWEEP_PREFIX_BYTES], []).append(needle)
        self._hits = dict((n, []) for group in self._groups.values() for n in group)
        self._limit = limit
        self.complete = True
        clock = clock or time.monotonic
        for start, data in runs:
            if not self._sweep(start, data, deadline, clock):
                self.complete = False
                break

    def find(self, needle):
        hits = self._hits.get(bytes(needle))
        return None if hits is None else list(hits)

    def _sweep(self, start, data, deadline=None, clock=time.monotonic):
        """Sweep one run; False when *deadline* passed before it was finished."""
        width, groups, hits, limit = SWEEP_PREFIX_BYTES, self._groups, self._hits, self._limit
        zeros = bytes(width)
        skip_zeros = zeros not in groups
        position, end = 0, len(data) - width + 1
        while position < end:
            if deadline is not None and clock() >= deadline:
                return False
            stop = min(end, position + SWEEP_CHECK_BYTES)
            while position < stop:
                window = data[position:position + width]
                if skip_zeros and window == zeros:
                    nonzero = _NONZERO.search(data, position)
                    position = (nonzero.start() if nonzero else len(data)) - width + 1
                    continue
                for needle in groups.get(window, ()):
                    if len(hits[needle]) < limit and data.startswith(needle, position):
                        hits[needle].append(start + position)
                position += 1
        return True

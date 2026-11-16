"""ChaCha20 derived-state proof: the cached key-stream block beside the key (proof class D).

Shared by the ``chacha20-keystream`` chain of ``oracles/formats/derived_state.py`` and
``memdiver.ssh``. A ChaCha20 context keeps the last block it computed next to the key and
counter/nonce words; recomputing it from the candidate proves the key was used there.
Layouts (block 48 bytes after the key in both):

* ``openssl-prov`` -- OpenSSL 3 ``PROV_CHACHA20_CTX`` (OpenSSH): key, counter[4], buf[64],
  partial_len. buf is the block of the counter, the one before it, or counter 0 (Poly1305
  key); all 64 bytes compared.
* ``libtomcrypt`` -- ``chacha_state`` (Dropbear): input[16], kstream[64], ksleft, ivlen.
  kstream is the block of counter - 1, valid only in its last ``ksleft`` bytes (compared,
  at least MIN_TAIL_BYTES).

A 64-byte SSH key is two keys (K2 = bytes 0..31, K1 = 32..63), proven when both are.
Stdlib only, no sibling import: ``chacha`` (``chacha20_block``), ``find(needle) ->
[offset]`` and ``read(offset, length) -> bytes | None`` are passed in.
"""
import bisect
import struct

CHAIN = "chacha20-keystream"
#: The oracle name a proof detail starts with.
DERIVED_STATE = "derived-state"
KEY_LENGTH = 32
#: Candidate lengths: one ChaCha20 key, or an SSH chacha20-poly1305 key (two of them).
CANDIDATE_LENGTHS = (32, 64)
LAYOUT_OPENSSL = "openssl-prov"
LAYOUT_LIBTOMCRYPT = "libtomcrypt"
#: Fewest libtomcrypt tail bytes accepted as proof (2^-128 by chance).
MIN_TAIL_BYTES = 16
#: Key occurrences examined per half (a key is kept in a handful of places).
MAX_KEY_HITS = 64
#: libtomcrypt's ``input[0..3]``, the 16 bytes before the key.
SIGMA = b"expand 32-byte k"

_CSP_BLOCK = 64
_CSP_SIGMA_LEN = 16
# Window per key hit: constant | key | counter/nonce | block | trailer (ksleft, ivlen: LP64).
_CSP_WINDOW = _CSP_SIGMA_LEN + KEY_LENGTH + 16 + _CSP_BLOCK + 16
_CSP_WORDS = struct.Struct("<4I")
_CSP_TRAILER = struct.Struct("<QQ")
_CSP_MASK64 = (1 << 64) - 1


def half_names(length):
    """Names of the 32-byte halves of a *length*-byte key (``K2``/``K1`` for SSH)."""
    if length == 64:
        return ("K2", "K1")
    if length == KEY_LENGTH:
        return ("key",)
    raise ValueError("a ChaCha20 key is 32 bytes (64 for SSH), got %d" % length)


def block_at(chacha, key, counter64, nonce_words):
    """The ChaCha20 block of a 64-bit counter and two 32-bit nonce words."""
    nonce = struct.pack("<3I", counter64 >> 32, nonce_words[0], nonce_words[1])
    return chacha.chacha20_block(key, counter64 & 0xFFFFFFFF, nonce)


def _csp_openssl_counters(counter64):
    """Counters whose block ``buf`` may hold: the current, the previous, the Poly1305 key."""
    out = [counter64]
    for other in ((counter64 - 1) & _CSP_MASK64, 0):
        if other not in out:
            out.append(other)
    return out


def openssl_hit(chacha, key, window):
    """``{layout, counter, compared}`` if *window* holds a matching ``PROV_CHACHA20_CTX``."""
    base = _CSP_SIGMA_LEN + KEY_LENGTH
    lo, hi, n0, n1 = _CSP_WORDS.unpack(window[base:base + 16])
    buf = window[base + 16:base + 16 + _CSP_BLOCK]
    for counter in _csp_openssl_counters(lo | hi << 32):
        if block_at(chacha, key, counter, (n0, n1)) == buf:
            return {"layout": LAYOUT_OPENSSL, "counter": counter, "compared": _CSP_BLOCK}
    return None


def _csp_libtomcrypt_counter(words, ivlen):
    """``(cached counter, nonce words)`` from ``input[12..15]``, or None."""
    w12, w13, w14, w15 = words
    if ivlen == 8:
        counter = (w12 | w13 << 32) - 1
        return (counter, (w14, w15)) if counter >= 0 else None
    if ivlen == 12 and w12 > 0:
        return (w12 - 1) | w13 << 32, (w14, w15)
    return None


def libtomcrypt_hit(chacha, key, window):
    """``{layout, counter, compared}`` if *window* holds a matching ``chacha_state``."""
    if window[:_CSP_SIGMA_LEN] != SIGMA:
        return None
    base = _CSP_SIGMA_LEN + KEY_LENGTH
    kstream = window[base + 16:base + 16 + _CSP_BLOCK]
    ksleft, ivlen = _CSP_TRAILER.unpack(window[base + 16 + _CSP_BLOCK:])
    if not MIN_TAIL_BYTES <= ksleft <= _CSP_BLOCK:
        return None
    cached = _csp_libtomcrypt_counter(_CSP_WORDS.unpack(window[base:base + 16]), ivlen)
    if cached is None:
        return None
    block = block_at(chacha, key, cached[0], cached[1])
    if block[-ksleft:] != kstream[-ksleft:]:
        return None
    return {"layout": LAYOUT_LIBTOMCRYPT, "counter": cached[0], "compared": ksleft}


def half_hits(chacha, find, read, key, limit=MAX_KEY_HITS):
    """``[{layout, counter, compared, offset}]``: every context of the 32-byte *key* whose
    cached block matches; ``offset`` is where the key sits in that context."""
    key = bytes(key)
    if len(key) != KEY_LENGTH:
        raise ValueError("a ChaCha20 key is 32 bytes, got %d" % len(key))
    hits = []
    for offset in list(find(key) or ())[:limit]:
        if offset < _CSP_SIGMA_LEN:
            continue
        window = read(offset - _CSP_SIGMA_LEN, _CSP_WINDOW)
        if window is None or len(window) != _CSP_WINDOW:
            continue
        window = bytes(window)
        # libtomcrypt first: more specific (a full tail also passes OpenSSL at counter - 1)
        hit = libtomcrypt_hit(chacha, key, window) or openssl_hit(chacha, key, window)
        if hit is not None:
            hit["offset"] = offset
            hits.append(hit)
    return hits


def prove_key(chacha, find, read, key, limit=MAX_KEY_HITS):
    """``{"halves": [(name, hits)], "proven": bool}`` of a 32- or 64-byte *key*: proven
    when every half has at least one hit."""
    key = bytes(key)
    halves = []
    for index, name in enumerate(half_names(len(key))):
        part = key[index * KEY_LENGTH:(index + 1) * KEY_LENGTH]
        halves.append((name, half_hits(chacha, find, read, part, limit)))
    return {"halves": halves, "proven": all(hits for _name, hits in halves)}


def layouts(result):
    """Sorted layouts of every hit in a :func:`prove_key` result."""
    return sorted(set(h["layout"] for _name, hits in result["halves"] for h in hits))


def detail(result):
    """``derived-state:chacha20-keystream:<layout>[+<layout>]`` of a proven result."""
    return "%s:%s:%s" % (DERIVED_STATE, CHAIN, "+".join(layouts(result)))


def reader_from_runs(runs):
    """``read(offset, length) -> bytes | None`` over ``[(start, bytes)]`` runs (sorted or
    not); None when the range is not wholly inside one run."""
    ordered = sorted((start, data) for start, data in runs)
    starts = [start for start, _data in ordered]

    def read(offset, length):
        index = bisect.bisect_right(starts, offset) - 1
        if index < 0:
            return None
        start, data = ordered[index]
        if offset - start + length > len(data):
            return None
        return bytes(data[offset - start:offset - start + length])
    return read

"""Twofish block cipher, the kernel's ``struct twofish_ctx`` and key recovery from it.

Self-contained on purpose: at module level this file imports only the Python standard
library (no MemDiver, no Volatility 3, no sibling module, no relative import) and it never
reads ``__file__``, so it can be pasted verbatim into a generated single-file plugin.  There
is no accelerated path (no common library ships Twofish), so ``backend()`` is ``"pure-python"``.

``linux.dmcrypt`` uses it to prove Twofish dm-crypt keys: ``Twofish`` is the block cipher
that XTS/CBC are built on, ``kernel_ctx(key)`` reproduces the 4256 bytes the kernel keeps,
and ``key_from_ctx(ctx)`` recovers the raw key from those bytes when dm-crypt wiped it.

Kernel layout reproduced here (v6.8)
------------------------------------
``struct twofish_ctx`` (include/crypto/twofish.h)::

    u32 s[4][256];  /* key-dependent S-boxes composed with the MDS matrix            */
    u32 w[8];       /* whitening subkeys K0..K7                                      */
    u32 k[32];      /* round subkeys: k[i] is the paper's K[i + 8]                   */

little-endian u32 on x86-64/arm64, 4256 bytes.  ``s[c][x]`` is byte ``c`` of g()'s input
pushed through its q-chain and multiplied by MDS column ``c`` (crypto/twofish_common.c
``CALC_SB_2``/``CALC_SB192_2``/``CALC_SB256_2``), so g(X) = s[0][b0]^s[1][b1]^s[2][b2]^s[3][b3]
(crypto/twofish_generic.c ``G1``).  The subkeys follow ``CALC_K``/``CALC_K192``/``CALC_K256``.

Key recovery
------------
Each subkey pair is ``x = h(2i, Me)``, ``y = rol32(h(2i+1, Mo), 8)``, ``K2i = x + y``,
``K2i+1 = rol32(x + 2y, 9)``, so ``y = ror32(K2i+1, 9) - K2i`` and ``x = K2i - y``.  Inverting
MDS turns every h() output into four independent byte chains ``v = Q0[Q1[...]^L1]^L0``; a
meet-in-the-middle on XOR differences (which cancel L1) recovers the k key bytes of each chain
from 20 samples, and ``kernel_ctx(candidate) == ctx`` confirms the whole key.

Performance (M1 Max, CPython 3.11): ECB decrypt 512 B ~0.4 ms, 4096 B ~3.3 ms (encrypt
the same); key setup ~1 ms.  ``key_from_ctx``: ~3 ms (16-byte key), ~5 ms (24), ~0.9 s (32;
the same with key_len=None, since 16 and 24 fail in milliseconds); a context with one bad
subkey bit is rejected in ~0.1 s.  ``looks_like_ctx`` costs ~0.3 us per random window and
accepted 0 of 10,000 random 4256-byte windows.
"""

import struct
from typing import Dict, List, Optional, Sequence, Tuple

BLOCK_SIZE = 16
NAME = "twofish"
KEY_SIZES = (16, 24, 32)
KERNEL_CTX_SIZE = 4256  # sizeof(struct twofish_ctx): (4 * 256 + 8 + 32) * 4

_TWOFISH_MASK32 = 0xFFFFFFFF
_TWOFISH_MDS_POLY = 0x169  # x^8+x^6+x^5+x^3+1, the MDS field (twofish_common.c comment)
_TWOFISH_RS_POLY = 0x14D  # x^8+x^6+x^3+x^2+1, the RS field (twofish_common.c comment)
_TWOFISH_CTX_WORDS = struct.Struct("<1064I")

# Twofish paper section 4.3.5: the 4-bit t-tables that generate q0 and q1.
_TWOFISH_Q_TBOXES = (
    ((8, 1, 7, 13, 6, 15, 3, 2, 0, 11, 5, 9, 14, 12, 10, 4),
     (14, 12, 11, 8, 1, 2, 3, 5, 15, 4, 10, 6, 7, 0, 9, 13),
     (11, 10, 5, 14, 6, 13, 9, 0, 12, 8, 15, 3, 2, 4, 7, 1),
     (13, 7, 15, 4, 1, 2, 6, 14, 9, 11, 3, 0, 8, 5, 12, 10)),
    ((2, 8, 11, 13, 15, 7, 6, 14, 3, 1, 9, 4, 0, 10, 12, 5),
     (1, 14, 2, 11, 4, 12, 3, 7, 6, 13, 10, 5, 15, 9, 0, 8),
     (4, 12, 7, 5, 1, 6, 9, 10, 0, 14, 13, 8, 2, 11, 3, 15),
     (11, 9, 5, 1, 12, 3, 13, 14, 6, 4, 7, 15, 2, 0, 8, 10)),
)
_TWOFISH_MDS = ((0x01, 0xEF, 0x5B, 0x5B), (0x5B, 0xEF, 0xEF, 0x01),
                (0xEF, 0x5B, 0x01, 0xEF), (0xEF, 0x01, 0xEF, 0x5B))
_TWOFISH_RS = ((0x01, 0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E),
               (0xA4, 0x56, 0x82, 0xF3, 0x1E, 0xC6, 0x68, 0xE5),
               (0x02, 0xA1, 0xFC, 0xC1, 0x47, 0xAE, 0x3D, 0x19),
               (0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E, 0x03))
# Per output byte c of h(): (final q, q of layer 0, 1, 2, 3).  Layer m XORs byte c of list
# word L_m; layer k-1 is applied to X first.  Matches CALC_K_2/CALC_K192_2/CALC_K256_2 and
# CALC_SB*_2 (twofish_common.c), where the final q is folded into mds[c][].
_TWOFISH_CHAINS = ((1, 0, 0, 1, 1), (0, 0, 1, 1, 0), (1, 1, 0, 0, 0), (0, 1, 1, 0, 1))


# --------------------------------------------------------------------------- tables


def _twofish_ror4(value: int) -> int:
    return ((value >> 1) | (value << 3)) & 15


def _twofish_q_entry(tboxes, x: int) -> int:
    """Twofish paper section 4.3.5: one q-permutation entry from the 4-bit t-tables."""
    a0, b0 = x >> 4, x & 15
    a1, b1 = a0 ^ b0, (a0 ^ _twofish_ror4(b0) ^ (8 * a0)) & 15
    a2, b2 = tboxes[0][a1], tboxes[1][b1]
    a3, b3 = a2 ^ b2, (a2 ^ _twofish_ror4(b2) ^ (8 * a2)) & 15
    return (tboxes[3][b3] << 4) | tboxes[2][a3]


def _twofish_gf_mul(a: int, b: int, poly: int) -> int:
    out = 0
    while b:
        if b & 1:
            out ^= a
        a <<= 1
        if a & 0x100:
            a ^= poly
        b >>= 1
    return out


def _twofish_column_table(column: int) -> List[int]:
    """``MDS * (u at position column)`` as a little-endian u32, for every byte u (linear)."""
    out = []
    for u in range(256):
        word = 0
        for row in range(4):
            word |= _twofish_gf_mul(_TWOFISH_MDS[row][column], u, _TWOFISH_MDS_POLY) << (8 * row)
        out.append(word)
    return out


_TWOFISH_Q = tuple(tuple(_twofish_q_entry(t, x) for x in range(256)) for t in _TWOFISH_Q_TBOXES)
_TWOFISH_QINV = tuple(tuple(sorted(range(256), key=q.__getitem__)) for q in _TWOFISH_Q)
_TWOFISH_MDS_COLUMNS = tuple(_twofish_column_table(c) for c in range(4))
# kernel mds[c][v] (twofish_common.c): MDS column c applied to the chain's final q.
_TWOFISH_KERNEL_MDS = tuple(
    tuple(_TWOFISH_MDS_COLUMNS[c][_TWOFISH_Q[_TWOFISH_CHAINS[c][0]][v]] for v in range(256))
    for c in range(4))
_TWOFISH_KERNEL_MDS_INV = tuple({word: v for v, word in enumerate(t)} for t in _TWOFISH_KERNEL_MDS)


# --------------------------------------------------------------------------- key schedule


def backend() -> str:
    """Always the pure-Python path: no common library exposes Twofish."""
    return "pure-python"


def _twofish_check_key(key: bytes) -> bytes:
    key = bytes(key)
    if len(key) not in KEY_SIZES:
        raise ValueError("Twofish key must be 16, 24 or 32 bytes, got %d" % len(key))
    return key


def _twofish_chain(c: int, x: int, layer_bytes: Sequence[int]) -> int:
    """Byte c of h() before its final q: layers k-1 .. 0, each ``q[v] ^ L_m[c]``."""
    chain = _TWOFISH_CHAINS[c]
    for m in range(len(layer_bytes) - 1, -1, -1):
        x = _TWOFISH_Q[chain[m + 1]][x] ^ layer_bytes[m]
    return x


def _twofish_h(x: int, words: Sequence[bytes]) -> int:
    """Twofish h(X, L) for 4-byte words L_0..L_{k-1} (kernel CALC_K*_2 with key bytes)."""
    out = 0
    for c in range(4):
        out ^= _TWOFISH_KERNEL_MDS[c][_twofish_chain(c, x, [w[c] for w in words])]
    return out


def _twofish_sbox_key(key: bytes) -> List[bytes]:
    """S_0..S_{k-1}: RS times each 8-byte key chunk (twofish_common.c CALC_S, sa..sp)."""
    out = []
    for base in range(0, len(key), 8):
        chunk = key[base:base + 8]
        out.append(bytes(_twofish_rs_row(row, chunk) for row in _TWOFISH_RS))
    return out


def _twofish_rs_row(row: Sequence[int], chunk: bytes) -> int:
    value = 0
    for coefficient, byte in zip(row, chunk):
        value ^= _twofish_gf_mul(coefficient, byte, _TWOFISH_RS_POLY)
    return value


def _twofish_rol(value: int, shift: int) -> int:
    return ((value << shift) | (value >> (32 - shift))) & _TWOFISH_MASK32


def _twofish_subkeys(key: bytes) -> List[int]:
    """K0..K39 exactly as CALC_K/CALC_K192/CALC_K256 store them (w then k)."""
    even = [key[i:i + 4] for i in range(0, len(key), 8)]
    odd = [key[i + 4:i + 8] for i in range(0, len(key), 8)]
    out = []
    for i in range(20):
        x = _twofish_h(2 * i, even)
        y = _twofish_rol(_twofish_h(2 * i + 1, odd), 8)
        x = (x + y) & _TWOFISH_MASK32
        out += [x, _twofish_rol((y + x) & _TWOFISH_MASK32, 9)]
    return out


def _twofish_sboxes(key: bytes) -> List[List[int]]:
    """ctx->s: S-box list L_m = S_{k-1-m} (sa..sd innermost, as CALC_SB*_2 apply them)."""
    layers = list(reversed(_twofish_sbox_key(key)))
    return [[_TWOFISH_KERNEL_MDS[c][_twofish_chain(c, x, [s[c] for s in layers])]
             for x in range(256)] for c in range(4)]


def _twofish_schedule(key: bytes) -> Tuple[List[List[int]], List[int]]:
    key = _twofish_check_key(key)
    return _twofish_sboxes(key), _twofish_subkeys(key)


def kernel_ctx(key: bytes) -> bytes:
    """The 4256 bytes of ``struct twofish_ctx`` after ``__twofish_setkey(key)`` (LE u32)."""
    sboxes, subkeys = _twofish_schedule(key)
    return _TWOFISH_CTX_WORDS.pack(*(sboxes[0] + sboxes[1] + sboxes[2] + sboxes[3] + subkeys))


# --------------------------------------------------------------------------- cipher


class Twofish:
    """Twofish with the kernel's fused S-box/MDS tables (crypto/twofish_generic.c)."""

    def __init__(self, key: bytes):
        sboxes, subkeys = _twofish_schedule(key)
        self._sboxes = tuple(tuple(s) for s in sboxes)
        self._whiten = tuple(subkeys[:8])
        self._rounds = tuple(tuple(subkeys[8 + 4 * n:12 + 4 * n]) for n in range(8))

    def encrypt_block(self, block: bytes) -> bytes:
        return self._one_block(block, self.encrypt_blocks)

    def decrypt_block(self, block: bytes) -> bytes:
        return self._one_block(block, self.decrypt_blocks)

    @staticmethod
    def _one_block(block: bytes, run) -> bytes:
        if len(block) != BLOCK_SIZE:
            raise ValueError("Twofish block must be 16 bytes, got %d" % len(block))
        return run(block)

    def encrypt_blocks(self, data: bytes) -> bytes:
        """ECB-encrypt ``data`` (length a multiple of 16): ENCCYCLE 0..7 per block."""
        words = _twofish_words(data)
        s0, s1, s2, s3 = self._sboxes
        w0, w1, w2, w3, w4, w5, w6, w7 = self._whiten
        rounds, out, mask = self._rounds, [], _TWOFISH_MASK32
        for i in range(0, len(words), 4):
            a, b, c, d = words[i] ^ w0, words[i + 1] ^ w1, words[i + 2] ^ w2, words[i + 3] ^ w3
            for k0, k1, k2, k3 in rounds:
                x = s0[a & 255] ^ s1[a >> 8 & 255] ^ s2[a >> 16 & 255] ^ s3[a >> 24]
                y = s1[b & 255] ^ s2[b >> 8 & 255] ^ s3[b >> 16 & 255] ^ s0[b >> 24]
                x = x + y
                c ^= (x + k0) & mask
                c = (c >> 1) | (c << 31) & mask
                d = ((d << 1) & mask | d >> 31) ^ ((x + y + k1) & mask)
                x = s0[c & 255] ^ s1[c >> 8 & 255] ^ s2[c >> 16 & 255] ^ s3[c >> 24]
                y = s1[d & 255] ^ s2[d >> 8 & 255] ^ s3[d >> 16 & 255] ^ s0[d >> 24]
                x = x + y
                a ^= (x + k2) & mask
                a = (a >> 1) | (a << 31) & mask
                b = ((b << 1) & mask | b >> 31) ^ ((x + y + k3) & mask)
            out += (c ^ w4, d ^ w5, a ^ w6, b ^ w7)
        return struct.pack("<%dI" % len(out), *out)

    def decrypt_blocks(self, data: bytes) -> bytes:
        """ECB-decrypt ``data`` (length a multiple of 16): DECCYCLE 7..0 per block."""
        words = _twofish_words(data)
        s0, s1, s2, s3 = self._sboxes
        w0, w1, w2, w3, w4, w5, w6, w7 = self._whiten
        rounds, out, mask = self._rounds[::-1], [], _TWOFISH_MASK32
        for i in range(0, len(words), 4):
            c, d, a, b = words[i] ^ w4, words[i + 1] ^ w5, words[i + 2] ^ w6, words[i + 3] ^ w7
            for k0, k1, k2, k3 in rounds:
                x = s0[c & 255] ^ s1[c >> 8 & 255] ^ s2[c >> 16 & 255] ^ s3[c >> 24]
                y = s1[d & 255] ^ s2[d >> 8 & 255] ^ s3[d >> 16 & 255] ^ s0[d >> 24]
                x = x + y
                b ^= (x + y + k3) & mask
                b = (b >> 1) | (b << 31) & mask
                a = ((a << 1) & mask | a >> 31) ^ ((x + k2) & mask)
                x = s0[a & 255] ^ s1[a >> 8 & 255] ^ s2[a >> 16 & 255] ^ s3[a >> 24]
                y = s1[b & 255] ^ s2[b >> 8 & 255] ^ s3[b >> 16 & 255] ^ s0[b >> 24]
                x = x + y
                d ^= (x + y + k1) & mask
                d = (d >> 1) | (d << 31) & mask
                c = ((c << 1) & mask | c >> 31) ^ ((x + k0) & mask)
            out += (a ^ w0, b ^ w1, c ^ w2, d ^ w3)
        return struct.pack("<%dI" % len(out), *out)


def _twofish_words(data: bytes) -> Tuple[int, ...]:
    if len(data) % BLOCK_SIZE:
        raise ValueError("Twofish ECB data must be a multiple of 16 bytes, got %d" % len(data))
    return struct.unpack("<%dI" % (len(data) // 4), data)


def new(key: bytes) -> Twofish:
    return Twofish(key)


# --------------------------------------------------------------------------- ctx prefilter


def looks_like_ctx(buf: bytes, offset: int = 0) -> bool:
    """Cheap test that ``buf[offset:]`` starts with a plausible ``struct twofish_ctx``.

    Every ``s[c][x]`` is the kernel ``mds[c]`` image of a byte and ``x -> byte`` is a
    permutation (q and XOR are bijections), so each s-row must be 256 distinct members of a
    fixed 256-word set.  A random u32 is a member with probability 2^-24, so random memory
    fails on the first word; w/k are unconstrained and not checked here.
    """
    if offset < 0 or len(buf) - offset < KERNEL_CTX_SIZE:
        return False
    if struct.unpack_from("<I", buf, offset)[0] not in _TWOFISH_KERNEL_MDS_INV[0]:
        return False  # the cheap early exit a memory scanner hits almost always
    words = struct.unpack_from("<1024I", buf, offset)
    for c in range(4):
        inverse = _TWOFISH_KERNEL_MDS_INV[c]
        row = words[256 * c:256 * (c + 1)]
        if row[0] not in inverse or len({inverse.get(w, -1) for w in row} - {-1}) != 256:
            return False
    return True


# --------------------------------------------------------------------------- key recovery


def _twofish_mds_inverse() -> Tuple[Dict[int, int], ...]:
    """Per output byte r: word-byte value -> its contribution to the MDS^-1 product."""
    rows = [list(row) + [int(i == j) for j in range(4)] for i, row in enumerate(_TWOFISH_MDS)]
    for col in range(4):
        pivot = next(r for r in range(col, 4) if rows[r][col])
        rows[col], rows[pivot] = rows[pivot], rows[col]
        scale = next(v for v in range(1, 256)
                     if _twofish_gf_mul(rows[col][col], v, _TWOFISH_MDS_POLY) == 1)
        rows[col] = [_twofish_gf_mul(e, scale, _TWOFISH_MDS_POLY) for e in rows[col]]
        for r in range(4):
            if r != col and rows[r][col]:
                f = rows[r][col]
                rows[r] = [e ^ _twofish_gf_mul(f, p, _TWOFISH_MDS_POLY)
                           for e, p in zip(rows[r], rows[col])]
    inv = [row[4:] for row in rows]
    return tuple({u: sum(_twofish_gf_mul(inv[c][r], u, _TWOFISH_MDS_POLY) << (8 * c)
                         for c in range(4)) for u in range(256)} for r in range(4))


_TWOFISH_MDS_INV_TABLES = _twofish_mds_inverse()


def _twofish_unmix(word: int) -> List[int]:
    """h() output word -> the four chain bytes before their final q (MDS^-1 then q^-1)."""
    t = _TWOFISH_MDS_INV_TABLES
    pre = t[0][word & 255] ^ t[1][word >> 8 & 255] ^ t[2][word >> 16 & 255] ^ t[3][word >> 24]
    return [_TWOFISH_QINV[_TWOFISH_CHAINS[c][0]][pre >> (8 * c) & 255] for c in range(4)]


def _twofish_h_outputs(subkeys: Sequence[int]) -> Tuple[List[int], List[int]]:
    """Invert the PHT/rotations: h(2i, Me) and h(2i+1, Mo) for i = 0..19."""
    even, odd = [], []
    for i in range(20):
        k0, k1 = subkeys[2 * i], subkeys[2 * i + 1]
        y = ((k1 >> 9 | k1 << 23) - k0) & _TWOFISH_MASK32
        even.append((k0 - y) & _TWOFISH_MASK32)
        odd.append((y >> 8 | y << 24) & _TWOFISH_MASK32)
    return even, odd


def _twofish_inner_values(c: int, k: int, xs: Sequence[int]) -> Dict[Tuple[int, ...], List[tuple]]:
    """Forward half: for every guess of L_{k-1}..L_2, the value f with ``v_1 = f ^ L_1``.

    Keyed by XOR differences against the first sample, which cancel the unknown L_1.
    k=2 has no guess (f = q[x]), k=3 has 256, k=4 has 65536.
    """
    chain, table = _TWOFISH_CHAINS[c], {}
    inner = [((), [_TWOFISH_Q[chain[k]][x] for x in xs])]
    for m in range(k - 1, 1, -1):  # XOR L_m, then layer m-1's q
        q_next = _TWOFISH_Q[chain[m]]
        inner = [(guess + (lm,), [q_next[v ^ lm] for v in vals])
                 for guess, vals in inner for lm in range(256)]
    for guess, f in inner:
        table.setdefault(tuple(v ^ f[0] for v in f[1:]), []).append((guess, f[0]))
    return table


def _twofish_solve_chain(c: int, k: int, xs: Sequence[int], vs: Sequence[int]) -> List[List[int]]:
    """All (L_0..L_{k-1}) byte tuples with chain(c, x) == v for every sample."""
    probe = 5
    table = _twofish_inner_values(c, k, xs[:probe])
    q0inv = _TWOFISH_QINV[_TWOFISH_CHAINS[c][1]]
    found = []
    for l0 in range(256):
        b = [q0inv[v ^ l0] for v in vs[:probe]]
        for guess, f0 in table.get(tuple(v ^ b[0] for v in b[1:]), ()):
            layers = [l0, b[0] ^ f0] + list(reversed(guess))
            if all(_twofish_chain(c, x, layers) == v for x, v in zip(xs, vs)):
                found.append(layers)
    return found


def _twofish_solve_list(k: int, xs: Sequence[int], outputs: Sequence[int]):
    """Per byte position: candidate L-byte tuples, or None when a position has none."""
    unmixed = [_twofish_unmix(word) for word in outputs]
    per_c = []
    for c in range(4):
        found = _twofish_solve_chain(c, k, xs, [u[c] for u in unmixed])
        if not found:
            return None
        per_c.append(found)
    return per_c


def _twofish_assemble(k: int, even, odd) -> List[bytes]:
    """Every key built from one candidate per (list, byte position); usually exactly one."""
    keys = [bytearray(8 * k)]
    for word_offset, per_c in ((0, even), (4, odd)):
        for c, candidates in enumerate(per_c):
            grown = []
            for key in keys:
                for layers in candidates:
                    trial = bytearray(key)
                    for m in range(k):
                        trial[8 * m + word_offset + c] = layers[m]
                    grown.append(trial)
            keys = grown
    return [bytes(key) for key in keys]


def _twofish_recover(ctx: bytes, key_len: int) -> Optional[bytes]:
    k = key_len // 8
    even, odd = _twofish_h_outputs(_TWOFISH_CTX_WORDS.unpack(ctx)[1024:])
    even_layers = _twofish_solve_list(k, range(0, 40, 2), even)
    odd_layers = even_layers and _twofish_solve_list(k, range(1, 40, 2), odd)
    if not odd_layers:
        return None
    for key in _twofish_assemble(k, even_layers, odd_layers):
        if kernel_ctx(key) == ctx:
            return key
    return None


def key_from_ctx(ctx: bytes, key_len: Optional[int] = None) -> Optional[bytes]:
    """The raw key whose ``kernel_ctx`` is exactly ``ctx[:4256]``, or ``None``.

    ``key_len`` None tries 16, 24 then 32 bytes (cheapest first; at most one length can
    reproduce a given context exactly).  Every answer is confirmed against the full context,
    so this is also a detector: arbitrary memory returns ``None``.
    """
    ctx = bytes(ctx[:KERNEL_CTX_SIZE])
    if key_len is not None and key_len not in KEY_SIZES:
        raise ValueError("Twofish key length must be 16, 24 or 32, got %r" % key_len)
    if not looks_like_ctx(ctx):
        return None
    for length in (key_len,) if key_len else KEY_SIZES:
        key = _twofish_recover(ctx, length)
        if key is not None:
            return key
    return None

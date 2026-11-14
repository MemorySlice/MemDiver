"""Serpent block cipher, byte-identical to the Linux kernel, for proving dm-crypt keys from memory.

Self-contained on purpose: at module level this file imports only the Python standard library
(no MemDiver, no Volatility 3, no sibling module, no relative import) and never reads
``__file__``, so it can be pasted verbatim into a generated single-file plugin.  There is no
library accelerator: ``backend()`` always reports ``"pure-python"``.

Kernel semantics reproduced here (v6.8, crypto/serpent_generic.c, include/crypto/serpent.h)
--------------------------------------------------------------------------------------------
``struct serpent_ctx { u32 expkey[SERPENT_EXPKEY_WORDS]; }`` -- 132 words, 528 bytes.
``__serpent_setkey()`` accepts 0..32 key bytes, appends one ``0x01`` byte to a shorter key and
zero-fills to 32 bytes, loads eight little-endian words, expands the prekeys
``w_i = rol32(w_{i-8} ^ w_{i-5} ^ w_{i-3} ^ w_{i-1} ^ 0x9e3779b9 ^ i, 11)`` and stores the
FINAL subkeys (after the bitsliced S-boxes, S3 for K0, S2 for K1, ...) in ``expkey``.  Blocks
are loaded and stored with ``get/put_unaligned_le32``.  This is the byte order of the NESSIE
vectors; the original Anderson/Biham/Knudsen submission vectors (``ecb_vk.txt`` ...) print
key, plaintext and ciphertext as big-endian numbers and match only after reversing all three
(the kernel's removed ``tnepres`` variant did that reversal).

Two implementations
-------------------
``Serpent.encrypt_block``/``decrypt_block`` are the readable reference: S-boxes are 16-entry
tables applied to each of the 32 bit-columns of the four words.  ``encrypt_blocks`` and
``decrypt_blocks`` run the same rounds once for N blocks at a time by packing word k of every
block into ONE Python int (32 bits per lane); each S-box is evaluated as its algebraic normal
form (pure AND/XOR on the packed ints), rotations use per-lane masks.  Measured (M1 Max,
CPython 3.11, best of several runs), ECB decrypt::

    reference per-block :  512 B  ~ 25 ms       4096 B  ~ 200 ms
    lane-packed         :  512 B  ~ 0.12 ms     4096 B  ~ 0.32 ms

Key recovery from memory
------------------------
``key_from_ctx`` inverts the S-boxes of a 528-byte ``expkey`` to the prekeys, verifies the
recurrence for all 124 equations it can check (3968 bits -- a detector for arbitrary memory)
and runs the recurrence backwards to the 32 padded key bytes.  ``looks_like_ctx`` is the cheap
prefilter: three S-box groups, four equations (a 128-bit filter).  An all-zero buffer is never a
valid context: inverse S-boxes map zero words to all-0/all-1 words, which cannot satisfy a
recurrence that XORs in ``0x9e3779b9 ^ i``.
"""

import struct
from typing import Dict, List, Optional, Sequence, Tuple

BLOCK_SIZE = 16
NAME = "serpent"
KEY_SIZES = (16, 24, 32)  # key sizes dm-crypt passes to the "serpent" cipher
KERNEL_CTX_SIZE = 528  # sizeof(struct serpent_ctx): SERPENT_EXPKEY_WORDS (132) * 4

_serpent_MAX_KEY_SIZE = 32  # SERPENT_MAX_KEY_SIZE
_serpent_ROUNDS = 32
_serpent_EXPKEY_WORDS = 132
_serpent_PHI = 0x9E3779B9  # crypto/serpent_generic.c: #define PHI
_serpent_MASK32 = 0xFFFFFFFF
_serpent_U32X4 = struct.Struct("<4I")
_serpent_CTX = struct.Struct("<132I")

# The eight Serpent S-boxes (Anderson, Biham, Knudsen 1998, section 2 / appendix A.5).
_serpent_SBOXES = (
    (3, 8, 15, 1, 10, 6, 5, 11, 14, 13, 4, 2, 7, 0, 9, 12),
    (15, 12, 2, 7, 9, 0, 5, 10, 1, 11, 14, 8, 6, 13, 3, 4),
    (8, 6, 7, 9, 3, 12, 10, 15, 13, 1, 14, 4, 0, 11, 5, 2),
    (0, 15, 11, 8, 12, 9, 6, 3, 13, 1, 2, 4, 10, 7, 5, 14),
    (1, 15, 8, 3, 12, 0, 11, 6, 2, 5, 4, 10, 9, 14, 7, 13),
    (15, 5, 2, 11, 4, 10, 9, 12, 0, 3, 14, 8, 13, 6, 7, 1),
    (7, 2, 12, 5, 8, 4, 6, 11, 14, 9, 1, 15, 13, 3, 10, 0),
    (1, 13, 15, 0, 14, 8, 2, 11, 7, 4, 12, 10, 9, 3, 5, 6),
)


def _serpent_invert_table(table: Sequence[int]) -> Tuple[int, ...]:
    inverse = [0] * 16
    for index, value in enumerate(table):
        inverse[value] = index
    return tuple(inverse)


_serpent_INV_SBOXES = tuple(_serpent_invert_table(box) for box in _serpent_SBOXES)


def backend() -> str:
    """The active implementation; Serpent has no library accelerator, so always ``"pure-python"``."""
    return "pure-python"


# --------------------------------------------------------------------------- word helpers


def _serpent_rol(value: int, count: int) -> int:
    return ((value << count) | (value >> (32 - count))) & _serpent_MASK32


def _serpent_ror(value: int, count: int) -> int:
    return _serpent_rol(value, 32 - count)


def _serpent_sbox_columns(table: Sequence[int], words: Sequence[int]) -> List[int]:
    """Reference S-box: apply ``table`` to each bit column (word k holds bit k of the nibble)."""
    out = [0, 0, 0, 0]
    for bit in range(32):
        nibble = 0
        for k in range(4):
            nibble |= ((words[k] >> bit) & 1) << k
        value = table[nibble]
        for k in range(4):
            out[k] |= ((value >> k) & 1) << bit
    return out


def _serpent_lt(x: List[int]) -> List[int]:
    """The Serpent linear transformation (crypto/serpent_generic.c ``LK``/``KL`` core)."""
    x0, x1, x2, x3 = x
    x0 = _serpent_rol(x0, 13)
    x2 = _serpent_rol(x2, 3)
    x1 ^= x0 ^ x2
    x3 ^= x2 ^ ((x0 << 3) & _serpent_MASK32)
    x1 = _serpent_rol(x1, 1)
    x3 = _serpent_rol(x3, 7)
    x0 ^= x1 ^ x3
    x2 ^= x3 ^ ((x1 << 7) & _serpent_MASK32)
    return [_serpent_rol(x0, 5), x1, _serpent_rol(x2, 22), x3]


def _serpent_inv_lt(x: List[int]) -> List[int]:
    """Inverse of :func:`_serpent_lt`."""
    x0, x1, x2, x3 = x
    x2 = _serpent_ror(x2, 22)
    x0 = _serpent_ror(x0, 5)
    x2 ^= x3 ^ ((x1 << 7) & _serpent_MASK32)
    x0 ^= x1 ^ x3
    x3 = _serpent_ror(x3, 7)
    x1 = _serpent_ror(x1, 1)
    x3 ^= x2 ^ ((x0 << 3) & _serpent_MASK32)
    x1 ^= x0 ^ x2
    return [_serpent_ror(x0, 13), x1, _serpent_ror(x2, 3), x3]


# --------------------------------------------------------------------------- key schedule


def _serpent_padded_key(key: bytes) -> bytes:
    """``__serpent_setkey()``: copy, append 0x01 if shorter than 32 bytes, zero-fill."""
    key = bytes(key)
    if len(key) > _serpent_MAX_KEY_SIZE:
        raise ValueError("serpent key must be 0..32 bytes, got %d" % len(key))
    if len(key) < _serpent_MAX_KEY_SIZE:
        key += b"\x01"
    return key.ljust(_serpent_MAX_KEY_SIZE, b"\x00")


def _serpent_prekeys(key: bytes) -> List[int]:
    """The 132 prekeys w_0..w_131 (w_-8..w_-1 are the padded key words)."""
    words = list(struct.unpack("<8I", _serpent_padded_key(key)))
    for i in range(_serpent_EXPKEY_WORDS):
        mixed = words[i] ^ words[i + 3] ^ words[i + 5] ^ words[i + 7] ^ _serpent_PHI ^ i
        words.append(_serpent_rol(mixed, 11))
    return words[8:]


def _serpent_subkey_sbox(group: int) -> int:
    """K_i uses S-box (3 - i) mod 8: S3 for K0, S2 for K1, ... (``__serpent_setkey_sbox``)."""
    return (3 - group) % 8


def _serpent_expand_key(key: bytes) -> List[int]:
    """The 132 words of ``serpent_ctx.expkey`` (reference S-boxes)."""
    prekeys = _serpent_prekeys(key)
    expkey = []  # type: List[int]
    for group in range(_serpent_ROUNDS + 1):
        table = _serpent_SBOXES[_serpent_subkey_sbox(group)]
        expkey.extend(_serpent_sbox_columns(table, prekeys[4 * group:4 * group + 4]))
    return expkey


def kernel_ctx(key: bytes) -> bytes:
    """The 528 bytes of ``struct serpent_ctx`` the kernel holds after ``serpent_setkey(key)``."""
    return _serpent_CTX.pack(*_serpent_expand_key(key))


# --------------------------------------------------------------------------- packed S-boxes (ANF)


def _serpent_anf(table: Sequence[int], bit: int) -> Tuple[int, ...]:
    """Monomials (bitmasks over the 4 input words) whose XOR is output ``bit`` of ``table``."""
    coeffs = [(table[x] >> bit) & 1 for x in range(16)]
    for var in range(4):  # Moebius transform: truth table -> algebraic normal form
        for x in range(16):
            if x & (1 << var):
                coeffs[x] ^= coeffs[x ^ (1 << var)]
    return tuple(m for m in range(16) if coeffs[m])


def _serpent_anf_box(table: Sequence[int]) -> Tuple[Tuple[int, ...], ...]:
    return tuple(_serpent_anf(table, bit) for bit in range(4))


_serpent_ANF = tuple(_serpent_anf_box(box) for box in _serpent_SBOXES)
_serpent_INV_ANF = tuple(_serpent_anf_box(box) for box in _serpent_INV_SBOXES)


def _serpent_sbox_packed(anf: Sequence[Sequence[int]], x: Sequence[int], ones: int) -> List[int]:
    """Evaluate an S-box on packed words: every monomial once, then XOR per output bit."""
    x0, x1, x2, x3 = x
    x01, x02, x12 = x0 & x1, x0 & x2, x1 & x2
    x012 = x01 & x2
    monomials = (ones, x0, x1, x01, x2, x02, x12, x012,
                 x3, x0 & x3, x1 & x3, x01 & x3, x2 & x3, x02 & x3, x12 & x3, x012 & x3)
    out = []
    for terms in anf:
        value = 0
        for term in terms:
            value ^= monomials[term]
        out.append(value)
    return out


# --------------------------------------------------------------------------- lane packing


class _serpent_Lanes(object):
    """Masks and replicated subkeys for N 32-bit lanes packed into one int."""

    def __init__(self, lanes: int, expkey: Sequence[int]):
        self.ones = (1 << (32 * lanes)) - 1
        self._replicate = self.ones // _serpent_MASK32  # 1 in the low bit of every lane
        self._rol_masks = {}  # type: Dict[int, Tuple[int, int]]
        self.subkeys = [k * self._replicate for k in expkey]

    def _masks(self, count: int) -> Tuple[int, int]:
        """(bits that stay in their lane after ``<< count``, the ``count`` low bits) per lane."""
        masks = self._rol_masks.get(count)
        if masks is None:
            high = ((_serpent_MASK32 << count) & _serpent_MASK32) * self._replicate
            masks = self._rol_masks[count] = (high, ((1 << count) - 1) * self._replicate)
        return masks

    def rol(self, value: int, count: int) -> int:
        high, low = self._masks(count)
        return ((value << count) & high) | ((value >> (32 - count)) & low)

    def shl(self, value: int, count: int) -> int:
        return (value << count) & self._masks(count)[0]

    def lt(self, x: List[int]) -> List[int]:
        x0, x1, x2, x3 = x
        x0 = self.rol(x0, 13)
        x2 = self.rol(x2, 3)
        x1 ^= x0 ^ x2
        x3 ^= x2 ^ self.shl(x0, 3)
        x1 = self.rol(x1, 1)
        x3 = self.rol(x3, 7)
        x0 ^= x1 ^ x3
        x2 ^= x3 ^ self.shl(x1, 7)
        return [self.rol(x0, 5), x1, self.rol(x2, 22), x3]

    def inv_lt(self, x: List[int]) -> List[int]:
        x0, x1, x2, x3 = x
        x2 = self.rol(x2, 10)
        x0 = self.rol(x0, 27)
        x2 ^= x3 ^ self.shl(x1, 7)
        x0 ^= x1 ^ x3
        x3 = self.rol(x3, 25)
        x1 = self.rol(x1, 31)
        x3 ^= x2 ^ self.shl(x0, 3)
        x1 ^= x0 ^ x2
        return [self.rol(x0, 19), x1, self.rol(x2, 29), x3]

    def add_key(self, x: List[int], group: int) -> List[int]:
        k = self.subkeys[4 * group:4 * group + 4]
        return [x[0] ^ k[0], x[1] ^ k[1], x[2] ^ k[2], x[3] ^ k[3]]


def _serpent_pack(data: bytes, blocks: int) -> List[int]:
    """Word k of every block into one little-endian int, lane j = block j."""
    packed = []
    for k in range(4):
        lane_bytes = bytearray(4 * blocks)
        for byte in range(4):
            lane_bytes[byte::4] = data[4 * k + byte::16]
        packed.append(int.from_bytes(bytes(lane_bytes), "little"))
    return packed


def _serpent_unpack(words: Sequence[int], blocks: int) -> bytes:
    out = bytearray(16 * blocks)
    for k in range(4):
        lane_bytes = words[k].to_bytes(4 * blocks, "little")
        for byte in range(4):
            out[4 * k + byte::16] = lane_bytes[byte::4]
    return bytes(out)


def _serpent_check_blocks(data: bytes) -> bytes:
    data = bytes(data)
    if len(data) % BLOCK_SIZE:
        raise ValueError("serpent ECB data must be a multiple of 16 bytes, got %d" % len(data))
    return data


def _serpent_check_block(block: bytes) -> bytes:
    block = bytes(block)
    if len(block) != BLOCK_SIZE:
        raise ValueError("serpent block must be 16 bytes, got %d" % len(block))
    return block


# --------------------------------------------------------------------------- cipher


class Serpent(object):
    """Serpent with a kernel key schedule (``crypto/serpent_generic.c``)."""

    _LANE_CACHE_LIMIT = 8

    def __init__(self, key: bytes):
        self.expkey = _serpent_expand_key(key)
        self._lanes = {}  # type: Dict[int, _serpent_Lanes]

    def _subkey(self, group: int) -> List[int]:
        return self.expkey[4 * group:4 * group + 4]

    def encrypt_block(self, block: bytes) -> bytes:
        """Reference path: ``__serpent_encrypt()`` with table S-boxes."""
        x = list(_serpent_U32X4.unpack(_serpent_check_block(block)))
        for rnd in range(_serpent_ROUNDS):
            x = [a ^ k for a, k in zip(x, self._subkey(rnd))]
            x = _serpent_sbox_columns(_serpent_SBOXES[rnd % 8], x)
            x = _serpent_lt(x) if rnd < _serpent_ROUNDS - 1 else x
        x = [a ^ k for a, k in zip(x, self._subkey(_serpent_ROUNDS))]
        return _serpent_U32X4.pack(*x)

    def decrypt_block(self, block: bytes) -> bytes:
        """Reference path: ``__serpent_decrypt()`` with table S-boxes."""
        x = list(_serpent_U32X4.unpack(_serpent_check_block(block)))
        x = [a ^ k for a, k in zip(x, self._subkey(_serpent_ROUNDS))]
        for rnd in reversed(range(_serpent_ROUNDS)):
            x = _serpent_inv_lt(x) if rnd < _serpent_ROUNDS - 1 else x
            x = _serpent_sbox_columns(_serpent_INV_SBOXES[rnd % 8], x)
            x = [a ^ k for a, k in zip(x, self._subkey(rnd))]
        return _serpent_U32X4.pack(*x)

    def _lanes_for(self, blocks: int) -> _serpent_Lanes:
        lanes = self._lanes.get(blocks)
        if lanes is None:
            if len(self._lanes) >= self._LANE_CACHE_LIMIT:
                self._lanes.clear()
            lanes = self._lanes[blocks] = _serpent_Lanes(blocks, self.expkey)
        return lanes

    def encrypt_blocks(self, data: bytes) -> bytes:
        """ECB encryption of any multiple of 16 bytes, all blocks in one lane-packed pass."""
        data = _serpent_check_blocks(data)
        blocks = len(data) // BLOCK_SIZE
        if not blocks:
            return b""
        lanes = self._lanes_for(blocks)
        x = _serpent_pack(data, blocks)
        for rnd in range(_serpent_ROUNDS):
            x = _serpent_sbox_packed(_serpent_ANF[rnd % 8], lanes.add_key(x, rnd), lanes.ones)
            x = lanes.lt(x) if rnd < _serpent_ROUNDS - 1 else x
        return _serpent_unpack(lanes.add_key(x, _serpent_ROUNDS), blocks)

    def decrypt_blocks(self, data: bytes) -> bytes:
        """ECB decryption of any multiple of 16 bytes, all blocks in one lane-packed pass."""
        data = _serpent_check_blocks(data)
        blocks = len(data) // BLOCK_SIZE
        if not blocks:
            return b""
        lanes = self._lanes_for(blocks)
        x = lanes.add_key(_serpent_pack(data, blocks), _serpent_ROUNDS)
        for rnd in reversed(range(_serpent_ROUNDS)):
            x = lanes.inv_lt(x) if rnd < _serpent_ROUNDS - 1 else x
            x = _serpent_sbox_packed(_serpent_INV_ANF[rnd % 8], x, lanes.ones)
            x = lanes.add_key(x, rnd)
        return _serpent_unpack(x, blocks)


def new(key: bytes) -> Serpent:
    """A :class:`Serpent` instance for ``key`` (0..32 bytes; dm-crypt uses 16, 24 or 32)."""
    return Serpent(key)


# --------------------------------------------------------------------------- key recovery


def _serpent_unsbox_group(words: Sequence[int], group: int) -> List[int]:
    """Prekeys w_4g..w_4g+3 from subkey K_g (inverse of the setkey S-box)."""
    anf = _serpent_INV_ANF[_serpent_subkey_sbox(group)]
    return _serpent_sbox_packed(anf, words, _serpent_MASK32)


def _serpent_recurrence_holds(prekeys: Sequence[int], i: int) -> bool:
    """w_i == rol32(w_{i-8} ^ w_{i-5} ^ w_{i-3} ^ w_{i-1} ^ PHI ^ i, 11)."""
    mixed = prekeys[i - 8] ^ prekeys[i - 5] ^ prekeys[i - 3] ^ prekeys[i - 1] ^ _serpent_PHI ^ i
    return prekeys[i] == _serpent_rol(mixed, 11)


def _serpent_ctx_prekeys(words: Sequence[int], groups: int) -> List[int]:
    prekeys = []  # type: List[int]
    for group in range(groups):
        prekeys.extend(_serpent_unsbox_group(words[4 * group:4 * group + 4], group))
    return prekeys


PHI = _serpent_PHI  # public: memory scanners evaluate the prekey recurrence themselves


def inverse_subkey_anf(group: int) -> tuple:
    """Algebraic normal form of the inverse S-box ``__serpent_setkey`` applied to subkey group
    ``group`` (bit column in -> out). Public for memory scanners that invert many subkey words at
    once with AND/XOR (``linux.dmcrypt --nosymbols``)."""
    return _serpent_INV_ANF[_serpent_subkey_sbox(group)]


def looks_like_ctx(buf: bytes, offset: int = 0) -> bool:
    """Cheap prefilter: do the first 48 bytes at ``offset`` start a ``serpent_ctx``?

    Inverts the first three S-box groups (prekeys w_0..w_11) and checks the four recurrence
    equations i = 8..11 among them -- 128 bits, so random memory passes with p ~ 2^-128.
    """
    if offset < 0 or len(buf) - offset < 48:
        return False
    words = struct.unpack_from("<12I", buf, offset)
    prekeys = _serpent_ctx_prekeys(words, 3)
    return all(_serpent_recurrence_holds(prekeys, i) for i in range(8, 12))


def _serpent_key_words(prekeys: Sequence[int]) -> List[int]:
    """Run the recurrence backwards from w_0..w_7 to w_-8..w_-1 (the padded key words)."""
    w = [0] * 8 + list(prekeys[:8])  # w[j + 8] holds w_j
    for i in range(7, -1, -1):  # w_{i-8} = ror32(w_i, 11) ^ w_{i-5} ^ w_{i-3} ^ w_{i-1} ^ PHI ^ i
        w[i] = _serpent_ror(w[i + 8], 11) ^ w[i + 3] ^ w[i + 5] ^ w[i + 7] ^ _serpent_PHI ^ i
    return w[:8]


def _serpent_unpad(padded: bytes, key_len: Optional[int]) -> Optional[bytes]:
    if key_len is None or key_len == _serpent_MAX_KEY_SIZE:
        return padded
    if not 0 <= key_len < _serpent_MAX_KEY_SIZE:
        raise ValueError("key_len must be 0..32, got %r" % (key_len,))
    if padded[key_len] != 1 or any(padded[key_len + 1:]):
        return None
    return padded[:key_len]


def key_from_ctx(ctx: bytes, key_len: Optional[int] = None) -> Optional[bytes]:
    """The key behind a 528-byte ``serpent_ctx.expkey``, or ``None`` if it is not one.

    All 124 recurrence equations (i = 8..131) must hold, so a hit on arbitrary memory is a
    proof.  With ``key_len`` < 32 the padding (``0x01`` then zeros) must also match and the
    first ``key_len`` bytes are returned; otherwise the 32 padded key bytes are returned.
    """
    if len(ctx) < KERNEL_CTX_SIZE:
        return None
    words = _serpent_CTX.unpack_from(bytes(ctx[:KERNEL_CTX_SIZE]))
    prekeys = _serpent_ctx_prekeys(words, _serpent_ROUNDS + 1)
    if not all(_serpent_recurrence_holds(prekeys, i) for i in range(8, _serpent_EXPKEY_WORDS)):
        return None
    padded = struct.pack("<8I", *_serpent_key_words(prekeys))
    return _serpent_unpad(padded, key_len)

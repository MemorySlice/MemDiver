"""Cheap batch screens in front of the memory-proof format oracles.

A memory-proof oracle (``derived-state``, ``packet-residue``) searches the
whole reference memory for every candidate: ~20 ms (derived state) to tens of
seconds (an SSH chacha20-poly1305 packet search) per candidate on a 30-50 MB
process image, against ~700k windows in a stride-1 sweep. A screen decides, for
a whole batch at once, which candidates are worth that search:

``aes-schedule`` (``derived-state``, chain ``aes``, 16/24/32-byte candidates)
    EXACT. The oracle proves an AES key only by finding its schedule after
    round key 0 (natural, word-swapped, or of the word-swapped candidate:
    ``state_proof.aes_needles``) somewhere in memory. Any 16 bytes of such a
    needle contain one 8-byte word aligned to the memory buffer, so a needle
    whose first 16 bytes contribute no word to the buffer's aligned-word index
    cannot be resident. Computed for the batch with numpy (the first four
    derived schedule words need one S-box lookup per byte).
``chacha-sigma-state`` (SSH chacha20-poly1305 / ChaCha20 keys: ``packet-residue``
    mode P, ``derived-state`` chain ``chacha20-keystream``)
    A LOCATOR, not a proof condition: every 32-byte half must sit in a
    constant-led ChaCha20 state (``expand 32-byte k`` right before it), the
    ``chacha-sigma`` family of ``keyscan``. A key whose cipher state was wiped
    (or kept in OpenSSL's constant-less ``PROV_CHACHA20_CTX``) is not admitted
    although a packet it authenticated may still be resident; a full packet
    search per window is not affordable.
``none``
    Every other (format, chain, length): every candidate is admitted and the
    oracle searches memory for each.

A screen never proves anything: an admitted candidate still needs the
oracle's ``proven`` verdict.
"""

from __future__ import annotations

from typing import Any, List, Optional, Sequence, Set

import numpy as np

SCREEN_AES = "aes-schedule"
SCREEN_CHACHA = "chacha-sigma-state"
SCREEN_NONE = "none"
#: Screens that never drop a key the oracle would prove (``aes-schedule``:
#: the proof needs the schedule resident). Only the others need the
#: unscreened fallback of ``engine.screen_fallback``.
EXACT_SCREENS = frozenset({SCREEN_AES, SCREEN_NONE})

AES_SCREEN_LENGTHS = (16, 24, 32)
CHACHA_HALF = 32
SIGMA = b"expand 32-byte k"
_WORD = 8


class MemoryIndex:
    """The reference memory's aligned 8-byte words and ChaCha states, built lazily."""

    def __init__(self, data: bytes) -> None:
        self._data = data
        self._words: Optional[np.ndarray] = None
        self._sigma_keys: Optional[Set[bytes]] = None

    @property
    def words(self) -> np.ndarray:
        """Sorted unique little-endian ``uint64`` of every 8-aligned word of the buffer."""
        if self._words is None:
            usable = len(self._data) // _WORD * _WORD
            self._words = np.unique(np.frombuffer(self._data, dtype="<u8", count=usable // _WORD))
        return self._words

    @property
    def sigma_keys(self) -> Set[bytes]:
        """Every 32 bytes that directly follow ``expand 32-byte k`` in the buffer."""
        if self._sigma_keys is None:
            keys: Set[bytes] = set()
            position = self._data.find(SIGMA)
            while position >= 0:
                start = position + len(SIGMA)
                key = self._data[start:start + CHACHA_HALF]
                if len(key) == CHACHA_HALF:
                    keys.add(bytes(key))
                position = self._data.find(SIGMA, position + 1)
            self._sigma_keys = keys
        return self._sigma_keys

    def has_any_word(self, blocks: np.ndarray) -> np.ndarray:
        """Per row of 16-byte *blocks*: does any 8-byte sub-word occur aligned in memory?"""
        words = self.words
        found = np.zeros(len(blocks), dtype=bool)
        if not len(words) or not len(blocks):
            return found
        for shift in range(_WORD):
            sub = np.ascontiguousarray(blocks[:, shift:shift + _WORD]).view("<u8").ravel()
            at = np.minimum(np.searchsorted(words, sub), len(words) - 1)
            found |= words[at] == sub
        return found


def screen_name(kind: str, built: Any, length: int) -> str:
    """The screen applied to *length*-byte candidates of a built format oracle."""
    if kind == "derived-state":
        chain = str(getattr(built, "chain", ""))
        if chain == "aes" and length in AES_SCREEN_LENGTHS:
            return SCREEN_AES
        if chain == "chacha20-keystream" and length in (32, 64):
            return SCREEN_CHACHA
    if kind == "packet-residue" and str(getattr(built, "protocol", "")) == "ssh" \
            and length == 64 and str(getattr(built, "role", "auto")) == "auto":
        return SCREEN_CHACHA
    return SCREEN_NONE


def screen(name: str, index: MemoryIndex, candidates: Sequence[bytes]) -> List[bool]:
    """Admit or drop every candidate of one length under screen *name*."""
    if name == SCREEN_AES and candidates:
        return aes_schedule_resident(index, candidates).tolist()
    if name == SCREEN_CHACHA:
        sigma = index.sigma_keys
        return [all(bytes(c[i:i + CHACHA_HALF]) in sigma for i in range(0, len(c), CHACHA_HALF))
                for c in candidates]
    return [True] * len(candidates)


def aes_schedule_resident(index: MemoryIndex, candidates: Sequence[bytes]) -> np.ndarray:
    """Per candidate: could any of its three schedule needles be resident?"""
    keys = np.frombuffer(b"".join(bytes(c) for c in candidates), dtype=np.uint8)
    keys = keys.reshape(len(candidates), -1)
    natural = next_round_words(keys)
    swapped_key = swap_words(keys)
    needles = (natural, swap_words(natural), swap_words(next_round_words(swapped_key)))
    found = np.zeros(len(candidates), dtype=bool)
    for needle in needles:
        found |= index.has_any_word(needle)
    return found


def next_round_words(keys: np.ndarray) -> np.ndarray:
    """The 16 schedule bytes right after the key (words ``w[Nk] .. w[Nk+3]``), FIPS-197."""
    from memdiver.vol3plugins.linux.secrets.aes import SBOX

    sbox = np.frombuffer(SBOX, dtype=np.uint8)
    last = keys[:, -4:]
    temp = sbox[last[:, [1, 2, 3, 0]]]  # SubWord(RotWord(w[Nk-1]))
    temp[:, 0] ^= 0x01  # Rcon[1]
    out = np.empty((len(keys), 16), dtype=np.uint8)
    out[:, 0:4] = keys[:, 0:4] ^ temp
    for j in range(1, 4):
        out[:, 4 * j:4 * j + 4] = keys[:, 4 * j:4 * j + 4] ^ out[:, 4 * j - 4:4 * j]
    return out


def swap_words(rows: np.ndarray) -> np.ndarray:
    """Every 32-bit word of every row byte-reversed (``aes.swap_words`` per row)."""
    count, width = rows.shape
    return rows.reshape(count, width // 4, 4)[:, :, ::-1].reshape(count, width).copy()


__all__ = [
    "AES_SCREEN_LENGTHS", "EXACT_SCREENS", "MemoryIndex", "SCREEN_AES", "SCREEN_CHACHA", "SCREEN_NONE",
    "aes_schedule_resident", "next_round_words", "screen", "screen_name", "swap_words",
]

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

Building the index is the expensive part (``np.unique`` over every aligned
word: ~12 s on a 220 MB dump), and an N-sweep binds a fresh oracle per
checkpoint and again for its escalation, all over the same reference. Inside a
:func:`shared_memory_index` scope every :class:`MemoryIndex` of one reference
buffer shares the tables built for it; outside a scope each index builds its
own, as before.
"""

from __future__ import annotations

import contextlib
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any, Dict, Iterator, List, Optional, Sequence, Set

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


@dataclass
class _IndexTables:
    """The lazily built tables of one reference buffer (shareable within a scope)."""

    words: Optional[np.ndarray] = None
    sigma_keys: Optional[Set[bytes]] = None


@dataclass(frozen=True)
class _SharedTables:
    """A scope entry. Holding *data* pins ``id(data)`` to this buffer for the scope."""

    data: bytes
    length: int
    tables: _IndexTables


_SCOPE: ContextVar[Optional[Dict[int, _SharedTables]]] = ContextVar(
    "memdiver_shared_memory_index", default=None)


@contextlib.contextmanager
def shared_memory_index() -> Iterator[None]:
    """Share each reference buffer's index tables among the indexes built in this scope.

    Only an immutable ``bytes`` buffer is shared, and only with the same object
    (identity, held for the scope so its id cannot be reused) of the same
    length: its tables are a pure function of its content, so a shared index
    answers exactly as a fresh one. Any other buffer (``bytearray``,
    ``memoryview``, numpy) may change, so it gets fresh tables. A nested scope
    joins the outer one; leaving the outermost scope frees every table.
    """
    if _SCOPE.get() is not None:
        yield
        return
    token = _SCOPE.set({})
    try:
        yield
    finally:
        _SCOPE.reset(token)


def _tables_for(data: bytes) -> _IndexTables:
    """The active scope's tables for *data*, else fresh (unshared) tables."""
    scope = _SCOPE.get()
    if scope is None or type(data) is not bytes:
        return _IndexTables()
    entry = scope.get(id(data))
    if entry is not None and entry.data is data and entry.length == len(data):
        return entry.tables
    tables = _IndexTables()
    scope[id(data)] = _SharedTables(data, len(data), tables)
    return tables


class MemoryIndex:
    """The reference memory's aligned 8-byte words and ChaCha states, built lazily."""

    def __init__(self, data: bytes) -> None:
        self._data = data
        self._tables = _tables_for(data)

    @property
    def words(self) -> np.ndarray:
        """Sorted unique little-endian ``uint64`` of every 8-aligned word of the buffer."""
        if self._tables.words is None:
            usable = len(self._data) // _WORD * _WORD
            self._tables.words = np.unique(
                np.frombuffer(self._data, dtype="<u8", count=usable // _WORD))
        return self._tables.words

    @property
    def sigma_keys(self) -> Set[bytes]:
        """Every 32 bytes that directly follow ``expand 32-byte k`` in the buffer."""
        if self._tables.sigma_keys is None:
            keys: Set[bytes] = set()
            position = self._data.find(SIGMA)
            while position >= 0:
                start = position + len(SIGMA)
                key = self._data[start:start + CHACHA_HALF]
                if len(key) == CHACHA_HALF:
                    keys.add(bytes(key))
                position = self._data.find(SIGMA, position + 1)
            self._tables.sigma_keys = keys
        return self._tables.sigma_keys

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
    "aes_schedule_resident", "next_round_words", "screen", "screen_name", "shared_memory_index",
    "swap_words",
]

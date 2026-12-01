"""Parity of the shared pointer-word test and the shared locked-source guard.

``mask_pointer_words`` and ``mask_pointer_words_batch`` both go through
``_pointer_word_mask``; these tests pin that they agree byte for byte with
each other and with a plain-Python reference, including the boundary rules
(end-inclusive ranges, the ``MASK_MIN_POINTER`` floor, tagged pointers that
are NOT stripped, trailing partial words).
"""

from __future__ import annotations

import random
import struct
from types import SimpleNamespace
from typing import List, Tuple

import numpy as np
import pytest

from memdiver.core.service_errors import EncryptedDumpLockedError
from memdiver.core.service_result import KeyStatus, raise_if_source_locked
from memdiver.engine import heap_block_consensus as hbc
from memdiver.msl.enums import TagStatus

STARTS = np.array([0x20000, 0x40000, 0x7F00_0000_0000], dtype="<u8")
ENDS = np.array([0x20100, 0x41000, 0x7F00_0000_1000], dtype="<u8")


def _reference(data: bytes, starts, ends) -> Tuple[bytes, Tuple[int, ...]]:
    out = bytearray(data)
    offsets = []
    for off in range(0, len(data) - 7, 8):
        (w,) = struct.unpack_from("<Q", data, off)
        hit = w >= hbc.MASK_MIN_POINTER and any(
            int(s) <= w <= int(e) for s, e in zip(starts, ends))
        if hit:
            out[off:off + 8] = bytes(8)
            offsets.append(off)
    return (bytes(out) if offsets else data), tuple(offsets)


def _words(*values: int, tail: bytes = b"") -> bytes:
    return b"".join(struct.pack("<Q", v) for v in values) + tail


EDGE_BLOCKS: List[bytes] = [
    b"",
    b"\x01\x02\x03",                                  # shorter than a word
    _words(0x20000),                                  # == start
    _words(0x1FFFF),                                  # start - 1
    _words(0x20100),                                  # == end (inclusive)
    _words(0x20101),                                  # end + 1
    _words(0x41000, 0x40FFF, tail=b"\xaa\xbb"),       # end, end-1, trailing bytes
    _words(0x7F00_0000_1000),                         # end of the high range
    _words(0xB400_7F00_0000_0010),                    # tagged pointer: not stripped
    _words(0xFFFF_FFFF_FFFF_FFFF),                    # above every range
    _words(0x10, 0xFFFF),                             # below MASK_MIN_POINTER
    _words(0x30000, 0x20080, 0x0, 0x40800, tail=b"\x01"),
]


@pytest.mark.parametrize("block", EDGE_BLOCKS)
def test_single_matches_reference_on_edge_cases(block):
    assert hbc.mask_pointer_words(block, STARTS, ENDS) == _reference(block, STARTS, ENDS)


def test_batch_equals_single_on_edge_cases():
    batch = hbc.mask_pointer_words_batch(EDGE_BLOCKS, STARTS, ENDS)
    assert batch == [hbc.mask_pointer_words(b, STARTS, ENDS) for b in EDGE_BLOCKS]


def test_low_floor_masks_nothing_below_min_pointer():
    starts = np.array([0x0], dtype="<u8")
    ends = np.array([0xFFFF_FFFF], dtype="<u8")
    block = _words(0x0, hbc.MASK_MIN_POINTER - 1, hbc.MASK_MIN_POINTER)
    masked, offs = hbc.mask_pointer_words(block, starts, ends)
    assert offs == (16,)
    assert hbc.mask_pointer_words_batch([block], starts, ends) == [(masked, offs)]


@pytest.mark.parametrize("seed", range(8))
def test_batch_equals_single_and_reference_on_random_data(seed):
    rng = random.Random(seed)
    datas: List[bytes] = []
    for _ in range(30):
        size = rng.choice([0, 1, 7, 8, 9, 24, 63, 128])
        block = bytearray(rng.randbytes(size))
        for off in range(0, size - 7, 8):
            if rng.random() < 0.4:
                i = rng.randrange(len(STARTS))
                lo, hi = int(STARTS[i]), int(ENDS[i])
                val = rng.choice([lo, hi, hi + 1, lo - 1, rng.randint(lo, hi)])
                struct.pack_into("<Q", block, off, val)
        datas.append(bytes(block))
    batch = hbc.mask_pointer_words_batch(datas, STARTS, ENDS)
    assert batch == [hbc.mask_pointer_words(d, STARTS, ENDS) for d in datas]
    assert batch == [_reference(d, STARTS, ENDS) for d in datas]


def test_unmasked_blocks_are_returned_as_the_same_object():
    block = _words(0x5)
    (out, offs), = hbc.mask_pointer_words_batch([block], STARTS, ENDS)
    assert out is block and offs == ()
    assert hbc.mask_pointer_words(block, STARTS, ENDS)[0] is block


def test_byte_bounded_first_chunk_and_empty_chunks():
    chunks = [SimpleNamespace(data=b"") for _ in range(3)]
    assert hbc._byte_bounded(chunks, 4) == [chunks]
    assert hbc._byte_bounded([], 4) == []
    big = SimpleNamespace(data=b"x" * 10)
    assert hbc._byte_bounded([big, chunks[0]], 4) == [[big], [chunks[0]]]


# ── raise_if_source_locked: one guard, per-surface fallback message ───


def test_raise_if_source_locked_passes_decrypted_source():
    assert raise_if_source_locked(SimpleNamespace()) is None
    ok = SimpleNamespace(tag_status=TagStatus.NOT_ENCRYPTED)
    assert raise_if_source_locked(ok, "unused") is None


@pytest.mark.parametrize("status", [TagStatus.MISSING_KEY, TagStatus.CORRUPTED])
def test_raise_if_source_locked_uses_key_hint(status):
    locked = SimpleNamespace(tag_status=status)
    with pytest.raises(EncryptedDumpLockedError) as exc:
        raise_if_source_locked(locked, "fallback")
    assert str(exc.value) == KeyStatus.from_tag_status(status).hint
    assert exc.value.code == "encrypted_dump_locked"


def test_raise_if_source_locked_falls_back_when_hint_missing(monkeypatch):
    monkeypatch.setattr(KeyStatus, "from_source",
                        classmethod(lambda cls, _s: cls(decrypted=False, hint=None)))
    with pytest.raises(EncryptedDumpLockedError, match="anchor dump is locked"):
        raise_if_source_locked(object(), "anchor dump is locked")


def test_open_unlocked_sources_refuses_locked_dump(monkeypatch):
    from contextlib import contextmanager

    from memdiver.engine import consensus_service

    @contextmanager
    def fake_open(paths, key_material=None):
        yield [SimpleNamespace(tag_status=TagStatus.MISSING_KEY) for _ in paths]

    monkeypatch.setattr(consensus_service, "open_consensus_sources", fake_open)
    with pytest.raises(EncryptedDumpLockedError, match="no valid decryption key"):
        with hbc.open_unlocked_sources(["a.msl"], None):
            pass

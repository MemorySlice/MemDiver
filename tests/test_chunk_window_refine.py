"""Window refinement of kept heap chunks, on synthetic chunks.

The engine (:mod:`memdiver.engine.chunk_window_refine`) is allocator-neutral:
it reads a chunk consensus' per-dump chunks and nothing else. These tests pin
its rule -- a window survives when every 8-byte word it covers completely
occurs in no other dump, and (unless the gate is off) its entropy reaches the
key-material threshold -- and above all that a per-run secret survives at ANY
offset, aligned or not.
"""

from __future__ import annotations

import hashlib
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import List, Sequence

import numpy as np
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from memdiver.core.entropy import default_entropy_threshold  # noqa: E402
from memdiver.engine.chunk_window_refine import (  # noqa: E402
    WORD_BYTES,
    RefinedRun,
    entropy_thresholds,
    novel_word_masks,
    refine_chunk,
    refine_chunks,
)

KEY = 32


@dataclass(frozen=True)
class _Chunk:
    sig: str
    user_va: int
    data: bytes


@dataclass
class _Consensus:
    """The one attribute of a ChunkConsensus the refinement reads."""

    per_dump_chunks: List[List[_Chunk]]


def _random(tag: str, n: int) -> bytes:
    out = b""
    counter = 0
    while len(out) < n:
        out += hashlib.sha256(f"{tag}-{counter}".encode()).digest()
        counter += 1
    return out[:n]


def _shared(n: int) -> bytes:
    """Structured bytes every run holds: distinct words, the same in each dump."""
    return b"".join(struct.pack("<Q", 0x1000 + i) for i in range(n // WORD_BYTES))


def _chunk(data: bytes, va: int = 0x7000_0000_0000) -> _Chunk:
    return _Chunk(sig="t:b", user_va=va, data=data)


def _with_secret(secret: bytes, offset: int, size: int = 256) -> bytes:
    body = bytearray(_shared(size))
    body[offset:offset + len(secret)] = secret
    return bytes(body)


def _consensus(reference: Sequence[_Chunk], *others: Sequence[_Chunk]) -> _Consensus:
    return _Consensus(per_dump_chunks=[list(reference), *[list(o) for o in others]])


def _covers(runs: Sequence[RefinedRun], start: int, length: int) -> bool:
    return any(r.start <= start and start + length <= r.end for r in runs)


# ---------------------------------------------------------------------------
# The property that matters: a per-run secret survives wherever it lies
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("offset", [0, 16, 64, 65, 67, 71, 73, 224])
@pytest.mark.parametrize("entropy", [True, False])
def test_a_per_run_secret_survives_at_any_offset(offset, entropy):
    ref = _chunk(_with_secret(_random("run0", KEY), offset))
    other = _chunk(_with_secret(_random("run1", KEY), offset))
    (runs,), report = refine_chunks(_consensus([ref], [other]), 0, [ref], (KEY,),
                                    entropy=entropy)
    assert _covers(runs, offset, KEY)
    assert report.chunks_kept == 1 and report.runs == len(runs)
    # ... and the chunk is cut down: the bytes every run holds are gone.
    assert sum(r.length for r in runs) < len(ref.data) // 2


def test_an_unaligned_secret_is_judged_on_the_words_it_covers_completely():
    """At offset 67 a 32-byte window covers words 9..11 only; the two partial
    words at its edges mix secret and shared bytes and must not disqualify it."""
    ref = _chunk(_with_secret(_random("run0", KEY), 67))
    other = _chunk(_with_secret(_random("run1", KEY), 67))
    (mask,) = novel_word_masks(_consensus([ref], [other]), 0, [ref])
    assert mask.tolist() == [8 <= i <= 12 for i in range(32)]
    runs = refine_chunk(ref.data, mask, (KEY,), entropy_thresholds((KEY,)))
    assert _covers(runs, 67, KEY)


#: BoringSSL keeps TLS secrets in 48-byte arrays followed by a one-byte length
#: (``InplaceVector<uint8_t, 48>``), so consecutive secrets sit 49 bytes apart:
#: their offsets cycle through every residue mod 8. Observed in Chrome 145.
_INPLACE_STRIDE = 49
_INPLACE_CAPACITY = 48


def _inplace_layout(run: int, first: int, used: int, count: int, size: int) -> bytes:
    """``count`` secrets of ``used`` bytes at ``first + k * 49`` in shared bytes."""
    body = bytearray(_shared(size))
    for k in range(count):
        at = first + k * _INPLACE_STRIDE
        body[at:at + _INPLACE_CAPACITY] = (_random(f"run{run}-s{k}", used)
                                           + bytes(_INPLACE_CAPACITY - used))
        body[at + _INPLACE_CAPACITY] = used
    return bytes(body)


@pytest.mark.parametrize("used", [32, 48], ids=["aes128", "aes256"])
@pytest.mark.parametrize("entropy", [True, False])
def test_unaligned_secrets_at_a_49_byte_stride_all_survive(used, entropy):
    """No 8-byte grid: secrets at +291, +340, +389, +438 -- residues 3, 4, 5
    and 6 mod 8, as the 49-byte stride walks them -- all stay in the runs.

    Windows are judged at every offset, so each secret's own window is kept
    and the runs cover every secret whole, whatever its residue.
    """
    first, count, size = 291, 4, 608           # 608 B: a Scudo c15 chunk's size
    ref = _chunk(_inplace_layout(0, first, used, count, size))
    others = [_chunk(_inplace_layout(run, first, used, count, size))
              for run in (1, 2)]
    (runs,), report = refine_chunks(_consensus([ref], *[[o] for o in others]),
                                    0, [ref], (used,), entropy=entropy)

    offsets = [first + k * _INPLACE_STRIDE for k in range(count)]
    assert [o % WORD_BYTES for o in offsets] == [3, 4, 5, 6]
    assert all(_covers(runs, at, used) for at in offsets), (offsets, runs)
    assert report.foreign_dumps == 2
    # ... and the shared bytes around them are cut away.
    assert sum(r.length for r in runs) < size


def test_secrets_of_every_key_size_survive_in_one_union():
    body = bytearray(_shared(512))
    body[64:96] = _random("a0", 32)
    body[256:304] = _random("b0", 48)
    other = bytearray(_shared(512))
    other[64:96] = _random("a1", 32)
    other[256:304] = _random("b1", 48)
    ref = _chunk(bytes(body))
    (runs,), report = refine_chunks(
        _consensus([ref], [_chunk(bytes(other))]), 0, [ref], (48, 32))
    assert _covers(runs, 64, 32) and _covers(runs, 256, 48)
    assert report.key_sizes == (32, 48)
    assert set(report.windows) == {32, 48}
    assert all(stage["kept"] >= 1 for stage in report.windows.values())


# ---------------------------------------------------------------------------
# What is dropped, and why
# ---------------------------------------------------------------------------


def test_bytes_another_dump_holds_are_dropped_wherever_it_holds_them():
    """Novelty is by value: the other dump holds the same random blob in
    another chunk at another address, and that is enough to rule it out."""
    blob = _random("static-key", KEY)
    ref = _chunk(_with_secret(blob, 64))
    elsewhere = _chunk(_shared(64) + blob + _shared(32), va=0x7111_0000_0000)
    (runs,), report = refine_chunks(
        _consensus([ref], [_chunk(_shared(256)), elsewhere]), 0, [ref], (KEY,))
    assert runs == []
    assert report.chunks_in == 1 and report.chunks_kept == 0 and report.runs == 0
    assert report.words_novel == 0


def test_one_dump_holding_a_word_is_enough():
    secret = _random("run0", KEY)
    ref = _chunk(_with_secret(secret, 64))
    clean = _chunk(_shared(256))
    holder = _chunk(_with_secret(secret, 128))
    (kept,), _ = refine_chunks(_consensus([ref], [clean], [clean]), 0, [ref], (KEY,))
    (lost,), _ = refine_chunks(_consensus([ref], [clean], [holder]), 0, [ref], (KEY,))
    assert _covers(kept, 64, KEY) and lost == []


def test_new_but_structured_words_fall_at_the_entropy_gate():
    """Timestamps and counters are new every run -- and nothing like a key."""
    def stamps(run: int) -> bytes:
        return b"".join(struct.pack("<Q", 1_794_800_000 + 1000 * run + i)
                        for i in range(32))

    ref, other = _chunk(stamps(0)), _chunk(stamps(1))
    consensus = _consensus([ref], [other])
    (gated,), with_gate = refine_chunks(consensus, 0, [ref], (KEY,))
    (ungated,), without = refine_chunks(consensus, 0, [ref], (KEY,), entropy=False)
    assert gated == []
    assert with_gate.windows[KEY]["novel"] > 0 == with_gate.windows[KEY]["kept"]
    # Without the gate word novelty alone decides, and the whole chunk is new.
    assert ungated == [RefinedRun(0, 256, None)]
    assert without.thresholds is None
    assert without.windows[KEY]["kept"] == without.windows[KEY]["novel"] == 256 - KEY + 1


def test_a_chunk_shorter_than_every_key_yields_nothing():
    ref = _chunk(_random("run0", 16))
    (runs,), report = refine_chunks(
        _consensus([ref], [_chunk(_random("run1", 16))]), 0, [ref], (KEY,))
    assert runs == []
    assert report.windows[KEY] == {"in": 0, "novel": 0, "kept": 0}


def test_a_chunk_with_trailing_bytes_past_its_last_word_is_handled():
    """Scudo chunks carry the requested size: 77 bytes is 9 words and 5 bytes."""
    ref = _chunk(_shared(32) + _random("run0", 45))
    other = _chunk(_shared(32) + _random("run1", 45))
    (runs,), _ = refine_chunks(_consensus([ref], [other]), 0, [ref], (KEY,))
    assert _covers(runs, 32, KEY) and runs[-1].end == 77


# ---------------------------------------------------------------------------
# Runs and the report
# ---------------------------------------------------------------------------


def test_adjacent_windows_merge_and_separate_secrets_stay_apart():
    body = bytearray(_shared(512))
    body[64:128] = _random("long0", 64)      # 33 overlapping windows: one run
    body[320:352] = _random("short0", 32)
    other = bytearray(_shared(512))
    other[64:128] = _random("long1", 64)
    other[320:352] = _random("short1", 32)
    ref = _chunk(bytes(body))
    (runs,), report = refine_chunks(
        _consensus([ref], [_chunk(bytes(other))]), 0, [ref], (KEY,))
    assert len(runs) == 2 == report.runs
    first, second = runs
    assert first.start <= 64 and first.end >= 128 and first.end < second.start
    assert _covers([second], 320, KEY)
    assert all(r.mean_entropy is not None
               and r.mean_entropy >= default_entropy_threshold(KEY) for r in runs)
    assert report.bytes_kept == first.length + second.length


def test_the_report_counts_every_stage_and_serialises():
    secret_chunk = _chunk(_with_secret(_random("run0", KEY), 64))
    plain_chunk = _chunk(_shared(128), va=0x7000_0000_1000)
    consensus = _consensus([secret_chunk, plain_chunk],
                           [_chunk(_with_secret(_random("run1", KEY), 64)), plain_chunk])
    runs, report = refine_chunks(consensus, 0, [secret_chunk, plain_chunk], (KEY,))
    assert [bool(r) for r in runs] == [True, False]
    assert (report.chunks_in, report.chunks_kept) == (2, 1)
    assert report.bytes_in == 256 + 128
    assert report.words == 32 + 16 and report.words_novel == 4
    stage = report.windows[KEY]
    # A chunk skipped for want of new words still counts its windows.
    assert stage["in"] == (256 - KEY + 1) + (128 - KEY + 1)
    assert stage["in"] > stage["novel"] >= stage["kept"] >= 1
    block = report.to_dict()
    assert block["enabled"] is True and block["foreign_dumps"] == 1
    assert block["key_sizes"] == [KEY] and block["word_bytes"] == WORD_BYTES
    assert block["entropy"] == {"enabled": True, "thresholds": {str(KEY): 4.5}}
    assert block["windows"] == {str(KEY): stage}
    assert block["chunks"] == {"in": 2, "kept": 1}


def test_thresholds_follow_the_generic_pipelines_window_default():
    assert entropy_thresholds((32, 48)) == {
        32: default_entropy_threshold(32), 48: default_entropy_threshold(48)}
    assert entropy_thresholds((32,))[32] == 4.5


def test_the_reference_is_never_compared_with_itself():
    """Its own words are 'in the reference'; counting them as seen would drop
    every secret. Only the OTHER dumps are folded in."""
    ref = _chunk(_with_secret(_random("run0", KEY), 64))
    twin = _chunk(ref.data, va=0x7000_0000_2000)     # same bytes, same dump
    (mask, _), = [novel_word_masks(_consensus([ref, twin], [_chunk(_shared(256))]),
                                   0, [ref, twin])]
    assert int(np.count_nonzero(mask)) == 4


@pytest.mark.parametrize("sizes", [(), (0,), (32, -1)])
def test_bad_key_sizes_are_refused(sizes):
    ref = _chunk(_shared(64))
    with pytest.raises(ValueError, match="key_sizes"):
        refine_chunks(_consensus([ref], [ref]), 0, [ref], sizes)


def test_a_dump_index_outside_the_build_is_refused():
    ref = _chunk(_shared(64))
    with pytest.raises(ValueError, match="dump_index"):
        refine_chunks(_consensus([ref], [ref]), 2, [ref], (KEY,))

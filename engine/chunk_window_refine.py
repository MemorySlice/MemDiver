"""Window refinement of a heap-chunk reduction: from kept chunks to key windows.

The problem this module exists to remove
----------------------------------------
:mod:`memdiver.engine.scudo_candidates` gives every chunk of a reference dump
one verdict and keeps a chunk WHOLE. On a real application heap almost every
kept chunk is a ``dynamic_candidate``: its pointer-masked content occurs in no
other dump because ONE field of it -- a counter, a timestamp, a length --
differs. ``brute-force`` then tests every window of that chunk, although most
of its bytes are the same bytes every other run holds. A real Android app
heap (measured: Snapchat on a Galaxy S20+, ten runs) leaves about 19 million
windows per reference that way.

What this module does instead
-----------------------------
It applies the verdict's own argument at window granularity. A value generated
afresh every run occurs in no other run -- wherever the allocator put it. So,
for every key size and every start offset (stride 1) of a kept chunk, a window
survives when

1. **word novelty**: every 8-byte word the window covers COMPLETELY (words are
   aligned to the chunk start, the way a stored pointer or integer is) occurs
   in no chunk of any other dump. No pairing of chunks is needed and there is
   no threshold: the comparison is by value, not by position;
2. **entropy** (optional, on by default): the window's own Shannon entropy
   reaches :func:`memdiver.core.entropy.default_entropy_threshold` for its
   size -- the generic pipeline's gate, scaled so random key bytes pass at the
   same rate whatever the window. It removes what is new but structured (a
   timestamp, an id, a string).

The surviving windows of all key sizes are united and merged into runs; each
run becomes one ``brute-force`` region. The grid is never thinned: a window at
an unaligned offset is judged on the words it covers completely (three of a
32-byte window's, not four), so an unaligned secret survives -- also in a
layout that is not 8-byte periodic, such as BoringSSL's 49-byte stride of
48-byte secret arrays plus a length byte.

On the measured Scudo heaps (Snapchat, Galaxy S20+, ten runs, 32-byte keys)
word novelty cut ~19 M windows to ~1.1 M and the entropy gate to ~70-100 k,
and every one of the 69 secrets an oracle verified in the unrefined
candidates survived both stages. ``search-reduce`` refines a Scudo session by
default (:func:`memdiver.app.tools_pipeline_android.search_reduce_android`).

LIMITATIONS (honest, and reported rather than hidden):

* a secret that is IDENTICAL in two dumps (a static key, a resumed session
  ticket) is not "new" and is dropped -- the same rule the chunk verdicts
  apply, at a finer grain. It is a miss the verdicts alone do not make when
  other fields of the secret's chunk change: OpenVPN's static tls-crypt key
  sits in such chunks and is dropped here (measured on ten-run S20+ and
  emulator corpora, where every per-run key survived);
* word novelty can drop a fresh secret only by chance: one of its words would
  have to equal, by value, one of the other dumps' words. With about 1e8
  foreign words (ten real-app dumps) that is ~1e8 / 2^64 = 5e-12 per word,
  about 1e-11 per 32-byte secret;
* the entropy gate has a false-negative rate. Over 1e7 uniformly random keys
  (Monte Carlo) 1.42e-4 of 32-byte keys score below their threshold (4.5
  bits/byte) and 8.7e-6 of 48-byte keys below theirs (4.985). ``entropy=False``
  removes the gate and that risk, at the cost of several times more windows
  (6x to 15x on the real heaps measured so far);
* "seen in another dump" reads the other dumps' extracted IN-USE chunks, words
  aligned to each chunk's start. A value that occurs elsewhere only in freed
  memory, outside the scanned heap or at an unaligned position is not seen, so
  its window is kept: the filter can only be weaker for it, never stricter;
* a window shorter than 15 bytes may cover no complete word; it then passes
  the novelty test unjudged;
* the runs are valid for the key sizes they were refined for. A larger key
  could straddle a boundary that was cut; :class:`RefineReport` records the
  sizes so a consumer can refuse another one.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Protocol, Sequence, Tuple

import numpy as np

from memdiver.core.entropy import default_entropy_threshold, window_entropies

logger = logging.getLogger("memdiver.engine.chunk_window_refine")

__all__ = [
    "WINDOW_REFINE_VERSION",
    "WORD_BYTES",
    "ChunkLike",
    "ChunkSource",
    "RefinedRun",
    "RefineReport",
    "entropy_thresholds",
    "novel_word_masks",
    "refine_chunk",
    "refine_chunks",
]

#: Format version of the ``refinement`` block (independent of the MemDiver
#: package version and of the chunk-consensus versions).
WINDOW_REFINE_VERSION = "0.1.0"

#: Width of the words compared across dumps. An allocation is at least 8-byte
#: aligned, so integers and pointers stored in it sit on this grid. It shapes
#: only the novelty test; windows start at EVERY offset.
WORD_BYTES = 8


class ChunkLike(Protocol):
    """What the refinement reads from an extracted chunk (e.g. ``ScudoChunk``)."""

    sig: str
    user_va: int
    data: bytes


class ChunkSource(Protocol):
    """What the refinement reads from a chunk consensus: every dump's chunks.

    ``per_dump_chunks[d]`` are the in-use chunks extracted from dump ``d``, as
    :class:`~memdiver.engine.scudo_chunk_consensus.ScudoChunkConsensus` keeps
    them. Nothing allocator-specific is read, so any chunk method can be
    refined the same way.
    """

    per_dump_chunks: Sequence[Sequence[ChunkLike]]


@dataclass(frozen=True)
class RefinedRun:
    """One surviving run of a chunk: ``[start, end)`` relative to the chunk.

    ``mean_entropy`` is the mean entropy of the surviving windows that start
    in the run, or ``None`` when the entropy gate was off (nothing was scored).
    """

    start: int
    end: int
    mean_entropy: Optional[float] = None

    @property
    def length(self) -> int:
        return self.end - self.start


@dataclass
class RefineReport:
    """What the refinement saw and kept, for ``candidates.json``."""

    key_sizes: Tuple[int, ...]
    #: ``{key_size: bits_per_byte}``, or ``None`` with the entropy gate off.
    thresholds: Optional[Dict[int, float]]
    #: How many OTHER dumps the reference's words were compared against.
    foreign_dumps: int = 0
    chunks_in: int = 0
    chunks_kept: int = 0
    bytes_in: int = 0
    bytes_kept: int = 0
    runs: int = 0
    words: int = 0
    words_novel: int = 0
    #: ``{key_size: {"in", "novel", "kept"}}``: stride-1 windows per stage.
    windows: Dict[int, Dict[str, int]] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "enabled": True,
            "version": WINDOW_REFINE_VERSION,
            "key_sizes": list(self.key_sizes),
            "word_bytes": WORD_BYTES,
            "foreign_dumps": self.foreign_dumps,
            "entropy": ({"enabled": True,
                         "thresholds": {str(k): round(v, 4)
                                        for k, v in sorted(self.thresholds.items())}}
                        if self.thresholds is not None else {"enabled": False}),
            "chunks": {"in": self.chunks_in, "kept": self.chunks_kept},
            "bytes": {"in": self.bytes_in, "kept": self.bytes_kept},
            "words": {"in": self.words, "novel": self.words_novel},
            "windows": {str(k): dict(v) for k, v in sorted(self.windows.items())},
            "runs": self.runs,
        }


def entropy_thresholds(key_sizes: Sequence[int]) -> Dict[int, float]:
    """The entropy gate of each key size: the generic pipeline's window default."""
    return {int(k): float(default_entropy_threshold(int(k))) for k in key_sizes}


def _words(data: bytes) -> np.ndarray:
    """The complete little-endian u64 words of *data*, aligned to its start."""
    n = len(data) // WORD_BYTES
    return np.frombuffer(data, dtype="<u8", count=n)


def novel_word_masks(
    scc: ChunkSource, dump_index: int, chunks: Sequence[ChunkLike],
) -> List[np.ndarray]:
    """Per chunk, which of its words occur in NO chunk of any other dump.

    ``chunks`` are chunks of dump ``dump_index``; the result holds one bool
    array per chunk (``len(data) // 8`` entries, ``True`` = new). The other
    dumps are folded in one at a time against the reference's distinct words,
    so the peak is one dump's words, not the union of all of them.
    """
    if not 0 <= dump_index < len(scc.per_dump_chunks):
        raise ValueError(
            f"dump_index {dump_index} outside the build's "
            f"{len(scc.per_dump_chunks)} dump(s)")
    per_chunk = [_words(c.data) for c in chunks]
    counts = [len(w) for w in per_chunk]
    if not sum(counts):
        return [np.zeros(n, dtype=bool) for n in counts]
    all_words = np.concatenate(per_chunk)
    distinct, inverse = np.unique(all_words, return_inverse=True)
    seen = np.zeros(len(distinct), dtype=bool)
    for other, other_chunks in enumerate(scc.per_dump_chunks):
        if other == dump_index:
            continue
        parts = [_words(c.data) for c in other_chunks if len(c.data) >= WORD_BYTES]
        if not parts:
            continue
        foreign = np.unique(np.concatenate(parts))
        pos = np.searchsorted(foreign, distinct)
        pos[pos >= len(foreign)] = 0
        seen |= foreign[pos] == distinct
    novel = ~seen[inverse.reshape(-1)]
    out: List[np.ndarray] = []
    cursor = 0
    for n in counts:
        out.append(novel[cursor:cursor + n])
        cursor += n
    return out


def _min_novel_words(key_sizes: Sequence[int]) -> int:
    """Fewest complete words any window covers: below it no chunk can survive."""
    return max(0, min(k // WORD_BYTES for k in key_sizes) - 1)


def refine_chunk(
    data: bytes,
    novel: np.ndarray,
    key_sizes: Sequence[int],
    thresholds: Optional[Dict[int, float]] = None,
    report: Optional[RefineReport] = None,
) -> List[RefinedRun]:
    """The surviving runs of one chunk (see the module docstring for the rule).

    ``novel`` is the chunk's entry of :func:`novel_word_masks`. ``thresholds``
    switches the entropy gate on (``{key_size: bits}``); ``None`` leaves word
    novelty alone. ``report``'s window counters are advanced when given.
    """
    length = len(data)
    sizes = [int(k) for k in key_sizes if int(k) <= length]
    if not sizes:
        return []
    num_words = len(novel)
    # stale[i] = number of NOT-new words among the first i words.
    stale = np.concatenate(([0], np.cumsum(~novel, dtype=np.int64)))
    arr = np.frombuffer(data, dtype=np.uint8)
    edges = np.zeros(length + 1, dtype=np.int32)
    ent_sum = np.zeros(length, dtype=np.float64)
    ent_count = np.zeros(length, dtype=np.int32)
    any_kept = False
    for ks in sizes:
        starts = np.arange(length - ks + 1)
        first = np.minimum((starts + WORD_BYTES - 1) // WORD_BYTES, num_words)
        last = np.minimum((starts + ks) // WORD_BYTES, num_words)
        last = np.maximum(last, first)
        kept = starts[(stale[last] - stale[first]) == 0]
        counters = None
        if report is not None:
            counters = report.windows.setdefault(ks, {"in": 0, "novel": 0, "kept": 0})
            counters["in"] += len(starts)
            counters["novel"] += len(kept)
        if thresholds is not None and len(kept):
            scores = window_entropies(arr, kept, ks)
            passed = scores >= thresholds[ks]
            kept, scores = kept[passed], scores[passed]
            ent_sum[kept] += scores
            ent_count[kept] += 1
        if counters is not None:
            counters["kept"] += len(kept)
        if len(kept):
            any_kept = True
            np.add.at(edges, kept, 1)
            np.add.at(edges, kept + ks, -1)
    if not any_kept:
        return []
    covered = np.cumsum(edges[:-1]) > 0
    step = np.diff(np.concatenate(([0], covered.view(np.int8), [0])))
    run_starts = np.nonzero(step == 1)[0]
    run_ends = np.nonzero(step == -1)[0]
    runs: List[RefinedRun] = []
    for start, end in zip(run_starts.tolist(), run_ends.tolist(), strict=True):
        scored = int(ent_count[start:end].sum())
        mean = float(ent_sum[start:end].sum() / scored) if scored else None
        runs.append(RefinedRun(start=start, end=end, mean_entropy=mean))
    return runs


def refine_chunks(
    scc: ChunkSource,
    dump_index: int,
    chunks: Sequence[ChunkLike],
    key_sizes: Sequence[int],
    *,
    entropy: bool = True,
) -> Tuple[List[List[RefinedRun]], RefineReport]:
    """Refine every kept chunk of dump ``dump_index``.

    Returns ``(runs, report)``: ``runs[i]`` are chunk ``i``'s surviving runs
    (empty when no window of it survived), in ``chunks`` order.

    :raises ValueError: for no key size, a non-positive one, or a
        ``dump_index`` outside the build.
    """
    sizes = tuple(sorted({int(k) for k in key_sizes}))
    if not sizes or sizes[0] <= 0:
        raise ValueError(f"key_sizes must be positive integers, got {list(key_sizes)}")
    thresholds = entropy_thresholds(sizes) if entropy else None
    report = RefineReport(
        key_sizes=sizes, thresholds=thresholds,
        foreign_dumps=max(len(scc.per_dump_chunks) - 1, 0),
        windows={k: {"in": 0, "novel": 0, "kept": 0} for k in sizes})
    masks = novel_word_masks(scc, dump_index, chunks)
    need = _min_novel_words(sizes)
    out: List[List[RefinedRun]] = []
    for chunk, novel in zip(chunks, masks, strict=True):
        length = len(chunk.data)
        report.chunks_in += 1
        report.bytes_in += length
        report.words += len(novel)
        fresh = int(novel.sum())
        report.words_novel += fresh
        if fresh < need:
            # Too few new words for any window: count its windows, skip the work.
            for ks in sizes:
                if ks <= length:
                    report.windows[ks]["in"] += length - ks + 1
            out.append([])
            continue
        runs = refine_chunk(chunk.data, novel, sizes, thresholds, report)
        if runs:
            report.chunks_kept += 1
            report.bytes_kept += sum(r.length for r in runs)
            report.runs += len(runs)
        out.append(runs)
    logger.info(
        "window refinement: dump %d: %d of %d chunk(s) keep %d run(s), "
        "%d of %d bytes; windows %s", dump_index, report.chunks_kept,
        report.chunks_in, report.runs, report.bytes_kept, report.bytes_in,
        {k: dict(v) for k, v in report.windows.items()})
    return out, report

"""Allocator-agnostic cross-dump correspondence of heap blocks.

A positional consensus compares the byte at the same region-relative offset in
every dump. Allocators that re-place blocks between runs (Android Scudo, the
Windows segment and NT heaps and the Go heap of independently started
processes) break that assumption. The method here instead puts the dumps'
allocated blocks in correspondence by an allocator SIGNATURE (a string the allocator-specific
extractor builds) and, where a signature occurs more than once, by
pointer-masked content.

What lives here is everything that does not depend on how the blocks were
found: signature pairing (:func:`align_blocks`), the pointer mask
(:func:`mask_pointer_words`), content pairing (:func:`content_align`) and the
synthetic consensus vector (:func:`align_and_assemble`). The extractors and
their signature formats live with their allocator:
:mod:`memdiver.engine.scudo_chunk_consensus` (Android Scudo),
:mod:`memdiver.engine.winheap_block_consensus` (Windows segment / NT heap) and
:mod:`memdiver.engine.goheap_block_consensus` (Go heap; only for the slots its
span and anchor pairing left unpaired).

A block is duck-typed: anything with ``sig`` (str), ``user_va`` (int) and
``data`` (bytes, the block's user bytes) can be aligned.
"""

from __future__ import annotations

import hashlib
import logging
from collections import Counter
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import (
    Any, Callable, Dict, Generic, Iterator, List, Mapping, Optional, Sequence, Tuple,
    TypeVar,
)

import numpy as np

from memdiver.core.memory_budget import MemoryEstimate
from memdiver.core.region_align import AlignedSlice, AlignmentCoverage
from memdiver.core.service_result import raise_if_source_locked
from memdiver.core.variance import VarianceThresholds
from memdiver.engine.consensus import (
    SIGNIFICANT_DISCARD_FRACTION,
    AlignmentReport,
    ConsensusVector,
)
from memdiver.engine.object_consensus import (
    ObjectSegment,
    build_object_vector,
    slab_length,
)

__all__ = [
    "CONTENT_SIGNATURE_UNIQUE",
    "CONTENT_INVARIANT",
    "CONTENT_DYNAMIC_RESIDUE",
    "MASK_SOURCE_VAS",
    "MASK_SOURCE_REGIONS",
    "MASK_MIN_POINTER",
    "PointerRanges",
    "ContentAlignment",
    "BlockAlignment",
    "RowFactory",
    "align_blocks",
    "pointer_ranges",
    "mask_pointer_words",
    "content_align",
    "coverage_report",
    "assemble_vector",
    "align_and_assemble",
    "block_consensus_estimate",
    "BlockConsensus",
    "open_unlocked_sources",
    "scan_each",
    "log_alignment",
]

#: ``content_class`` of an aligned row. A signature-unique row is paired by
#: signature alone (one block per dump). A content-invariant row is a group
#: within an otherwise-ambiguous signature whose POINTER-MASKED bytes occur
#: exactly once in every dump. A dynamic-residue row is the one block per dump
#: whose masked content occurs in no other dump, paired only when every dump
#: leaves exactly one such block for the signature.
CONTENT_SIGNATURE_UNIQUE = "signature_unique"
CONTENT_INVARIANT = "content_invariant"
CONTENT_DYNAMIC_RESIDUE = "dynamic_residue"

#: ``mask_source``: the address ranges a dump's pointer mask was built from --
#: its VAS map (every entry, readable or not: the widest, right answer) or, with
#: no VAS map, its stored memory regions (narrower: a PROT_NONE reserve has no
#: region block, so a pointer into it is not recognised).
MASK_SOURCE_VAS = "vas"
MASK_SOURCE_REGIONS = "regions"

#: A value below this is treated as a small integer, never a pointer: the lowest
#: user mapping on Android/Linux and Windows (64 KiB allocation granularity)
#: sits at or above it, so masking it would blank out ordinary counters and
#: lengths. Pointers into the fixed ART heap (0x02000000..) are ABOVE it and so
#: are masked -- a documented over-mask.
MASK_MIN_POINTER = 0x10000

#: Width, in bytes, of the blake2b digest that labels a content-invariant row
#: (``<sig>#content:<hex>``). 8 bytes = 16 hex chars; the full masked bytes are
#: the grouping key, so this only has to stay collision-free as a label.
_CONTENT_LABEL_BYTES = 8

#: ``(starts, ends, source)`` of one dump's mapped ranges, see :func:`pointer_ranges`.
PointerRanges = Tuple[np.ndarray, np.ndarray, str]

#: ``row_factory(segment, content_class, masked_word_offsets)`` -> the
#: allocator's row object (it must expose ``sig``, ``user_vas``,
#: ``content_class`` and ``mean_variance``).
RowFactory = Callable[[ObjectSegment, str, Tuple[int, ...]], Any]


# --------------------------------------------------------------------------
# Signature pairing
# --------------------------------------------------------------------------


def align_blocks(
    per_dump: Sequence[Sequence[Any]],
) -> Tuple[List[AlignedSlice], List[str], List[str]]:
    """Pair blocks by signature; keep signatures present ONCE in every dump.

    Returns ``(slices, ambiguous, missing)``. ``slices`` are the uniquely
    pairable signatures as :class:`~memdiver.core.region_align.AlignedSlice`
    (``data[d]`` is dump ``d``'s user bytes, ``source_vaddrs[d]`` its user VA).
    ``ambiguous`` appear in every dump but more than once somewhere (copies a
    dump reader cannot tell apart); ``missing`` are absent from some dump. Both
    are skipped -- honestly, and reported.
    """
    counts = [Counter(c.sig for c in chunks) for chunks in per_dump]
    all_sigs = set().union(*counts) if counts else set()
    unique = sorted(s for s in all_sigs if all(cnt[s] == 1 for cnt in counts))
    ambiguous = sorted(s for s in all_sigs
                       if all(cnt[s] >= 1 for cnt in counts) and s not in unique)
    missing = sorted(s for s in all_sigs if any(cnt[s] == 0 for cnt in counts))
    by_sig = [{c.sig: c for c in chunks} for chunks in per_dump]
    slices = [
        AlignedSlice(key=s, page_offset=0, page_size=len(by_sig[0][s].data),
                     source_vaddrs=[d[s].user_va for d in by_sig],
                     data=[d[s].data for d in by_sig])
        for s in unique if by_sig[0][s].data
    ]
    return slices, ambiguous, missing


# --------------------------------------------------------------------------
# Content alignment: pointer masking + invariant-content pairing
# --------------------------------------------------------------------------


def pointer_ranges(reader: Any) -> PointerRanges:
    """``(starts, ends, source)``: the mapped address ranges of one dump.

    From the VAS map when present (every entry, readable or not -- a pointer can
    point into a PROT_NONE reserve), else from the stored memory regions. Ranges
    are sorted ascending and non-overlapping (both sources describe distinct
    mappings), so :func:`mask_pointer_words` can resolve a value with one
    ``searchsorted``. ``ends`` are exclusive bounds here; the mask treats the
    last mapped byte and the one-past-end address as in range.
    """
    vas = reader.effective_vas_map()
    entries = list(vas.entries) if vas else []
    if entries:
        pairs = sorted((e.base_addr, e.base_addr + e.region_size) for e in entries)
        source = MASK_SOURCE_VAS
    else:
        pairs = sorted((r.base_addr, r.base_addr + r.region_size)
                       for r in reader.collect_regions())
        source = MASK_SOURCE_REGIONS
    starts = np.array([p[0] for p in pairs], dtype="<u8")
    ends = np.array([p[1] for p in pairs], dtype="<u8")
    return starts, ends, source


def _pointer_word_mask(words: np.ndarray, starts: np.ndarray, ends: np.ndarray) -> np.ndarray:
    """Boolean mask of the ``u64`` *words* that are pointers into a mapping.

    A word is a pointer when it is >= :data:`MASK_MIN_POINTER` and lies in
    ``[start, end]`` (END INCLUSIVE) of one of the sorted ranges. *starts*
    must be non-empty."""
    idx = np.searchsorted(starts, words, side="right") - 1
    safe = np.where(idx >= 0, idx, 0)
    return (idx >= 0) & (words >= MASK_MIN_POINTER) & (words <= ends[safe])


def mask_pointer_words(
    data: bytes, starts: np.ndarray, ends: np.ndarray,
) -> Tuple[bytes, Tuple[int, ...]]:
    """Zero every aligned 8-byte word of *data* that points into a mapping.

    Returns ``(masked_bytes, masked_word_offsets)``. A word at offset 0, 8,
    16 ... (user pointers are at least 8-byte aligned on every allocator this
    serves, so a stored pointer is 8-byte aligned) is a pointer when its
    little-endian ``u64`` is >= :data:`MASK_MIN_POINTER` and lies in
    ``[start, end]`` -- END INCLUSIVE, so a one-past-end pointer still counts --
    for one of the dump's ranges. Trailing bytes that do not fill a word are
    copied through unchanged.

    LIMITATIONS (measured on the x86_64 lab corpus, documented not fixed):

    * 32-bit references (ART), unaligned pointers, and encoded or relative
      pointers (Windows heap-encoded headers, ``EncodePointer``) are not
      recognised and so are not masked;
    * an integer that merely falls inside a mapped range is masked too -- most
      consequentially the fixed ART heap ``0x02000000..0x32000000``, so a plain
      number in that window is blanked as if it were a pointer;
    * on Android ARM64 a tagged pointer (top-byte-ignore, e.g. ``0xb4..``) would
      need its top byte stripped before this range test; that is only noted
      here, not handled. Windows on ARM64 does not tag user-mode pointers.
    """
    n = len(data) // 8
    if n == 0 or not len(starts):
        return data, ()
    words = np.frombuffer(data[: n * 8], dtype="<u8").copy()
    is_ptr = _pointer_word_mask(words, starts, ends)
    if not is_ptr.any():
        return data, ()
    offsets = tuple(int(o) for o in (np.nonzero(is_ptr)[0] * 8))
    words[is_ptr] = 0
    return words.tobytes() + data[n * 8:], offsets


def mask_pointer_words_batch(
    datas: Sequence[bytes], starts: np.ndarray, ends: np.ndarray,
) -> List[Tuple[bytes, Tuple[int, ...]]]:
    """:func:`mask_pointer_words` of every block of *datas*, in one vectorised pass.

    The blocks' whole words are tested together (one ``searchsorted`` over
    the concatenation instead of one per block); each block's result is
    exactly :func:`mask_pointer_words` of it, unmasked blocks returned as is."""
    counts = np.array([len(d) // 8 for d in datas], dtype=np.int64)
    if not len(starts) or not counts.sum():
        return [(d, ()) for d in datas]
    joined = b"".join(d[: n * 8] for d, n in zip(datas, counts.tolist()))
    words = np.frombuffer(joined, dtype="<u8").copy()
    is_ptr = _pointer_word_mask(words, starts, ends)
    words[is_ptr] = 0
    bounds = np.concatenate(([0], np.cumsum(counts)))
    pointer_words = np.flatnonzero(is_ptr)
    cuts = np.searchsorted(pointer_words, bounds)
    out: List[Tuple[bytes, Tuple[int, ...]]] = []
    for i, data in enumerate(datas):
        lo, hi = int(bounds[i]), int(bounds[i + 1])
        hits = pointer_words[cuts[i]:cuts[i + 1]]
        if not len(hits):
            out.append((data, ()))
            continue
        offsets = tuple(int(w - lo) * 8 for w in hits)
        out.append((words[lo:hi].tobytes() + data[(hi - lo) * 8:], offsets))
    return out


def blake2b_label(data: bytes, digest_size: int) -> str:
    """Short, deterministic hex label of *data* (the heap consensus row labels)."""
    return hashlib.blake2b(data, digest_size=digest_size).hexdigest()


def _content_label(masked: bytes) -> str:
    """Short, deterministic hex label for a content-invariant group."""
    return blake2b_label(masked, _CONTENT_LABEL_BYTES)


@dataclass(frozen=True)
class _MaskedChunk:
    """A block reduced to what content pairing needs (RAW bytes kept for output)."""

    content: bytes                   # pointer-masked bytes: the grouping key
    masked_offsets: Tuple[int, ...]  # word offsets zeroed to get ``content``
    chunk: Any                       # the original block (raw ``data``, VA)


@dataclass
class ContentAlignment:
    """Result of pointer-masked content pairing over the ambiguous signatures.

    The signature-unique pairings are untouched; this only subdivides each
    AMBIGUOUS signature by the pointer-masked content of its blocks. ``slices``
    are the new aligned rows (keyed ``<sig>#content:<hex>`` or ``<sig>#dynamic``);
    ``row_class`` / ``row_masked_offsets`` annotate them; ``per_signature`` and
    ``totals`` are the provenance; the three lists say how far each ambiguous
    signature was resolved.
    """

    enabled: bool
    mask_source: List[str] = field(default_factory=list)
    slices: List[AlignedSlice] = field(default_factory=list)
    row_class: Dict[str, str] = field(default_factory=dict)
    row_masked_offsets: Dict[str, Tuple[int, ...]] = field(default_factory=dict)
    per_signature: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    fully_resolved: List[str] = field(default_factory=list)
    partially_resolved: List[str] = field(default_factory=list)
    still_ambiguous: List[str] = field(default_factory=list)

    def totals(self) -> Dict[str, Any]:
        content_rows = sum(1 for c in self.row_class.values() if c == CONTENT_INVARIANT)
        dynamic_rows = sum(1 for c in self.row_class.values()
                           if c == CONTENT_DYNAMIC_RESIDUE)
        paired = sum(s.get("paired_chunks", 0) for s in self.per_signature.values())
        unpaired = sum(s.get("unpaired_chunks", 0) for s in self.per_signature.values())
        return {
            "signatures_fully_resolved": len(self.fully_resolved),
            "signatures_partially_resolved": len(self.partially_resolved),
            # Still reported in ``ambiguous_skipped`` (partially resolved ones
            # included): a signature with any unpaired block left.
            "signatures_still_ambiguous": len(self.still_ambiguous),
            "content_rows": content_rows,
            "dynamic_rows": dynamic_rows,
            "paired_chunks": paired,
            "unpaired_chunks": unpaired,
        }

    def provenance(self) -> Dict[str, Any]:
        return {
            "enabled": self.enabled,
            "mask_source": list(self.mask_source),
            "fully_resolved": list(self.fully_resolved),
            "partially_resolved": list(self.partially_resolved),
            "per_signature": self.per_signature,
            "totals": self.totals(),
        }


#: Block bytes masked per vectorised pass (bounds the joined copy).
_MASK_BATCH_BYTES = 1 << 26


def _byte_bounded(chunks: Sequence[Any], limit: int) -> List[List[Any]]:
    """*chunks* in order, split into runs of at most *limit* data bytes (one
    oversized chunk is a run of its own)."""
    groups: List[List[Any]] = []
    size = 0
    for c in chunks:
        if not groups or size + len(c.data) > limit:
            groups.append([])
            size = 0
        groups[-1].append(c)
        size += len(c.data)
    return groups


def _mask_ambiguous(
    per_dump: Sequence[Sequence[Any]],
    ambiguous: Sequence[str],
    ranges: Sequence[PointerRanges],
) -> List[Dict[str, List[_MaskedChunk]]]:
    """``masked[d][sig]`` -> that dump's masked blocks for each ambiguous sig."""
    amb = set(ambiguous)
    masked: List[Dict[str, List[_MaskedChunk]]] = []
    for d, chunks in enumerate(per_dump):
        starts, ends, _src = ranges[d]
        bucket: Dict[str, List[_MaskedChunk]] = {}
        for group in _byte_bounded([c for c in chunks if c.sig in amb], _MASK_BATCH_BYTES):
            results = mask_pointer_words_batch([c.data for c in group], starts, ends)
            for c, (content, offs) in zip(group, results):
                bucket.setdefault(c.sig, []).append(_MaskedChunk(content, offs, c))
        masked.append(bucket)
    return masked


def content_align(
    per_dump: Sequence[Sequence[Any]],
    ambiguous: Sequence[str],
    ranges: Sequence[PointerRanges],
) -> ContentAlignment:
    """Subdivide each ambiguous signature by pointer-masked block content.

    For a signature present more than once in some dump, group its blocks by
    masked content and classify each group:

    * present in EVERY dump exactly once  -> pair (``content_invariant`` row);
    * present in every dump, some more than once -> count only (G3);
    * present in 2..N-1 dumps -> count only;
    * present in exactly ONE dump -> ``dynamic`` candidate. When every dump has
      exactly one dynamic block for the signature, pair them (``dynamic_residue``
      row); otherwise report the per-dump candidate count and pair nothing.

    Raw bytes are never altered: masking decides CORRESPONDENCE, the row still
    carries each dump's raw user bytes, so a pointer word shows up as variance.
    """
    n = len(per_dump)
    masked = _mask_ambiguous(per_dump, ambiguous, ranges)

    result = ContentAlignment(enabled=True,
                              mask_source=[r[2] for r in ranges])
    for sig in sorted(set(ambiguous)):
        groups = [_group_by_content(masked[d].get(sig, [])) for d in range(n)]
        keys = set().union(*[set(g) for g in groups]) if groups else set()
        dumps_with = {k: sum(1 for g in groups if k in g) for k in keys}
        total = sum(len(masked[d].get(sig, [])) for d in range(n))

        paired = 0
        invariant = repeated = partial = 0
        for k in sorted(keys):
            counts = [len(groups[d].get(k, ())) for d in range(n)]
            if dumps_with[k] == n and all(c == 1 for c in counts):
                members = [groups[d][k][0] for d in range(n)]
                key = f"{sig}#content:{_content_label(k)}"
                result.slices.append(_slice_from_members(key, members))
                result.row_class[key] = CONTENT_INVARIANT
                result.row_masked_offsets[key] = _union_offsets(members)
                paired += n
                invariant += 1
            elif dumps_with[k] == n:
                repeated += 1
            elif dumps_with[k] >= 2:
                partial += 1

        dynamic = [[m for k, lst in groups[d].items() if dumps_with[k] == 1
                    for m in lst] for d in range(n)]
        dyn_per_dump = [len(dyn) for dyn in dynamic]
        # The fully-dynamic candidates themselves, per dump: each block whose
        # masked content occurs in no other dump. Address-level, so the user can
        # validate the set against ground truth -- the one list the consensus
        # output otherwise only COUNTS. ``size`` is the block's user length,
        # carried per candidate for convenience.
        dynamic_candidates = [
            [{"va": hex(m.chunk.user_va), "size": len(m.chunk.data)}
             for m in sorted(dyn, key=lambda m: m.chunk.user_va)]
            for dyn in dynamic
        ]
        dynamic_paired = n >= 2 and all(cnt == 1 for cnt in dyn_per_dump)
        if dynamic_paired:
            members = [dynamic[d][0] for d in range(n)]
            key = f"{sig}#dynamic"
            result.slices.append(_slice_from_members(key, members))
            result.row_class[key] = CONTENT_DYNAMIC_RESIDUE
            result.row_masked_offsets[key] = _union_offsets(members)
            paired += n

        unpaired = total - paired
        result.per_signature[sig] = {
            "chunks_per_dump": [len(masked[d].get(sig, ())) for d in range(n)],
            "content_invariant_paired": invariant,
            "content_invariant_repeated": repeated,
            "partial": partial,
            "dynamic_per_dump": dyn_per_dump,
            "dynamic_candidates": dynamic_candidates,
            "dynamic_paired": dynamic_paired,
            "paired_chunks": paired,
            "unpaired_chunks": unpaired,
        }
        if unpaired == 0:
            result.fully_resolved.append(sig)
        elif paired > 0:
            result.partially_resolved.append(sig)
            result.still_ambiguous.append(sig)
        else:
            result.still_ambiguous.append(sig)
    return result


def _group_by_content(
    items: Sequence[_MaskedChunk],
) -> Dict[bytes, List[_MaskedChunk]]:
    groups: Dict[bytes, List[_MaskedChunk]] = {}
    for m in items:
        groups.setdefault(m.content, []).append(m)
    return groups


def _slice_from_members(key: str, members: Sequence[_MaskedChunk]) -> AlignedSlice:
    """One aligned row from one masked block per dump, carrying RAW bytes."""
    return AlignedSlice(
        key=key, page_offset=0, page_size=len(members[0].chunk.data),
        source_vaddrs=[m.chunk.user_va for m in members],
        data=[m.chunk.data for m in members])


def _union_offsets(members: Sequence[_MaskedChunk]) -> Tuple[int, ...]:
    """Word offsets masked in ANY paired block -- the pointer-contaminated ones."""
    out: set = set()
    for m in members:
        out.update(m.masked_offsets)
    return tuple(sorted(out))


# --------------------------------------------------------------------------
# Coverage report and the synthetic consensus vector
# --------------------------------------------------------------------------


def _skipped_bytes(per_dump: Sequence[Sequence[Any]], sigs: Sequence[str]) -> int:
    """User bytes, summed over every dump, of the blocks carrying ``sigs``."""
    wanted = set(sigs)
    return sum(len(c.data) for chunks in per_dump for c in chunks if c.sig in wanted)


def coverage_warnings(
    method: str,
    coverage: AlignmentCoverage,
    per_dump: Sequence[Sequence[Any]],
    ambiguous: Sequence[str],
    missing: Sequence[str],
    content_ran: bool = False,
) -> Tuple[str, ...]:
    """The block path's own warnings, naming WHY bytes were not compared.

    The positional wording ("present in some dumps but not all", "no bytes
    common to all N dumps") is untrue here: an AMBIGUOUS block is present in
    every dump and is skipped because its copies cannot be told apart, which
    has a different remedy than a block some dump lacks. Same trigger as the
    positional report -- nothing compared, or a significant discard.

    The ambiguous byte figure is ``discarded - missing`` rather than the sum of
    all ambiguous blocks: with content alignment on, some blocks of an ambiguous
    signature are now PAIRED, so only the rest is still discarded. With content
    off the two are equal. (The wording says "chunk" for every allocator: it is
    a stable surface string the Scudo method shipped with.)
    """
    if not coverage.n_sources or not sum(coverage.bytes_available):
        return ()
    if coverage.bytes_compared and coverage.discarded_fraction <= SIGNIFICANT_DISCARD_FRACTION:
        return ()
    if coverage.bytes_compared:
        head = (f"{method} alignment compared {coverage.bytes_compared} "
                f"bytes per dump; {coverage.bytes_discarded} chunk bytes "
                f"({coverage.discarded_fraction:.1%} of the input) were not compared")
    else:
        head = (f"{method} alignment found no chunk signature exactly "
                f"once in each of the {coverage.n_sources} dumps; nothing was compared")
    missing_bytes = _skipped_bytes(per_dump, missing)
    ambiguous_bytes = max(coverage.bytes_discarded - missing_bytes, 0)
    ambiguous_why = ("not uniquely pairable by signature or pointer-masked content"
                     if content_ran else "in every dump, but more than once in some")
    reasons = []
    for nbytes, count, label, why in (
        (ambiguous_bytes, len(ambiguous), "ambiguous", ambiguous_why),
        (missing_bytes, len(missing), "missing", "absent from at least one dump"),
    ):
        if nbytes:
            reasons.append(f"{nbytes} bytes in {count} {label} signature(s) ({why})")
    return (head + (": " + "; ".join(reasons) if reasons else "") + ".",)


def coverage_report(
    method: str,
    log: logging.Logger,
    total: int,
    per_dump: Sequence[Sequence[Any]],
    ambiguous: Sequence[str],
    missing: Sequence[str],
    content_ran: bool = False,
) -> AlignmentReport:
    """The vector's alignment report, in BLOCK bytes and block wording.

    Warnings are logged on *log* (the allocator module's own logger, so a
    caller filtering on it keeps seeing them).
    """
    coverage = AlignmentCoverage(
        bytes_compared=total,
        bytes_available=tuple(sum(len(c.data) for c in chunks) for chunks in per_dump))
    warnings = coverage_warnings(method, coverage, per_dump, ambiguous, missing,
                                 content_ran)
    for message in warnings:
        log.warning("%s", message)
    return AlignmentReport(
        method=method,
        bytes_compared=coverage.bytes_compared,
        bytes_discarded=coverage.bytes_discarded,
        sizes_differed=coverage.sizes_differed,
        n_sources=coverage.n_sources,
        warnings=warnings,
    )


def assemble_vector(
    method: str,
    log: logging.Logger,
    row_factory: RowFactory,
    slices: List[AlignedSlice],
    dump_paths: Sequence[str],
    per_dump: Sequence[Sequence[Any]],
    thresholds: Optional[VarianceThresholds],
    ambiguous: Sequence[str] = (),
    missing: Sequence[str] = (),
    row_class: Optional[Mapping[str, str]] = None,
    row_masked_offsets: Optional[Mapping[str, Tuple[int, ...]]] = None,
    content_ran: bool = False,
) -> Tuple[ConsensusVector, List[Any]]:
    """Lay the aligned blocks end to end into one synthetic slab + vector.

    Each aligned block becomes one ``msl_layout`` row
    ``(slab_offset, user_len, [user_va_per_dump])`` and occupies a contiguous
    slab range whose ``variance`` is the per-byte variance across the dumps and
    whose ``reference_bytes`` is the first dump's bytes -- exactly the shape
    :meth:`ConsensusVector._adopt_aligned` produces for a positional build.

    ``row_class`` / ``row_masked_offsets`` annotate the content-paired rows by
    their slice key; a slice absent from them is a signature-unique row
    (:data:`CONTENT_SIGNATURE_UNIQUE`, no masked words). ``row_factory`` turns
    each laid-out segment into the allocator's row type.
    """
    row_class = row_class or {}
    row_masked_offsets = row_masked_offsets or {}
    report = coverage_report(method, log, slab_length(slices), per_dump, ambiguous,
                             missing, content_ran)
    cm, segments = build_object_vector(slices, dump_paths, thresholds, report)
    rows = [row_factory(seg, row_class.get(seg.key, CONTENT_SIGNATURE_UNIQUE),
                        row_masked_offsets.get(seg.key, ()))
            for seg in segments]
    return cm, rows


@dataclass
class BlockAlignment:
    """Everything :func:`align_and_assemble` derives from the per-dump blocks."""

    vector: ConsensusVector
    rows: List[Any]
    unique_slices: List[AlignedSlice]
    ambiguous: List[str]
    missing: List[str]
    empty: List[str]
    content: Optional[ContentAlignment]


def align_and_assemble(
    per_dump: Sequence[Sequence[Any]],
    per_ranges: Sequence[PointerRanges],
    dump_paths: Sequence[str],
    *,
    method: str,
    log: logging.Logger,
    row_factory: RowFactory,
    thresholds: Optional[VarianceThresholds] = None,
    content_alignment: bool = True,
) -> BlockAlignment:
    """Signature pairing, content pairing and the vector, in one step.

    ``per_ranges`` is only read when ``content_alignment`` is on (one
    :func:`pointer_ranges` result per dump). Signature-unique slices come first
    and in sorted order, so their slab offsets -- and therefore their windows --
    are byte-identical whether or not content alignment ran. ``ambiguous`` in
    the result keeps "at least partially unpaired": a signature every block of
    which got content-paired drops out.
    """
    unique_slices, ambiguous, missing = align_blocks(per_dump)
    seen = {c.sig for chunks in per_dump for c in chunks}
    empty = sorted(seen - {s.key for s in unique_slices} - set(ambiguous) - set(missing))

    content: Optional[ContentAlignment] = None
    slices = list(unique_slices)
    reported_ambiguous = list(ambiguous)
    if content_alignment and ambiguous:
        content = content_align(per_dump, ambiguous, per_ranges)
        slices = unique_slices + content.slices
        reported_ambiguous = sorted(content.still_ambiguous)

    cm, rows = assemble_vector(
        method, log, row_factory, slices, dump_paths, per_dump, thresholds,
        reported_ambiguous, missing,
        row_class=(content.row_class if content else None),
        row_masked_offsets=(content.row_masked_offsets if content else None),
        content_ran=bool(content))
    return BlockAlignment(
        vector=cm, rows=rows, unique_slices=unique_slices,
        ambiguous=reported_ambiguous, missing=missing, empty=empty, content=content)


#: What one kept block costs beyond its user bytes: 273 measured on CPython
#: 3.14 for a ``ScudoChunk``, with room for the larger instance dicts of older
#: interpreters.
_CHUNK_OBJECT_BYTES = 320
#: The same for its ``_MaskedChunk``, which lives through content alignment.
_MASKED_OBJECT_BYTES = 250
#: A paired user byte costs a float32 variance, the reference bytes twice
#: (bytearray, then bytes) and a classification byte.
_SLAB_BYTES_PER_USER_BYTE = 7


def block_consensus_estimate(
    first_dump_blocks: Sequence[Any], num_dumps: int, label: str,
) -> MemoryEstimate:
    """Peak memory of a build, extrapolated from its first scanned dump.

    The cost of a block consensus follows its block count, not the heap's size:
    a heap of 32-byte blocks costs several times its own bytes in Python
    objects, and only a scan can tell how many blocks there are. Runs of one
    program allocate alike, so one real dump is a sound basis, but this stays
    an extrapolation.
    """
    user_bytes = sum(len(block.data) for block in first_dump_blocks)
    blocks = len(first_dump_blocks)
    breakdown = {
        "chunks": num_dumps * (user_bytes + blocks * _CHUNK_OBJECT_BYTES),
        "content_masks": num_dumps * (user_bytes + blocks * _MASKED_OBJECT_BYTES),
        "slab": user_bytes * _SLAB_BYTES_PER_USER_BYTE,
    }
    return MemoryEstimate(sum(breakdown.values()), label, breakdown)


# --------------------------------------------------------------------------
# Build scaffolding shared by the allocator consensus builders
# --------------------------------------------------------------------------

RowT = TypeVar("RowT")
BlockT = TypeVar("BlockT")
ScanT = TypeVar("ScanT")


@dataclass
class BlockConsensus(Generic[RowT, BlockT]):
    """The fields every heap-block consensus has, as the verdict rule reads them.

    ``signatures`` are the aligned rows, ``ambiguous`` / ``missing`` / ``empty``
    the signatures left out and why, ``per_dump_chunks`` every extracted block
    per dump (in ``dump_paths`` order) and ``content`` the pointer-masked
    content pairing (``None`` when it did not run).
    """

    signatures: List[RowT] = field(default_factory=list)
    ambiguous: List[str] = field(default_factory=list)
    missing: List[str] = field(default_factory=list)
    empty: List[str] = field(default_factory=list)
    per_dump_chunks: List[List[BlockT]] = field(default_factory=list)
    content: Optional[ContentAlignment] = None
    dump_paths: List[str] = field(default_factory=list)

    def _alignment_provenance(self, method: str, version: str, scope_key: str,
                              scopes: Sequence[Any]) -> Dict[str, Any]:
        """The alignment block; *scope_key* names the per-dump *scopes* list."""
        return {
            "method": method,
            "version": version,
            "aligned_signatures": [r.to_dict() for r in self.signatures],  # type: ignore[attr-defined]
            "ambiguous_skipped": list(self.ambiguous),
            "missing_skipped": list(self.missing),
            "empty_skipped": list(self.empty),
            scope_key: [{"dump": path, **scope.to_dict()}
                        for path, scope in zip(self.dump_paths, scopes, strict=False)],
            "content_alignment": (self.content.provenance() if self.content
                                  else {"enabled": False}),
        }


@contextmanager
def open_unlocked_sources(paths: Sequence[str],
                          key_material: Optional[Mapping[str, Any]]) -> Iterator[List[Any]]:
    """Open every dump together; refuse a LOCKED one before any block is read.

    A locked source reads back empty, so every signature of the other dumps
    would otherwise be reported "missing" from it -- a confident claim about
    bytes nobody decrypted. The sources close on the way out, also when the
    caller raises.
    """
    from memdiver.engine.consensus_service import open_consensus_sources

    with open_consensus_sources(paths, key_material=key_material) as sources:
        for path, src in zip(paths, sources, strict=True):
            raise_if_source_locked(src, f"dump is encrypted and locked: {path}")
        yield sources


def scan_each(
    sources: Sequence[Any],
    scan: Callable[[Any], ScanT],
    blocks_of: Callable[[ScanT], Sequence[Any]],
    *,
    with_pointer_ranges: bool,
    on_dump_scanned: Optional[Callable[[int, int, Sequence[Any]], None]],
) -> Tuple[List[ScanT], List[PointerRanges]]:
    """``(scans, per_ranges)``: *scan* every source in order.

    ``per_ranges`` holds one :func:`pointer_ranges` per dump when
    *with_pointer_ranges* (content alignment needs them), else nothing.
    ``on_dump_scanned(done, total, blocks_of(result))`` runs after each dump
    (progress, cancellation, the memory gate); an exception it raises propagates.
    """
    scans: List[ScanT] = []
    per_ranges: List[PointerRanges] = []
    for done, src in enumerate(sources, start=1):
        result = scan(src)
        scans.append(result)
        if with_pointer_ranges:
            per_ranges.append(pointer_ranges(src.get_reader()))
        if on_dump_scanned is not None:
            on_dump_scanned(done, len(sources), blocks_of(result))
    return scans, per_ranges


def log_alignment(log: logging.Logger, label: str, aligned: BlockAlignment,
                  num_dumps: int) -> None:
    """One INFO line summarising an :func:`align_and_assemble` result."""
    log.info(
        "%s: %d aligned row(s) (%d signature-unique, %d by content), %d ambiguous, "
        "%d missing, %d empty across %d dumps",
        label, len(aligned.rows), len(aligned.unique_slices),
        len(aligned.rows) - len(aligned.unique_slices), len(aligned.ambiguous),
        len(aligned.missing), len(aligned.empty), num_dumps)

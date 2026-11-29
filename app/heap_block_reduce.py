"""Allocator-agnostic pieces of a heap-block ``search-reduce`` producer.

A heap-block producer (Android Scudo: :mod:`memdiver.app.tools_pipeline_android`;
Windows segment / NT heap: :mod:`memdiver.app.tools_pipeline_windows`; Go heap:
:mod:`memdiver.app.goheap_reduce`) builds a
block consensus, gives every block of ONE reference dump a verdict and writes
the kept blocks as ``candidates.json`` in the reference's flat ``"vas"`` view.
Validation of the inputs, the offset translation that proves each region names
the judged bytes, the window estimate and the live stage summary do not depend
on the allocator and live here. Refusal codes are namespaced per method
(``scudo.*``, ``winheap.*``, ``goheap.*``) through :class:`MethodLabels`.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from memdiver.core.service_errors import (
    CapabilityError,
    ErrorCategory,
    FileNotFoundServiceError,
    UnsupportedFormatError,
)

from .tools_consensus import _single_cohort

__all__ = [
    "CANDIDATES_FILENAME",
    "ESTIMATE_STRIDE",
    "SKIP_NOT_CAPTURED",
    "SKIP_NOT_CONTIGUOUS",
    "SKIP_BYTES_MISMATCH",
    "SKIP_REASONS",
    "MethodLabels",
    "validated_key_sizes",
    "validate_block_dumps",
    "refuse_truncated",
    "truncation_cutoff",
    "region_row",
    "translate_regions",
    "count_windows",
    "stage_end_extra",
]

#: Name of the artifact written into ``output_dir`` -- the same file name
#: ``search_reduce`` writes, because it is the same contract.
CANDIDATES_FILENAME = "candidates.json"

#: brute-force's grid step the window estimate is quoted for (every offset).
ESTIMATE_STRIDE = 1

#: Why a kept block did not become a region. Each is a translation guard that
#: should never fire on an intact capture; a non-zero count is reported.
SKIP_NOT_CAPTURED = "not_captured"
SKIP_NOT_CONTIGUOUS = "not_contiguous"
SKIP_BYTES_MISMATCH = "bytes_mismatch"
SKIP_REASONS = (SKIP_NOT_CAPTURED, SKIP_NOT_CONTIGUOUS, SKIP_BYTES_MISMATCH)


@dataclass(frozen=True)
class MethodLabels:
    """How one heap-block method names itself in refusals.

    ``prefix`` namespaces the refusal codes (``<prefix>.too_few_dumps``);
    ``title`` is the method's name in prose ("the Scudo method");
    ``msl_reason`` says why it reads native ``.msl`` dumps only.
    """

    prefix: str
    title: str
    msl_reason: str

    def code(self, name: str) -> str:
        return f"{self.prefix}.{name}"


# --------------------------------------------------------------------------
# Input validation
# --------------------------------------------------------------------------


def validated_key_sizes(key_sizes: Sequence[int], labels: MethodLabels) -> Tuple[int, ...]:
    code = labels.code("invalid_key_sizes")
    try:
        sizes = tuple(int(k) for k in key_sizes)
    except (TypeError, ValueError) as exc:
        raise CapabilityError(
            f"key_sizes must be positive integers: {exc}",
            category=ErrorCategory.INVALID_INPUT, code=code,
        ) from exc
    if not sizes or any(k <= 0 for k in sizes):
        raise CapabilityError(
            f"key_sizes must be one or more positive integers, got {list(sizes)}",
            category=ErrorCategory.INVALID_INPUT, code=code)
    return tuple(sorted(set(sizes)))


def _require_distinct_msl_files(paths: Sequence[str], labels: MethodLabels) -> None:
    """Validate the native MSL paths and reject duplicates.

    Resolve paths before checking for duplicates. Including the same
    capture twice would incorrectly count its blocks as shared evidence.
    """
    from memdiver.core.dump_source import open_dump

    seen: Dict[Path, str] = {}
    for raw in paths:
        path = Path(raw)
        if not path.is_file():
            raise FileNotFoundServiceError(f"dump not found: {raw}",
                                           code=labels.code("dump_not_found"))
        resolved = path.resolve()
        if resolved in seen:
            raise CapabilityError(
                f"the same dump is named twice ({seen[resolved]} and {raw}); "
                "a dump compared with itself makes its own per-run values look "
                "shared, so they would be dropped. Name every run once.",
                category=ErrorCategory.INVALID_INPUT, code=labels.code("duplicate_dumps"))
        seen[resolved] = raw
        # Constructing a source only probes the magic; nothing is opened.
        fmt = getattr(open_dump(path), "format_name", "")
        if fmt != "msl":
            raise UnsupportedFormatError(
                f"{raw} is a {fmt or 'unrecognised'} dump; {labels.title} "
                f"reads native .msl dumps only ({labels.msl_reason})",
                code=labels.code("not_msl"))


def _reference_index(paths: Sequence[str], reference_path: str,
                     labels: MethodLabels) -> int:
    """Return the reference dump's index among the resolved input paths."""
    target = Path(reference_path).resolve()
    for i, raw in enumerate(paths):
        if Path(raw).resolve() == target:
            return i
    raise FileNotFoundServiceError(
        f"reference dump is not one of the named dumps: {reference_path}; "
        "the reference must be part of the consensus it is reduced against",
        code=labels.code("reference_not_in_dumps"))


def validate_block_dumps(
    dump_paths: Sequence[str],
    reference_path: str,
    key_sizes: Sequence[int],
    labels: MethodLabels,
    mixed_ok: bool = False,
) -> Tuple[Tuple[int, ...], int, Optional[str]]:
    """Every refusal that needs no heap read, as ``(sizes, ref_index, cohort)``.

    Shared by the producers and the web router: the web answers a bad request
    before it starts a worker, and both give the same refusal codes.
    """
    paths = [str(p) for p in dump_paths]
    if len(paths) < 2:
        raise CapabilityError(
            f"Need at least 2 dumps to build a consensus, got {len(paths)}",
            category=ErrorCategory.INVALID_INPUT, code=labels.code("too_few_dumps"))
    sizes = validated_key_sizes(key_sizes, labels)
    _require_distinct_msl_files(paths, labels)
    ref_index = _reference_index(paths, reference_path, labels)
    return sizes, ref_index, _single_cohort(paths, mixed_ok)


def refuse_truncated(source: Any, reference_path: str, labels: MethodLabels) -> None:
    """Refuse a reference whose ``read_all()`` offsets drift from the VAS map.

    ``brute-force`` slices windows out of ``read_all()``, which concatenates
    :meth:`MslReader.run_span` bytes per captured run; ``va_to_vas_offset``
    advances by each run's NOMINAL length. The two agree exactly when every run
    holds all its bytes. A container truncated mid-payload breaks that, and
    every region behind the short run would point at the wrong bytes.
    """
    reader = source.get_reader()
    index = reader.captured_run_index()
    short = [run for run in index.runs if reader.run_span(run) != run.length]
    if short:
        first = min(short, key=lambda run: run.vas_offset)
        raise CapabilityError(
            f"reference dump {reference_path} is truncated: {len(short)} captured "
            f"run(s) hold fewer bytes than their pages (first at vas offset "
            f"{first.vas_offset:#x}, VA {first.va_start:#x}), so the flat offsets "
            "brute-force reads would not line up behind it; re-acquire the dump",
            category=ErrorCategory.PRECONDITION, code=labels.code("reference_truncated"),
            details={"short_runs": len(short), "first_vas_offset": first.vas_offset})


def truncation_cutoff(source: Any) -> Optional[int]:
    """The flat ``"vas"`` offset from which ``read_all()`` drifts, ``None`` when it never does.

    The first captured run holding fewer bytes than its pages (see
    :func:`refuse_truncated`): every offset before it reads the same bytes in
    ``read_all()`` as through the VAS map, every offset from it on may not. A
    producer that can confine its regions to the bytes before it keeps them
    instead of refusing the whole reference.
    """
    reader = source.get_reader()
    index = reader.captured_run_index()
    short = [run.vas_offset for run in index.runs if reader.run_span(run) != run.length]
    return min(short) if short else None


# --------------------------------------------------------------------------
# Regions and the report around them
# --------------------------------------------------------------------------


def region_row(verdict: Any, offset: int) -> Dict[str, Any]:
    """One ``candidates.json`` region. ``offset``/``length`` are all brute-force needs.

    ``mean_variance`` and ``row`` are present only for a block paired across
    the dumps: brute-force ranks its zero-hit ``top_k`` with
    ``float(region.get("mean_variance", 0.0))``, which an explicit ``null``
    would crash, and an unpaired block has no cross-dump variance to report.
    """
    row: Dict[str, Any] = {
        "offset": int(offset),
        "length": verdict.length,
        "va": hex(verdict.va),
        "signature": verdict.chunk.sig,
        "selected_as": verdict.verdict,
    }
    if verdict.row_key is not None:
        row["row"] = verdict.row_key
    if verdict.mean_variance is not None:
        row["mean_variance"] = round(float(verdict.mean_variance), 2)
    return row


def translate_regions(source: Any, kept: Sequence[Any]
                      ) -> Tuple[List[Dict[str, Any]], Counter]:
    """``(regions, skipped)``: kept blocks as verified flat ``"vas"`` regions."""
    regions: List[Dict[str, Any]] = []
    skipped: Counter = Counter()
    for verdict in kept:
        offset = source.va_to_vas_offset(verdict.va)
        if offset is None:
            skipped[SKIP_NOT_CAPTURED] += 1
            continue
        last = source.va_to_vas_offset(verdict.va + verdict.length - 1)
        if last != offset + verdict.length - 1:
            skipped[SKIP_NOT_CONTIGUOUS] += 1
            continue
        if source.read_range(offset, verdict.length) != verdict.chunk.data:
            skipped[SKIP_BYTES_MISMATCH] += 1
            continue
        regions.append(region_row(verdict, offset))
    regions.sort(key=lambda r: (r["offset"], r["length"]))
    return regions, skipped


def count_windows(regions: Sequence[Dict[str, Any]], key_sizes: Sequence[int],
                  dump_len: int) -> int:
    """Windows brute-force will test over ``regions`` at stride 1.

    The same closed form ``brute-force`` counts its own grid with, so the two
    numbers cannot drift apart.
    """
    from memdiver.engine.candidate_grid import count_region_grid

    return sum(count_region_grid(r["offset"], r["offset"] + r["length"],
                                 key_sizes, ESTIMATE_STRIDE, dump_len)
               for r in regions)


def stage_end_extra(summary: Dict[str, Any], *extra_keys: str) -> Dict[str, Any]:
    """The summary a live surface needs, without its unbounded detail.

    Stage events sit in a bounded replay ring and cross a process queue, while a
    real app's not-judged signature list runs to thousands of entries.
    ``extra_keys`` names further (bounded) summary keys a method adds.
    """
    not_judged = summary["not_judged"]
    out = {
        "source": summary["source"],
        "num_regions": summary["totals"]["regions"],
        "funnel": summary["funnel"],
        "totals": summary["totals"],
        "skipped": summary["skipped"],
        "consensus": summary["consensus"],
        "region_scope": summary["region_scope"],
        "reference_dump": summary["reference_dump"],
        "num_dumps": summary["N"],
        "not_judged": {"chunks": not_judged["chunks"], "bytes": not_judged["bytes"]},
        "diagnostics": [
            {k: v for k, v in diagnostic.items() if k != "details"}
            for diagnostic in summary["diagnostics"]
        ],
    }
    out.update({key: summary[key] for key in extra_keys})
    return out

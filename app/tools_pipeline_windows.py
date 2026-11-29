"""``search-reduce`` Windows heap mode -- reduce Windows process dumps by heap block.

The Windows counterpart of :mod:`memdiver.app.tools_pipeline_android`. Heaps of
separately started processes do not co-locate, so a POSITIONAL consensus over
Windows dumps compares unrelated bytes (``alignment.private_memory_not_comparable``)
and three or four dumps are too few for its variance. This producer instead
builds the Windows heap-block consensus
(:func:`~memdiver.engine.winheap_block_consensus.build_winheap_consensus`:
segment-heap LFH / VS / back-end blocks and NT-heap back-end / LFH blocks,
paired by block signature and pointer-masked content), gives every block of ONE
reference dump a verdict
(:func:`~memdiver.engine.winheap_candidates.classify_winheap_blocks`) and
writes the kept blocks as ``candidates.json`` in the reference's flat ``"vas"``
view -- the file ``brute-force --candidates ... --dump <reference>`` reads
unchanged.

Registered as ``pipeline.search_reduce_windows_heap`` in
:mod:`memdiver.app.capabilities`; the pipeline selects it as the
``windows_heap`` method.

Every emitted region is checked against the bytes the consensus judged (see
:func:`memdiver.app.heap_block_reduce.translate_regions`), and the same inputs
are refused as for the Scudo method: fewer than two dumps, a dump named twice,
a non-``.msl`` input, a reference that is not one of the dumps, a truncated
reference, a locked encrypted dump, mixed cohorts -- plus any dump whose heap
is not a Windows heap.

Heap areas the parser could not decode (an NT-heap LFH subsegment whose blocks
could not be placed -- no ``RtlpLFHKey`` and no unique per-subsegment offset, an opaque segment-heap range, a block of unknown state) are
reported as ``opaque`` -- never kept, never ruled out.
"""

from __future__ import annotations

import logging
from collections import Counter
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

from memdiver.core.service_errors import CapabilityError, ErrorCategory
from memdiver.core.service_result import Diagnostic, Severity

from ._progress import _emit, _experiment_check_cancelled
from .heap_block_reduce import (
    CANDIDATES_FILENAME,
    ESTIMATE_STRIDE,
    SKIP_REASONS,
    MethodLabels,
    count_windows,
    refuse_truncated,
    stage_end_extra,
    translate_regions,
    validate_block_dumps,
)
from .key_material import has_key_material, key_material_kwargs
from .tools_pipeline import _dump_json, _ensure_dir

logger = logging.getLogger("memdiver.app.tools_pipeline_windows")

__all__ = [
    "WINDOWS_HEAP_METHOD",
    "WINHEAP_SOURCE",
    "WINHEAP_ALLOCATORS",
    "CANDIDATES_EMPTY_CODE",
    "CANDIDATES_SKIPPED_CODE",
    "NOT_JUDGED_CODE",
    "OPAQUE_CODE",
    "UNCAPTURED_CODE",
    "TRUNCATED_SCAN_CODE",
    "WRONG_ALLOCATOR_CODE",
    "PLUGIN_UNSUPPORTED_CODE",
    "PLUGIN_UNSUPPORTED_MESSAGE",
    "UNSUPPORTED_OPTION_CODE",
    "POSITIONAL_METHOD",
    "validate_windows_heap_dumps",
    "suggest_pipeline_method",
    "search_reduce_windows_heap",
]

#: The pipeline method name (REST/MCP/CLI ``method``, the UI's method radio).
WINDOWS_HEAP_METHOD = "windows_heap"

#: The default pipeline method: a positional (Welford) consensus.
POSITIONAL_METHOD = "positional"

#: ``source`` stamped into the artifact (cf. ``search-reduce:scudo``).
WINHEAP_SOURCE = "search-reduce:winheap"

#: Parser hints this method accepts; ``auto`` detects, the others force a parser
#: (each composes the other kind's blocks, so both kinds are judged either way).
WINHEAP_ALLOCATORS = ("auto", "segment_heap", "nt_heap")

_LABELS = MethodLabels(
    prefix="winheap", title="the Windows heap method",
    msl_reason="the heap parsers need their region table, VAS map and module list")

# Refusals (CapabilityError.code) and diagnostics (Diagnostic.code). Stable
# strings in the ``winheap.`` namespace; the shared validation emits
# ``winheap.too_few_dumps`` / ``dump_not_found`` / ``duplicate_dumps`` /
# ``not_msl`` / ``reference_not_in_dumps`` / ``reference_truncated`` /
# ``invalid_key_sizes``.
CANDIDATES_EMPTY_CODE = "winheap.candidates_empty"
CANDIDATES_SKIPPED_CODE = "winheap.candidates_skipped"
NOT_JUDGED_CODE = "winheap.not_judged"
OPAQUE_CODE = "winheap.opaque"
UNCAPTURED_CODE = "winheap.uncaptured_blocks"
TRUNCATED_SCAN_CODE = "winheap.scan_truncated"
WRONG_ALLOCATOR_CODE = "winheap.wrong_allocator"
PLUGIN_UNSUPPORTED_CODE = "winheap.plugin_unsupported"
UNSUPPORTED_OPTION_CODE = "winheap.unsupported_option"

#: The web UI repeats this sentence from its locale file.
PLUGIN_UNSUPPORTED_MESSAGE = (
    "Volatility 3 plugin generation is not supported yet with the Windows heap "
    "method. A plugin is built from the per-byte variance around a hit, and this "
    "method compares whole heap blocks across processes instead of byte "
    "positions, so that data is not available."
)

_BUDGET_SUGGESTIONS = (
    "use fewer dumps, raise MEMDIVER_MEMORY_BUDGET_MB / max_rss_mb, or pass "
    "force to override."
)


def validate_windows_heap_dumps(
    dump_paths: Sequence[str], reference_path: str, key_sizes: Sequence[int],
    mixed_ok: bool = False,
) -> Any:
    """Every refusal that needs no heap read, as ``(sizes, ref_index, cohort)``."""
    return validate_block_dumps(dump_paths, reference_path, key_sizes, _LABELS, mixed_ok)


def _checked_allocator(allocator: str) -> str:
    name = str(allocator or "auto").strip().lower()
    if name not in WINHEAP_ALLOCATORS:
        raise CapabilityError(
            f"the Windows heap method reads Windows segment / NT heaps; allocator "
            f"must be one of {', '.join(WINHEAP_ALLOCATORS)}, got {allocator!r}",
            category=ErrorCategory.INVALID_INPUT, code=WRONG_ALLOCATOR_CODE)
    return name


def _refuse_non_windows(consensus: Any) -> None:
    """Refuse when any dump's heap is not a Windows segment / NT heap."""
    bad = [(path, scan.allocator)
           for path, scan in zip(consensus.dump_paths, consensus.per_dump_scans,
                                 strict=True)
           if not scan.windows_heap]
    if bad:
        named = ", ".join(f"{Path(p).name} ({a})" for p, a in bad)
        raise CapabilityError(
            f"the Windows heap method reduces Windows segment / NT heaps only, but "
            f"no Windows heap was parsed in {named}; use the positional pipeline "
            "for these dumps",
            category=ErrorCategory.PRECONDITION, code=WRONG_ALLOCATOR_CODE,
            details={"dumps": [p for p, _ in bad],
                     "detected": [a for _, a in bad]})


def _empty_reason(total_blocks: int, kept: int, skipped: Counter,
                  opaque_bytes: int) -> str:
    if not total_blocks:
        tail = (f"; {opaque_bytes} heap bytes could not be decoded" if opaque_bytes
                else "")
        return "no allocated heap block was parsed in the reference" + tail
    if kept and sum(skipped.values()) >= kept:
        return (f"all {kept} kept block(s) failed the offset translation "
                f"({dict(skipped)})")
    return (f"none of the reference's {total_blocks} block(s) can hold a per-run "
            "value: every one is invariant across the dumps, shares its content "
            "with another dump, or was not judged")


def _diagnostics(
    *, funnel: Dict[str, Dict[str, int]], total_blocks: int, num_regions: int,
    skipped: Counter, not_judged: Dict[str, Any], scan: Any,
) -> List[Dict[str, Any]]:
    from memdiver.engine.heap_block_verdicts import KEEP_VERDICTS

    out: List[Diagnostic] = []
    opaque = scan.opaque_summary()
    if opaque["areas"]:
        out.append(Diagnostic(
            code=OPAQUE_CODE,
            message=(f"{opaque['areas']} heap area(s) ({opaque['bytes']} bytes) of the "
                     "reference could not be decoded into blocks and were not "
                     "judged: neither kept nor ruled out"),
            severity=Severity.WARNING, details=opaque))
    if scan.uncaptured_blocks:
        out.append(Diagnostic(
            code=UNCAPTURED_CODE,
            message=(f"{scan.uncaptured_blocks} allocated block(s) of the reference "
                     "have bytes that were not captured and were left out"),
            severity=Severity.INFO, details={"blocks": scan.uncaptured_blocks}))
    if scan.truncated:
        out.append(Diagnostic(
            code=TRUNCATED_SCAN_CODE,
            message="the reference's heap walk stopped at its block limit; "
                    "blocks past it were not judged",
            severity=Severity.WARNING, details={"diagnostics": scan.diagnostics}))
    if sum(skipped.values()):
        out.append(Diagnostic(
            code=CANDIDATES_SKIPPED_CODE,
            message=(f"{sum(skipped.values())} kept block(s) were left out because "
                     "their offset in the reference's flat view could not be "
                     "verified"),
            severity=Severity.WARNING, details=dict(skipped)))
    if not_judged["chunks"]:
        out.append(Diagnostic(
            code=NOT_JUDGED_CODE,
            message=(f"{not_judged['chunks']} block(s) ({not_judged['bytes']} bytes) "
                     f"in {len(not_judged['signatures'])} signature(s) absent from "
                     "at least one other dump were never compared: neither kept "
                     "nor ruled out"),
            severity=Severity.INFO, details=dict(not_judged)))
    if not num_regions:
        kept = sum(funnel[v]["chunks"] for v in KEEP_VERDICTS)
        out.append(Diagnostic(
            code=CANDIDATES_EMPTY_CODE,
            message="No candidate regions: " + _empty_reason(
                total_blocks, kept, skipped, opaque["bytes"]) + ".",
            severity=Severity.INFO, details={"funnel": funnel}))
    return [d.to_dict() for d in out]


def _probe_dump(path: str) -> Dict[str, Any]:
    """What :func:`suggest_pipeline_method` learns about one dump (no bytes kept)."""
    from memdiver.core.dump_source import open_dump
    from memdiver.engine.winheap_block_consensus import extract_blocks
    from memdiver.heap.platform import platform_of

    row: Dict[str, Any] = {"path": path, "format": None, "os": None,
                           "allocator": None, "heap_kinds": [], "blocks": 0}
    try:
        with open_dump(Path(path)) as source:
            row["format"] = getattr(source, "format_name", "") or None
            if row["format"] != "msl":
                return row
            row["os"] = platform_of(source).os
            _blocks, scan = extract_blocks(source)
    except Exception as exc:  # noqa: BLE001 -- a probe must never break a run
        row["error"] = f"{type(exc).__name__}: {exc}"
        return row
    row.update(allocator=scan.allocator, heap_kinds=scan.heap_kinds, blocks=scan.blocks)
    return row


def suggest_pipeline_method(dump_paths: Sequence[str]) -> Dict[str, Any]:
    """Suggest the pipeline method for these dumps: what ``method="auto"`` picks.

    ``windows_heap`` when there are at least two dumps and every one is a
    native ``.msl`` of a Windows process whose segment / NT heap the parsers
    read with at least one allocated block; ``go_heap`` for a Go cohort whose
    reference has a validated Go heap and readable runtime metadata;
    otherwise ``positional``, with the reason. Read-only and informational:
    a run left on ``auto`` makes the same choice itself
    (:func:`memdiver.app.pipeline_method.detect_pipeline_method`). Encrypted
    dumps are probed without key material and so never suggest a heap method.
    """
    from memdiver.app.pipeline_method import detect_pipeline_method

    return detect_pipeline_method(dump_paths)


def search_reduce_windows_heap(
    *,
    dump_paths: Sequence[str],
    reference_path: str,
    output_dir: str,
    key_sizes: Sequence[int] = (32,),
    key_file: Optional[str] = None,
    passphrase: Optional[str] = None,
    kem_key_file: Optional[str] = None,
    allocator: str = "auto",
    mixed_ok: bool = False,
    on_source: Optional[Callable[[Any], None]] = None,
    on_progress: Optional[Callable[..., None]] = None,
    is_cancelled: Optional[Callable[[], bool]] = None,
    force_memory: Optional[bool] = None,
) -> Dict[str, Any]:
    """Reduce N Windows process dumps to ``brute-force`` candidates of one reference.

    Same parameters, hooks and return shape as
    :func:`memdiver.app.tools_pipeline_android.search_reduce_android`; the
    summary adds ``opaque`` (the reference's undecoded heap areas, by reason)
    and ``region_scope`` is the reference's heap-scan record. ``allocator`` is
    the parser hint (``auto``, ``segment_heap``, ``nt_heap``).

    :raises CapabilityError: on every refusal named in the module docstring;
        :class:`~memdiver.core.service_errors.EncryptedDumpLockedError` for a
        locked dump.
    """
    from memdiver.core.dump_source import open_dump
    from memdiver.core.memory_budget import check_budget
    from memdiver.engine.heap_block_verdicts import VERDICT_MISSING, verdict_funnel
    from memdiver.engine.winheap_block_consensus import (
        ALIGNMENT_WINHEAP_BLOCK,
        WINHEAP_CONSENSUS_VERSION,
        build_winheap_consensus,
        winheap_consensus_estimate,
    )
    from memdiver.engine.winheap_candidates import (
        WINHEAP_CANDIDATES_VERSION,
        classify_winheap_blocks,
    )

    paths = [str(p) for p in dump_paths]
    sizes, ref_index, cohort = validate_windows_heap_dumps(
        paths, reference_path, key_sizes, mixed_ok)
    hint = _checked_allocator(allocator)
    km = key_material_kwargs(key_file, passphrase, kem_key_file)
    key_material = km if has_key_material(km) else None

    def _check_cancelled() -> None:
        _experiment_check_cancelled(is_cancelled, on_progress)

    def _progress(sub_stage: str, pct: float, msg: str) -> None:
        _emit(on_progress, "progress", stage=f"search_reduce:{sub_stage}",
              pct=pct, msg=msg)

    def _on_dump_scanned(done: int, total: int, blocks: Sequence[Any]) -> None:
        _check_cancelled()
        if done == 1 and force_memory is not None:
            check_budget(winheap_consensus_estimate(blocks, total), force=force_memory,
                         suggestions=_BUDGET_SUGGESTIONS)
        _progress("block_consensus", 0.8 * done / total,
                  f"parsed Windows heap blocks of dump {done}/{total}")

    _emit(on_progress, "stage_start", stage="search_reduce", pct=0.0,
          msg=f"Windows heap block consensus over {len(paths)} dumps")
    _check_cancelled()

    wc = build_winheap_consensus(
        paths, key_material=key_material, content_alignment=True, allocator=hint,
        on_dump_scanned=_on_dump_scanned)
    _refuse_non_windows(wc)
    _check_cancelled()
    _progress("classify", 0.85, "classifying the reference's heap blocks")
    verdicts = classify_winheap_blocks(wc, ref_index)
    funnel = verdict_funnel(verdicts)
    kept = sorted((v for v in verdicts if v.kept), key=lambda v: v.va)

    _check_cancelled()
    _progress("regions", 0.9, f"verifying {len(kept)} kept block(s)")
    with open_dump(Path(reference_path), **km) as source:
        if on_source is not None:
            on_source(source)
        refuse_truncated(source, reference_path, _LABELS)
        regions, skipped = translate_regions(source, kept)
        dump_len = source.size_for("vas")

    missing = [v for v in verdicts if v.verdict == VERDICT_MISSING]
    not_judged = {
        "chunks": len(missing),
        "bytes": sum(v.length for v in missing),
        "signatures": sorted({v.chunk.sig for v in missing}),
    }
    ref_scan = wc.per_dump_scans[ref_index]
    totals = {
        "regions": len(regions),
        "bytes": sum(r["length"] for r in regions),
        "key_sizes": list(sizes),
        "stride": ESTIMATE_STRIDE,
        "windows": count_windows(regions, sizes, dump_len),
    }
    diagnostics = _diagnostics(
        funnel=funnel, total_blocks=len(verdicts), num_regions=len(regions),
        skipped=skipped, not_judged=not_judged, scan=ref_scan)
    consensus = {
        "method": ALIGNMENT_WINHEAP_BLOCK,
        "version": WINHEAP_CONSENSUS_VERSION,
        "aligned_rows": len(wc.signatures),
        "ambiguous_signatures": len(wc.ambiguous),
        "missing_signatures": len(wc.missing),
        "empty_signatures": len(wc.empty),
    }
    summary = {
        "source": WINHEAP_SOURCE,
        "method": WINDOWS_HEAP_METHOD,
        "version": WINHEAP_CANDIDATES_VERSION,
        "consensus": consensus,
        "N": len(paths),
        "dumps": list(wc.dump_paths),
        "reference_dump": paths[ref_index],
        "reference_index": ref_index,
        "cohort": cohort,
        "region_scope": ref_scan.to_dict(),
        "opaque": ref_scan.opaque_summary(),
        "funnel": funnel,
        "not_judged": not_judged,
        "skipped": {reason: skipped.get(reason, 0) for reason in SKIP_REASONS},
        "totals": totals,
        "diagnostics": diagnostics,
    }

    out = _ensure_dir(Path(output_dir))
    candidates_path = out / CANDIDATES_FILENAME
    _dump_json({**summary, "regions": regions}, candidates_path)
    logger.info("search-reduce[winheap]: %d region(s), %d bytes, %d window(s) -> %s",
                totals["regions"], totals["bytes"], totals["windows"], candidates_path)
    _emit(on_progress, "stage_end", stage="search_reduce", pct=1.0,
          msg=f"{len(regions)} regions",
          extra=stage_end_extra(summary, "method", "opaque"))
    return {
        **summary,
        "candidates_path": str(candidates_path),
        "num_regions": len(regions),
    }

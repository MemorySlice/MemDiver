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

from collections import Counter
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence

from memdiver.core.service_errors import CapabilityError, ErrorCategory
from memdiver.core.service_result import Diagnostic, Severity

from .heap_block_reduce import (
    SKIP_REASONS,
    ReduceStage,
    consensus_record,
    not_judged_record,
    reference_regions,
    totals_record,
    validate_block_dumps,
    verified_block_regions,
    write_candidates,
)
from .heap_methods import heap_method_spec
from .key_material import has_key_material, key_material_kwargs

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

#: This method's registry entry (``app.heap_methods``): labels, codes, choices.
_SPEC = heap_method_spec(WINDOWS_HEAP_METHOD)

#: The default pipeline method: a positional (Welford) consensus.
POSITIONAL_METHOD = "positional"

#: ``source`` stamped into the artifact (cf. ``search-reduce:scudo``).
WINHEAP_SOURCE = _SPEC.source

#: Parser hints this method accepts; ``auto`` detects, the others force a parser
#: (each composes the other kind's blocks, so both kinds are judged either way).
WINHEAP_ALLOCATORS = _SPEC.allocators

_LABELS = _SPEC.labels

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
WRONG_ALLOCATOR_CODE = _SPEC.wrong_allocator_code
PLUGIN_UNSUPPORTED_CODE = _SPEC.plugin_code
UNSUPPORTED_OPTION_CODE = _SPEC.option_code

#: The web UI repeats this sentence from its locale file.
PLUGIN_UNSUPPORTED_MESSAGE = _SPEC.plugin_message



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


def suggest_pipeline_method(
    dump_paths: Sequence[str],
    *,
    key_file: Optional[str] = None,
    passphrase: Optional[str] = None,
    kem_key_file: Optional[str] = None,
) -> Dict[str, Any]:
    """Suggest the pipeline method for these dumps: what ``method="auto"`` picks.

    ``windows_heap`` when there are at least two dumps and every one is a
    native ``.msl`` of a Windows process whose segment / NT heap the parsers
    read with at least one allocated block; ``go_heap`` for a Go cohort whose
    reference has a validated Go heap and readable runtime metadata;
    ``scudo`` for a readable cohort that names an ``[anon:scudo:primary]``
    mapping in every dump and whose reference heap is detected as Scudo;
    otherwise ``positional``, with the reason. Read-only and informational:
    a run left on ``auto`` makes the same choice itself
    (:func:`memdiver.app.pipeline_method.detect_pipeline_method`).

    ``key_file`` / ``passphrase`` / ``kem_key_file`` decrypt an encrypted
    ``.msl`` cohort, admitted like ``pipeline_run``'s
    (:func:`memdiver.app.pipeline.run_setup.checked_key_inputs`: a key file that
    is not a file is refused, ``pipeline.key_file_not_found``), so the hint names
    the method the keyed run picks. Without them an encrypted cohort suggests
    ``positional`` (``method.encrypted``). A keyed probe is never memoized and no
    key byte or passphrase appears in the result.
    """
    from memdiver.app.pipeline.run_setup import checked_key_inputs
    from memdiver.app.pipeline_method import detect_pipeline_method

    admitted = checked_key_inputs({"key_file": key_file, "passphrase": passphrase,
                                   "kem_key_file": kem_key_file})
    key_material = key_material_kwargs(**admitted) if admitted else None
    return detect_pipeline_method(dump_paths, key_material=key_material)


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
    method_record: Optional[Mapping[str, Any]] = None,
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
    stage = ReduceStage(on_progress, is_cancelled)

    stage.start(f"Windows heap block consensus over {len(paths)} dumps")
    wc = build_winheap_consensus(
        paths, key_material=key_material, content_alignment=True, allocator=hint,
        on_dump_scanned=stage.dump_scanned_hook(
            estimate=winheap_consensus_estimate, force_memory=force_memory,
            sub_stage="block_consensus", share=0.8,
            message="parsed Windows heap blocks of dump {done}/{total}"))
    _refuse_non_windows(wc)
    stage.check_cancelled()
    stage.progress("classify", 0.85, "classifying the reference's heap blocks")
    verdicts = classify_winheap_blocks(wc, ref_index)
    funnel = verdict_funnel(verdicts)
    kept = sorted((v for v in verdicts if v.kept), key=lambda v: v.va)

    stage.check_cancelled()
    stage.progress("regions", 0.9, f"verifying {len(kept)} kept block(s)")
    regions, skipped, dump_len = reference_regions(
        reference_path, km, on_source,
        verified_block_regions(kept, reference_path, _LABELS))

    not_judged = not_judged_record(verdicts, VERDICT_MISSING)
    ref_scan = wc.per_dump_scans[ref_index]
    totals = totals_record(regions, sizes, dump_len)
    diagnostics = _diagnostics(
        funnel=funnel, total_blocks=len(verdicts), num_regions=len(regions),
        skipped=skipped, not_judged=not_judged, scan=ref_scan)
    summary = {
        "source": WINHEAP_SOURCE,
        "method": WINDOWS_HEAP_METHOD,
        "version": WINHEAP_CANDIDATES_VERSION,
        "consensus": consensus_record(wc, ALIGNMENT_WINHEAP_BLOCK,
                                      WINHEAP_CONSENSUS_VERSION),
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
    return write_candidates(
        summary, regions, output_dir=output_dir, method=_SPEC.name,
        method_record=method_record, stage=stage, log_tag="winheap",
        extra_keys=("method", "opaque"))

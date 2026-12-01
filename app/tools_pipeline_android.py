"""``search-reduce`` Scudo mode -- reduce Android Scudo heap dumps.

``search-reduce`` normally turns a POSITIONAL consensus (a finalized Welford
``--state``) into ``candidates.json``, the region list ``brute-force`` walks.
Across Android cold boots a positional consensus does not line up -- Scudo
re-places every heap chunk each run (see
:mod:`memdiver.engine.scudo_candidates`) -- so this producer backs
``search-reduce`` for a Scudo session instead: it builds the chunk-signature
consensus (:func:`~memdiver.engine.scudo_chunk_consensus.build_chunk_consensus`,
content alignment on), gives every chunk of ONE reference dump a verdict
(:func:`~memdiver.engine.scudo_candidates.classify_chunks`) and writes the kept
chunks as ``candidates.json`` in the reference's flat ``"vas"`` view: the
coordinates ``brute-force --dump <reference>`` slices its windows from.

By default a kept chunk is not written whole: window refinement
(:mod:`memdiver.engine.chunk_window_refine`) cuts it down to the runs of
windows whose 8-byte words occur in no other dump and whose entropy reaches the
key-material gate, for the run's key sizes and at every offset (no 8-byte
grid). On real Android heaps that turns ~19 M windows into ~70-100 k; the
false-negative rates it adds are in that module's docstring. The CLI can turn
it (``--no-window-refine``) or only its entropy gate (``--no-entropy-filter``)
off, and so can the MCP tool ``search_reduce_scudo`` (``window_refine`` /
``entropy_filter``). The pipeline run (web, CLI ``pipeline run``, MCP
``pipeline_run``) always refines, with its brute-force key sizes: a heap method
takes no reduce options there.

The ``search-reduce`` command reaches it through the kind of its ``--state``
session and the web pipeline through a run's ``scudo`` params; it is registered
as ``pipeline.search_reduce_android`` in :mod:`memdiver.app.capabilities`.

The chain it completes::

    memslicer <package> -U ...                                   # N cold-boot runs
    memdiver consensus-begin --state s.json --allocator scudo
    memdiver consensus-add --state s.json runs/r1.msl            # once per run
    memdiver search-reduce --state s.json --reference-dump runs/r1.msl -o c1.json
    memdiver brute-force --candidates c1.json --dump runs/r1.msl --pcap r1.pcap \\
        --key-sizes 48 --stride 1 -o hits1.json

Every emitted region is checked against the bytes the consensus judged, so an
offset can never silently name other bytes: the chunk's VA is translated with
:meth:`~memdiver.core.dump_source.MslDumpSource.va_to_vas_offset`, the chunk
must lie in the stream in one piece, and the bytes read back at that offset
must be the chunk's own. A reference whose container is truncated is refused
outright: ``brute-force`` reads the reference through ``read_all()``, which
concatenates only the bytes each captured run really holds, so behind a short
run its offsets and ``va_to_vas_offset``'s nominal ones part ways.

Inputs are refused, not guessed around, when the answer would otherwise be
silently wrong: a dump given twice (it would see its own per-run secret "in
another run" and drop it), a reference that is not one of the dumps, fewer than
two dumps, a non-``.msl`` input, a locked encrypted dump, mixed cohorts.
"""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from memdiver.core.service_errors import (
    CapabilityError,
    ErrorCategory,
)
from memdiver.core.service_result import Diagnostic, Severity

from .heap_block_reduce import (
    CANDIDATES_FILENAME,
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
    "CANDIDATES_FILENAME",
    "CANDIDATES_EMPTY_CODE",
    "CANDIDATES_SKIPPED_CODE",
    "DUMP_NOT_FOUND_CODE",
    "DUPLICATE_DUMPS_CODE",
    "INVALID_KEY_SIZES_CODE",
    "NOT_JUDGED_CODE",
    "NOT_MSL_CODE",
    "PLUGIN_UNSUPPORTED_CODE",
    "PLUGIN_UNSUPPORTED_MESSAGE",
    "REFERENCE_NOT_IN_DUMPS_CODE",
    "REFERENCE_TRUNCATED_CODE",
    "REFINE_EMPTY_CODE",
    "SCOPE_FALLBACK_CODE",
    "SCUDO_SOURCE",
    "TOO_FEW_DUMPS_CODE",
    "UNSUPPORTED_OPTION_CODE",
    "WRONG_ALLOCATOR_CODE",
    "validate_scudo_dumps",
]

#: This method's registry entry (``app.heap_methods``): labels, codes, choices.
_SPEC = heap_method_spec("scudo")

#: ``source`` stamped into the artifact, so a reader can tell a Scudo-mode
#: ``search-reduce`` output from a positional (Welford) ``search-reduce`` one.
SCUDO_SOURCE = _SPEC.source

# Refusals (CapabilityError.code) and diagnostics (Diagnostic.code). Stable
# strings in the ``scudo.`` namespace.
TOO_FEW_DUMPS_CODE = "scudo.too_few_dumps"
DUMP_NOT_FOUND_CODE = "scudo.dump_not_found"
DUPLICATE_DUMPS_CODE = "scudo.duplicate_dumps"
NOT_MSL_CODE = "scudo.not_msl"
REFERENCE_NOT_IN_DUMPS_CODE = "scudo.reference_not_in_dumps"
REFERENCE_TRUNCATED_CODE = "scudo.reference_truncated"
INVALID_KEY_SIZES_CODE = "scudo.invalid_key_sizes"
CANDIDATES_EMPTY_CODE = "scudo.candidates_empty"
CANDIDATES_SKIPPED_CODE = "scudo.candidates_skipped"
NOT_JUDGED_CODE = "scudo.not_judged"
SCOPE_FALLBACK_CODE = "scudo.scope_fallback"
#: Chunks were kept, but window refinement left no window of any of them.
REFINE_EMPTY_CODE = "scudo.refine_empty"
#: The reference is not a Scudo heap (``--allocator`` named a non-Scudo
#: allocator, or ``auto`` detected one): a Scudo session reduces Scudo heaps only.
WRONG_ALLOCATOR_CODE = _SPEC.wrong_allocator_code
PLUGIN_UNSUPPORTED_CODE = _SPEC.plugin_code
UNSUPPORTED_OPTION_CODE = _SPEC.option_code

#: The web UI repeats this sentence from its locale file, because its form has
#: to say so before any request.
PLUGIN_UNSUPPORTED_MESSAGE = _SPEC.plugin_message

#: The allocator is fixed when a session begins, so both ways out start a new one.
_NEW_SESSION_HINT = (
    "begin a session with consensus-begin --size for the generic (Welford) "
    "pipeline, or with consensus-begin --allocator scudo to force the Scudo path"
)


#: The method's name in refusals; the shared helpers namespace its codes.
_LABELS = _SPEC.labels


# --------------------------------------------------------------------------
# Input validation
# --------------------------------------------------------------------------


def _validate_scudo_dumps(
    dump_paths: Sequence[str],
    reference_path: str,
    key_sizes: Sequence[int],
    mixed_ok: bool = False,
) -> Tuple[Tuple[int, ...], int, Optional[str]]:
    """Every refusal that needs no heap read, as ``(sizes, ref_index, cohort)``.

    Shared by the producer and the web router: the web answers a bad request
    before it starts a worker, and both give the same refusal codes.

    :raises CapabilityError: on the refusals named in the module docstring.
    """
    return validate_block_dumps(dump_paths, reference_path, key_sizes, _LABELS, mixed_ok)


#: The public name of the no-heap-read checks (the library ``pipeline_run``
#: dispatches to it, like ``validate_windows_heap_dumps`` / ``validate_go_heap_dumps``).
validate_scudo_dumps = _validate_scudo_dumps


def _require_scudo(reference_path: str, allocator: str,
                   km: Dict[str, Any]) -> None:
    """Refuse unless the reference dump is a Scudo heap.

    A Scudo session only knows how to pair Scudo primary
    chunks across cold boots, so it is Scudo-only in this release.
    ``allocator="scudo"`` forces that path without probing; ``"auto"`` detects
    the allocator from the (decrypted) reference and requires Scudo; any other
    allocator -- or ``"off"`` -- is refused with a pointer to the two kinds of
    session. The name is validated
    the way :func:`memdiver.app.tools_heap._checked_allocator` validates it, so
    a typo is an ``INVALID_INPUT`` refusal rather than a traceback.
    """
    from memdiver.core.dump_source import open_dump
    from memdiver.heap.analyze import parse_allocator_hint
    from memdiver.heap.detect import detect_allocator
    from memdiver.heap.model import AllocatorKind

    name = str(allocator or "auto").strip().lower()

    if name not in ("auto", "scudo"):
        # A concrete non-Scudo allocator, "off", or a bad name. Surface an
        # unknown name as INVALID_INPUT (mirroring _checked_allocator); then
        # refuse the mode -- a Scudo session reduces Scudo heaps only.
        if name != "off":
            try:
                parse_allocator_hint(name)
            except ValueError as exc:
                raise CapabilityError(
                    str(exc), category=ErrorCategory.INVALID_INPUT,
                    code=WRONG_ALLOCATOR_CODE) from exc
        raise CapabilityError(
            f"a Scudo session reduces Android Scudo heaps only, but its "
            f"allocator is {name}; {_NEW_SESSION_HINT}",
            category=ErrorCategory.PRECONDITION, code=WRONG_ALLOCATOR_CODE)

    if name == "scudo":
        return  # forced: skip detection

    # name == "auto": detect from the decrypted reference dump.
    with open_dump(Path(reference_path), **km) as source:
        detected = detect_allocator(source).best
    if detected is AllocatorKind.SCUDO:
        return
    raise CapabilityError(
        f"the reference dump's heap was detected as {detected.value}, not "
        f"Scudo; a Scudo session reduces Android Scudo heaps only -- {_NEW_SESSION_HINT}",
        category=ErrorCategory.PRECONDITION, code=WRONG_ALLOCATOR_CODE,
        details={"detected": detected.value})


# --------------------------------------------------------------------------
# Regions and the report around them
# --------------------------------------------------------------------------


def _empty_reason(funnel: Dict[str, Dict[str, int]], total_chunks: int,
                  skipped: Counter) -> str:
    """Describe the first condition that explains an empty candidate list."""
    from memdiver.engine.scudo_candidates import KEEP_VERDICTS

    kept = sum(funnel[v]["chunks"] for v in KEEP_VERDICTS)
    if not total_chunks:
        return ("no Scudo primary chunk was found in the reference -- is it an "
                "Android dump, and does its VAS map name [anon:scudo:primary]?")
    if kept and sum(skipped.values()) >= kept:
        return (f"all {kept} kept chunk(s) failed the offset translation "
                f"({dict(skipped)})")
    return (f"none of the reference's {total_chunks} chunk(s) can hold a per-run "
            "value: every one is invariant across the dumps, shares its content "
            "with another dump, or was not judged")


def _diagnostics(
    *, funnel: Dict[str, Dict[str, int]], total_chunks: int, num_regions: int,
    skipped: Counter, not_judged: Dict[str, Any], fallback_dumps: List[str],
    refinement: Optional[Dict[str, Any]] = None,
) -> List[Dict[str, Any]]:
    out: List[Diagnostic] = []
    if fallback_dumps:
        out.append(Diagnostic(
            code=SCOPE_FALLBACK_CODE,
            message=(f"{len(fallback_dumps)} dump(s) carry no VAS map naming "
                     "[anon:scudo:primary], so their chunk scan covered every "
                     "read/write region: header-shaped words outside the Scudo "
                     "heap may have been taken for chunks"),
            severity=Severity.WARNING, details={"dumps": list(fallback_dumps)}))
    if sum(skipped.values()):
        out.append(Diagnostic(
            code=CANDIDATES_SKIPPED_CODE,
            message=(f"{sum(skipped.values())} kept chunk(s) were left out because "
                     "their offset in the reference's flat view could not be "
                     "verified"),
            severity=Severity.WARNING, details=dict(skipped)))
    if not_judged["chunks"]:
        out.append(Diagnostic(
            code=NOT_JUDGED_CODE,
            message=(f"{not_judged['chunks']} chunk(s) ({not_judged['bytes']} bytes) "
                     f"in {len(not_judged['signatures'])} signature(s) absent from "
                     "at least one other dump were never compared: neither kept "
                     "nor ruled out"),
            severity=Severity.INFO, details=dict(not_judged)))
    refined_away = bool(
        refinement and refinement.get("enabled") and not num_regions
        and refinement["chunks"]["in"] and not refinement["runs"])
    if refined_away:
        assert refinement is not None
        gate = ("word novelty and the entropy gate"
                if refinement["entropy"]["enabled"] else "word novelty")
        out.append(Diagnostic(
            code=REFINE_EMPTY_CODE,
            message=(f"No candidate regions: {refinement['chunks']['in']} chunk(s) "
                     f"were kept, but no window of them passed {gate} -- every "
                     "window holds a word another dump holds too, or is not "
                     "random enough for key material. Reduce again with window "
                     "refinement or its entropy gate off (CLI: --no-window-refine "
                     "/ --no-entropy-filter) to test the kept chunks whole."),
            severity=Severity.INFO,
            details={"funnel": funnel, "refinement": refinement}))
    elif not num_regions:
        out.append(Diagnostic(
            code=CANDIDATES_EMPTY_CODE,
            message="No candidate regions: "
                    + _empty_reason(funnel, total_chunks, skipped) + ".",
            severity=Severity.INFO, details={"funnel": funnel}))
    return [d.to_dict() for d in out]


# --------------------------------------------------------------------------
# The producer
# --------------------------------------------------------------------------


def search_reduce_android(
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
    window_refine: bool = True,
    entropy_filter: bool = True,
    method_record: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    """Reduce N Android Scudo dumps to ``brute-force`` candidates of one reference.

    Backs the ``search-reduce`` command's Scudo mode and a web pipeline Scudo run.

    Builds the chunk-signature consensus over ``dump_paths`` (content alignment
    on), classifies every Scudo primary chunk of ``reference_path`` and writes
    the chunks that can hold a per-run random value to
    ``<output_dir>/candidates.json`` as ``{"regions": [{"offset", "length", ...}]}``
    in the reference's unfiltered flat ``"vas"`` view -- the file
    ``brute-force --candidates ... --dump <reference_path>`` reads unchanged.
    No ``region_filter`` is recorded, so brute-force opens the reference
    unfiltered, which is the view the offsets are in.

    ``window_refine`` (on by default) cuts every kept chunk down to the runs of
    windows that can still hold a per-run value
    (:mod:`memdiver.engine.chunk_window_refine`): every 8-byte word a window
    covers completely occurs in no chunk of any other dump, and -- unless
    ``entropy_filter`` is off -- the window's entropy reaches the key-material
    gate. Windows are judged at every offset; there is no 8-byte grid. The
    ``refinement`` block of the artifact says what ran. ``False`` writes every
    kept chunk whole, as before. The false-negative rates the refinement adds
    (word novelty ~1e-11, the entropy gate 1.42e-4 per 32-byte and 8.7e-6 per
    48-byte uniformly random key) are in that module's docstring.

    ``key_sizes`` sizes the reported window estimate (how many windows
    brute-force will test at stride 1). Without window refinement it never
    filters a region; with it the runs are cut FOR these sizes, so brute-force
    must test the same ones (``refinement.key_sizes``; brute-force refuses
    others with ``scudo.refine_key_sizes``).
    ``key_file`` / ``passphrase`` / ``kem_key_file`` decrypt encrypted dumps,
    the same three parameters ``search_reduce`` takes. ``allocator`` picks the
    heap: ``"scudo"`` forces this path, ``"auto"`` requires allocator detection
    on the reference to find Scudo, and anything else is refused
    (``scudo.wrong_allocator``) -- see :func:`_require_scudo`. ``mixed_ok``
    lifts the ``cohort.mixed`` refusal. ``on_source`` is invoked on the opened
    reference (the CLI reports AEAD tag status through it).

    ``on_progress`` / ``is_cancelled`` are the same optional surface hooks the
    other pipeline producers take: the ``search_reduce`` stage stream, with
    sub-stages ``chunk_consensus`` / ``classify`` / ``refine`` (when window
    refinement runs) / ``regions``, and cooperative cancellation. Unset, the
    artifact and the return value do not change.

    ``force_memory`` gates the build on the memory budget: ``None`` (the CLI)
    applies no gate, ``False`` refuses an over-budget build with
    ``memory_budget_exceeded``, ``True`` proceeds with a warning.

    ``method_record`` is the run's ``method_effective`` / ``method_source`` /
    ``method_reason``, written at the top level of ``candidates.json``. A
    caller that resolved ``auto`` to this method passes its record; unset, the
    file records ``scudo`` as explicitly requested. Never on a tool surface.

    Returns the run summary (no region list -- that is the artifact):
    ``candidates_path``, ``num_regions``, ``totals``, ``funnel``,
    ``refinement``, ``not_judged``, ``skipped``, ``diagnostics``, ``consensus``,
    ``region_scope``, ``reference_dump``, ``reference_index``, ``cohort`` and
    the method record (``method_effective`` / ``method_source`` /
    ``method_reason``).

    :raises CapabilityError: on every refusal named in the module docstring;
        :class:`~memdiver.core.service_errors.EncryptedDumpLockedError` for a
        locked dump.
    """
    from memdiver.engine.scudo_candidates import (
        SCUDO_CANDIDATES_VERSION,
        VERDICT_MISSING,
        classify_chunks,
        verdict_funnel,
    )
    from memdiver.engine.scudo_chunk_consensus import (
        ALIGNMENT_SCUDO_CHUNK,
        CHUNK_CONSENSUS_VERSION,
        SCOPE_ALL_RW,
        build_chunk_consensus,
        chunk_consensus_estimate,
    )

    paths = [str(p) for p in dump_paths]
    sizes, ref_index, cohort = _validate_scudo_dumps(
        paths, reference_path, key_sizes, mixed_ok)
    km = key_material_kwargs(key_file, passphrase, kem_key_file)
    key_material = km if has_key_material(km) else None
    stage = ReduceStage(on_progress, is_cancelled)

    stage.start(f"Scudo chunk consensus over {len(paths)} dumps")
    _require_scudo(reference_path, allocator, km)

    scc = build_chunk_consensus(
        paths, key_material=key_material, content_alignment=True,
        on_dump_scanned=stage.dump_scanned_hook(
            estimate=chunk_consensus_estimate, force_memory=force_memory,
            sub_stage="chunk_consensus", share=0.8,
            message="scanned Scudo chunks of dump {done}/{total}"))
    stage.check_cancelled()
    stage.progress("classify", 0.85, "classifying the reference's chunks")
    verdicts = classify_chunks(scc, ref_index)
    funnel = verdict_funnel(verdicts)
    kept = sorted((v for v in verdicts if v.kept), key=lambda v: v.va)

    runs: Optional[List[List[Any]]] = None
    refinement: Dict[str, Any] = {"enabled": False}
    if window_refine:
        from memdiver.engine.chunk_window_refine import refine_chunks

        stage.check_cancelled()
        stage.progress("refine", 0.87,
                       f"refining {len(kept)} kept chunk(s) to key windows")
        runs, refine_report = refine_chunks(
            scc, ref_index, [v.chunk for v in kept], sizes,
            entropy=bool(entropy_filter))
        refinement = refine_report.to_dict()

    stage.check_cancelled()
    stage.progress("regions", 0.9, f"verifying {len(kept)} kept chunk(s)")
    regions, skipped, dump_len = reference_regions(
        reference_path, km, on_source,
        verified_block_regions(kept, reference_path, _LABELS, runs))

    not_judged = not_judged_record(verdicts, VERDICT_MISSING)
    scopes = [scope.to_dict() for scope in scc.per_dump_scopes]
    fallback = [path for path, scope in zip(paths, scopes, strict=True)
                if scope["kind"] == SCOPE_ALL_RW]
    totals = totals_record(regions, sizes, dump_len)
    diagnostics = _diagnostics(
        funnel=funnel, total_chunks=len(verdicts), num_regions=len(regions),
        skipped=skipped, not_judged=not_judged, fallback_dumps=fallback,
        refinement=refinement)
    summary = {
        "source": SCUDO_SOURCE,
        "version": SCUDO_CANDIDATES_VERSION,
        "consensus": consensus_record(scc, ALIGNMENT_SCUDO_CHUNK,
                                      CHUNK_CONSENSUS_VERSION),
        "N": len(paths),
        "dumps": list(scc.dump_paths),
        "reference_dump": paths[ref_index],
        "reference_index": ref_index,
        "cohort": cohort,
        "region_scope": scopes[ref_index],
        "funnel": funnel,
        "refinement": refinement,
        "not_judged": not_judged,
        "skipped": {reason: skipped.get(reason, 0) for reason in SKIP_REASONS},
        "totals": totals,
        "diagnostics": diagnostics,
    }
    return write_candidates(
        summary, regions, output_dir=output_dir, method=_SPEC.name,
        method_record=method_record, stage=stage, log_tag="scudo",
        extra_keys=("refinement",))

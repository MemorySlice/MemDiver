"""``export_key_pattern`` (key-anchored pattern export).

Moved verbatim out of :mod:`memdiver.app.tools_pipeline` (move-only split, H12).
Still importable from ``memdiver.app.tools_pipeline``, which re-exports every
name defined here. A test that patches a name THIS module looks up must patch
``memdiver.app.tools_key_pattern``, not the facade.
"""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

from memdiver.core.service_errors import (
    CapabilityError,
    ErrorCategory,
    FileNotFoundServiceError,
)
from memdiver.core.service_result import Diagnostic, Severity
from memdiver.engine.key_location import DEFAULT_KEY_CONTEXT, DEFAULT_MAX_KEY_OFFSETS

from ._pipeline_common import (
    KEY_PATTERN_DEGENERATE_ANCHORS_CODE,
    KEY_PATTERN_MIN_ANCHOR_BITS,
    KEY_PATTERN_MIN_ANCHOR_BYTES,
    KEY_PATTERN_NO_ANCHORS_CODE,
    KEY_PATTERN_STATIC_KEY_CODE,
    KEY_PATTERN_SUBSET_CODE,
    _raise_if_locked,
)
from .tools_export_pattern import (
    _export_payload,
    _resolve_key_material,
    _scan_limit_diagnostic,
)
from .tools_locate_key import _locate_key_payload, _resolve_key_needle


def _key_pattern_anchors(result: Any) -> Dict[str, int]:
    """Pick ONE occurrence per present dump — the one nearest the modal offset.

    A dump may hold several real copies of the secret (key schedule + record
    layer). The window comparison is positional, so the N windows must be
    anchored on CORRESPONDING copies; anchoring dump A on its key-schedule copy
    and dump B on its record-layer copy compares two unrelated structures and
    reports their surroundings as volatile.

    The modal offset is the offset the most dumps agree on (ties broken toward
    the lower offset, so the choice is deterministic), and each dump then
    contributes its own occurrence CLOSEST to it (ties again toward the lower).
    Where every dump has exactly one hit — the real-corpus case — this reduces
    to "first hit", identically to ``KeyLocationResult.anchor_offsets``.
    """
    frequency: Counter = Counter()
    for row in result.present:
        frequency.update(row.offsets)
    modal = min(frequency, key=lambda o: (-frequency[o], o))
    return {
        row.dump_path: min(row.offsets, key=lambda o: (abs(o - modal), o))
        for row in result.present
    }


def export_key_pattern(
    *,
    dump_paths: Sequence[str],
    key_hex: str = "",
    keylog_line: str = "",
    secret: Optional[Dict[str, str]] = None,
    context: int = DEFAULT_KEY_CONTEXT,
    fmt: str = "volatility3",
    name: str = "memdiver_key_pattern",
    min_static_ratio: float = 0.3,
    view: Optional[str] = None,
    output_dir: Optional[str] = None,
    include_window_hex: bool = False,
    max_offsets: int = DEFAULT_MAX_KEY_OFFSETS,
    key_file: Optional[str] = None,
    passphrase: Optional[str] = None,
    kem_key_file: Optional[str] = None,
    key_material: Optional[Dict[str, Any]] = None,
    on_source: Optional[Callable[[Any], None]] = None,
) -> Dict[str, Any]:
    """Export a scanning signature ANCHORED on an already-known secret.

    The single implementation behind the CLI ``export-key-pattern`` command, the
    HTTP ``POST /api/analysis/key-pattern`` route, the MCP
    ``export_key_pattern`` tool and ``memdiver.services.export_key_pattern``.

    ``export_pattern`` guesses WHERE the key is (largest volatile region) and
    then describes it. This producer is handed the key, locates it per dump, and
    describes its NEIGHBOURHOOD — which is the artifact a Volatility/YARA
    consumer actually needs, because the key bytes themselves are what the rule
    must wildcard.

    How the mask set is chosen, because it is the whole trick
    --------------------------------------------------------
    The static mask is computed over EVERY searched dump — the ones that hold
    the key AND the ones that provably do not. That is measured, not stylistic.
    On the reference 8-dump OpenSSL TLS 1.2 run the key survives in 2 dumps; a
    mask over those 2 is 100 % static and the emitted rule embeds the secret
    verbatim with no wildcard at all, matching that one key and nothing else.
    A mask over all 8 wildcards exactly the 48 key bytes (128 of 176 static) and
    generalises. The six wiped dumps ARE the wildcard mechanism.

    An absent dump has no occurrence of its own to anchor on, so it can only
    join by borrowing the shared offset — which exists only when
    ``offsets_agree``. Under drift the absent dumps are EXCLUDED (and
    ``mask_subset`` + ``offset_drift`` say so) rather than masked at an offset
    that means nothing in them.

    Padding is COMMON to every dump in the mask set, never clamped per dump: a
    dump near a view boundary that got less left padding would place the key at
    a different index inside its window, and the positional byte-wise comparison
    would then be comparing the key against its own context.

    Diagnostics, not refusals
    -------------------------
    ``key_fully_static`` (WARNING) fires when the key span carries no wildcard
    at all. Nothing else notices this: ``min_static_ratio`` is a LOWER bound, so
    a 100 %-static window sails through, and all three exporters render only
    ``wildcard_pattern`` — so the rule quietly ships the raw secret. See also
    ``degenerate_anchors``, which fires at the default context on the real
    corpus key (its surroundings are zeros). Both WARN and still return the
    pattern: a weak signature an analyst can see beats a refusal they cannot.

    Returns:
        ``format`` / ``content`` / ``pattern`` (and ``pattern_path`` when
        ``output_dir`` is set) exactly as ``export_pattern`` does, plus
        ``region``, the top-level ``offsets_agree``, the key-span static counts,
        the mask-set census, ``windows``, the nested ``location`` block, and
        ``diagnostics``.

    Raises:
        CapabilityError: PRECONDITION for fewer than 2 dumps or a verdict of
            ``not_searched``, INVALID_INPUT for a negative ``context`` and the
            input-form errors, UNSUPPORTED for an unknown ``fmt``.
        KeyNotFoundError: (404/NOT_FOUND) when the key is provably absent from
            every searched dump. Deliberately NOT ``InsufficientStaticError``,
            which would blame the data for a missing key.
        FileNotFoundServiceError: when any supplied dump does not exist.
    """
    from memdiver.app import export_service
    from memdiver.architect.pattern_generator import PatternGenerator
    from memdiver.engine.key_location import locate_key_across_dumps

    resolved = _resolve_key_needle(key_hex, keylog_line, secret)
    needle_length = len(resolved.needle)

    paths = [Path(p).expanduser() for p in dump_paths]
    if len(paths) < 2:
        # Unlike ``locate_key``, which answers a single-dump question, a STATIC
        # MASK is a comparison: ``StaticChecker.check_regions`` over one region
        # never enters its loop and returns all-True, i.e. a silent
        # ``static_ratio == 1.0`` and a perfect-looking rule from one dump.
        raise CapabilityError(
            f"Need at least 2 dumps to measure a static mask, got {len(paths)}",
            category=ErrorCategory.PRECONDITION,
        )
    missing = [str(p) for p in paths if not p.exists()]
    if missing:
        raise FileNotFoundServiceError(f"File not found: {', '.join(missing)}")
    if fmt.lower() not in export_service.SUPPORTED_FORMATS:
        raise export_service.UnknownFormatError(fmt)
    if context < 0:
        raise CapabilityError(
            f"context must be non-negative, got {context}",
            category=ErrorCategory.INVALID_INPUT,
        )

    def _observe(source: Any) -> None:
        _raise_if_locked(source)
        if on_source is not None:
            on_source(source)

    km = _resolve_key_material(key_material, key_file, passphrase, kem_key_file)
    # The ENGINE function, not ``locate_key``: a producer calling a producer
    # would shape the payload twice and nest a ``diagnostics`` list inside a
    # ``diagnostics`` list. The shared payload helper is reused instead.
    result = locate_key_across_dumps(
        [str(p) for p in paths],
        resolved.needle,
        view=view,
        key_material=km,
        max_offsets=max_offsets,
        on_source=_observe,
    )
    location = _locate_key_payload(
        result,
        needle=resolved.needle,
        secret_type=resolved.secret_type,
        client_random=resolved.client_random,
        input_form=resolved.input_form,
        view=view,
        max_offsets=max_offsets,
    )

    # -- gate on the verdict, with a DISTINCT error for each of the three ---
    if result.verdict == "not_searched":
        # Nothing was read at all. A static-ratio complaint here would blame
        # the data for what is an access problem.
        raise CapabilityError(
            f"None of the {result.dumps_total} dumps could be searched, so the "
            f"key's location is unknown — not absent. Fix the inputs listed in "
            f"details and retry.",
            category=ErrorCategory.PRECONDITION,
            details={"verdict": result.verdict, "dumps": {
                d.dump_path: (d.status + (f": {d.detail}" if d.detail else ""))
                for d in result.dumps}},
        )
    if result.verdict == "absent":
        raise export_service.KeyNotFoundError(
            f"The secret is absent from all {result.dumps_searched} searched "
            f"dumps, so there is no location to anchor a pattern on.",
            verdict=result.verdict,
        )

    # -- anchor + mask set --------------------------------------------------
    anchors = _key_pattern_anchors(result)
    present_rows = list(result.present)
    mask_rows = list(present_rows)
    excluded: List[str] = [
        d.dump_path for d in result.dumps if not d.searched
    ]
    if result.offsets_agree:
        common = int(result.common_offset or 0)
        for row in result.absent:
            anchors[row.dump_path] = common
            mask_rows.append(row)
    else:
        excluded.extend(d.dump_path for d in result.absent)

    # REFERENCE DUMP FIRST: ``StaticChecker.check_regions`` takes ``regions[0]``
    # as its reference, so ``hex_pattern`` (and the YARA key meta) would not
    # hold the key at all if a dump that lacks it led the list.
    reference_row = present_rows[0]
    in_mask = {id(r) for r in mask_rows}
    ordered = [reference_row] + [
        d for d in result.dumps if id(d) in in_mask and d is not reference_row
    ]

    # -- COMMON padding, feasible for every dump in the mask set -----------
    pad_left = min(min(context, anchors[d.dump_path]) for d in ordered)
    pad_right = max(0, min(
        min(context, d.size_for_view - (anchors[d.dump_path] + needle_length))
        for d in ordered))
    window_length = pad_left + needle_length + pad_right

    windows = [(d.dump_path, anchors[d.dump_path] - pad_left) for d in ordered]
    export = export_service.located_export_pattern(
        windows,
        window_length,
        key_offset=pad_left,
        key_length=needle_length,
        fmt=fmt,
        name=name,
        min_static_ratio=min_static_ratio,
        key_material=km,
        view=view,
        return_regions=include_window_hex,
    )

    static_mask = export["static_mask"]
    key_static_count = sum(
        1 for flag in static_mask[pad_left:pad_left + needle_length] if flag)
    key_wildcard_count = needle_length - key_static_count

    payload = _export_payload(export, name=name, output_dir=output_dir)
    region = dict(payload["region"])
    region.update({
        "key_offset_in_pattern": pad_left,
        "context_requested": int(context),
        "context_before": pad_left,
        "context_after": pad_right,
    })
    payload["region"] = region
    # HOISTED to the top level because it decides whether ``region.offset`` is
    # usable at all: under drift that offset is the REFERENCE dump's window
    # start and generalises to nothing. ``ArchitectPlaceholder.tsx``'s
    # ``runAutoExport`` already reads ``region.offset`` straight into a hex-view
    # highlight, so a consumer must be able to see the caveat without walking
    # into ``location``.
    payload["offsets_agree"] = result.offsets_agree
    payload["key_static_count"] = key_static_count
    payload["key_wildcard_count"] = key_wildcard_count
    payload["mask_regions"] = len(ordered)
    payload["mask_dumps_present"] = len(present_rows)
    payload["mask_dumps_absent"] = len(ordered) - len(present_rows)
    payload["excluded_dumps"] = excluded

    regions = export.get("regions") or []
    window_rows: List[Dict[str, Any]] = []
    for index, row in enumerate(ordered):
        entry: Dict[str, Any] = {
            "dump_path": row.dump_path,
            "name": row.name,
            "window_start": anchors[row.dump_path] - pad_left,
            "key_start": anchors[row.dump_path],
            "present": row.present is True,
            "reference": row is reference_row,
        }
        if include_window_hex and index < len(regions):
            entry["hex"] = bytes(regions[index]).hex()
        window_rows.append(entry)
    payload["windows"] = window_rows
    payload["location"] = location

    diagnostics: List[Diagnostic] = []
    # FIRST in the list on purpose: every other diagnostic below is a QUALITY
    # judgement on a rule that at least works, while this one says the rule
    # cannot fire at all. A reader who acts on only the first entry should act
    # on that one.
    over_limit = _scan_limit_diagnostic(payload.get("pattern") or {},
                                        context=context)
    if over_limit is not None:
        diagnostics.append(over_limit)
    if key_wildcard_count == 0:
        diagnostics.append(Diagnostic(
            code=KEY_PATTERN_STATIC_KEY_CODE,
            message=(
                f"All {needle_length} key bytes came out STATIC, so the "
                f"exported rule contains the secret verbatim and will match "
                f"this one key and nothing else. Every dump in the mask set "
                f"holds the same bytes at the anchor, so there was nothing to "
                f"wildcard. Add dumps in which the key is ABSENT (a later "
                f"lifecycle phase, or a run of the same binary without this "
                f"session) — those are what turn the key span into '??'."
            ),
            severity=Severity.WARNING,
            details={
                "key_static_count": key_static_count,
                "mask_regions": len(ordered),
                "mask_dumps_absent": len(ordered) - len(present_rows),
            },
        ))

    distinctiveness = PatternGenerator.anchor_distinctiveness(
        bytes.fromhex(export["pattern"]["hex_pattern"].replace(" ", "")),
        static_mask,
    )
    # ``<=`` on the bits clause, not ``<``: the calibrated floor IS 0.0 (see the
    # constants block, which measures why), and ``bits < 0.0`` can never be true
    # -- a silently dead predicate of the kind this tree has been bitten by
    # before. With the floor at 0.0 the clause fires exactly when the anchors
    # carry no information at all, which is ``distinct_bytes == 1`` and so
    # already inside the bytes clause: the bits half now adds no alarm the
    # measured sweep did not already attribute to ``distinct_bytes``. It is kept
    # because ``details`` publishes ``shannon_bits`` to the operator, and a gate
    # that ignored a number it shows them would be free to drift from it.
    #
    # DECIDING clause is the FIRST one. ``distinct_bytes < 3`` is what separates
    # the 22 unselective cells from the 70 perfect ones with no false alarm.
    if (distinctiveness["distinct_bytes"] < KEY_PATTERN_MIN_ANCHOR_BYTES
            or distinctiveness["shannon_bits"] <= KEY_PATTERN_MIN_ANCHOR_BITS):
        diagnostics.append(Diagnostic(
            code=KEY_PATTERN_DEGENERATE_ANCHORS_CODE,
            message=(
                f"The static anchors carry only "
                f"{distinctiveness['distinct_bytes']} distinct byte value(s) "
                f"({distinctiveness['shannon_bits']} bits/byte, longest "
                f"constant run {distinctiveness['longest_constant_run']} of "
                f"{distinctiveness['static_bytes']} static bytes), so what "
                f"this rule pins is filler rather than structure and it can "
                f"fire wherever the same filler occurs. MEASURE YOUR OWN "
                f"rule rather than trust a figure from someone else's "
                f"corpus: write it out with --output-dir, then "
                f"`memdiver scan-yara --rule-file <rule> --count-only "
                f"--no-max-matches <dumps>` reports the uncapped census "
                f"without the match lists. For scale, on the reference "
                f"corpus this shape fires 825,779 times in its own 11 MB "
                f"source dump under libyara and 5,311 times under "
                f"Volatility3's non-overlapping RegExScanner (pinned by "
                f"tests/test_vol3_verify.py) — the same rule and the same "
                f"dump, 155x apart, which is why a selectivity count means "
                f"nothing without the engine that produced it. Raise "
                f"--context until the window reaches structural bytes, or "
                f"combine this pattern with a coarser locator."
            ),
            severity=Severity.WARNING,
            details=dict(distinctiveness),
        ))

    if len(ordered) < result.dumps_total:
        diagnostics.append(Diagnostic(
            code=KEY_PATTERN_SUBSET_CODE,
            message=(
                f"The static mask was measured over {len(ordered)} of "
                f"{result.dumps_total} dumps; {len(excluded)} were excluded "
                f"("
                + ("the key sits at different offsets, so a dump that lacks it "
                   "has no offset to borrow" if not result.offsets_agree
                   else "never searched, so nothing is known about them")
                + "). Fewer dumps in the mask means fewer wildcards, and a "
                "pattern that generalises less than the count suggests."
            ),
            severity=Severity.INFO,
            details={
                "mask_regions": len(ordered),
                "dumps_total": result.dumps_total,
                "excluded_dumps": excluded,
                "offsets_agree": result.offsets_agree,
            },
        ))

    if pad_left == 0 and pad_right == 0:
        diagnostics.append(Diagnostic(
            code=KEY_PATTERN_NO_ANCHORS_CODE,
            message=(
                f"The window is the key span alone (context_before = "
                f"context_after = 0 for context={context}), so the rule has no "
                f"static anchor OUTSIDE the key. Such a pattern can only match "
                f"the key bytes themselves, which is exactly what a scanning "
                f"signature must not rely on."
            ),
            severity=Severity.WARNING,
            details={"context_requested": int(context)},
        ))

    # The location diagnostics are carried into this list too, so one read of
    # ``diagnostics`` sees everything about the result — including
    # ``offset_drift``, which is what makes ``mask_subset`` above legible. The
    # locate-only subset stays available under ``location.diagnostics``.
    payload["diagnostics"] = location["diagnostics"] + [
        d.to_dict() for d in diagnostics]
    return payload

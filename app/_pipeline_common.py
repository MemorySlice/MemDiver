"""Helpers and diagnostic codes shared by the pipeline producer modules.

Moved verbatim out of :mod:`memdiver.app.tools_pipeline` (move-only split, H12).
Everything here is still importable from ``memdiver.app.tools_pipeline``, which
re-exports it. ``logger`` keeps the ``memdiver.app.tools_pipeline`` name so log
records are unchanged.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Tuple

from memdiver.core.service_errors import CapabilityError, ErrorCategory

from .artifact_cache import cache_reference_bytes
from .composition import raise_if_locked
from .key_material import has_key_material


logger = logging.getLogger("memdiver.app.tools_pipeline")


def _ensure_dir(path: Path) -> Path:
    path = Path(path).expanduser()
    path.mkdir(parents=True, exist_ok=True)
    return path


#: The one locked-container guard, promoted to :func:`app.composition.raise_if_locked`
#: (this module, ``app.export_service`` and ``api.routers.architect`` each used
#: to hold their own copy). Kept under the historical private name so every
#: in-module caller — and the tests that reference it — keep working, while the
#: single implementation now lives beside the openers it guards.
_raise_if_locked = raise_if_locked


def _dump_json(payload: Dict[str, Any], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2))


def _note_or_invalid(region_filter: Any) -> Optional[str]:
    """Normalise a region filter to its ``to_note()`` form (``None`` = none).

    An unknown category name is the caller's mistake, so it surfaces as
    ``INVALID_INPUT`` rather than a bare ``ValueError``.
    """
    from memdiver.core.region_view_filter import region_filter_note

    try:
        return region_filter_note(region_filter)
    except ValueError as exc:
        raise CapabilityError(
            f"Invalid input: {exc}", category=ErrorCategory.INVALID_INPUT
        ) from exc


def _recorded_region_filter(*artifact_paths: Path) -> Optional[str]:
    """The ``region_filter`` an upstream stage recorded in its JSON artifact.

    The pipeline stages hand each other OFFSETS through files (``variance.npy``
    -> ``candidates.json`` -> ``hits.json``). A consensus built through a
    region view filter has filtered-view offsets, so every later stage that
    re-reads a dump must open it with that same filter. The first artifact
    that exists, parses and names a filter wins; an artifact without the field
    (an unfiltered or older run) yields ``None`` — the historical behaviour.
    """
    for artifact in artifact_paths:
        try:
            recorded = json.loads(Path(artifact).read_text()).get("region_filter")
        except (OSError, ValueError, AttributeError):
            continue
        if recorded:
            return str(recorded)
    return None


def _resolve_stage_region_filter(
    explicit: Any, *artifact_paths: Path,
) -> Optional[str]:
    """Explicit filter wins; otherwise the one the upstream artifact recorded."""
    if explicit is not None:
        return _note_or_invalid(explicit)
    return _recorded_region_filter(*artifact_paths)


def _coerce_selection(region_filter: Optional[str]) -> Any:
    """``to_note()`` string -> ``RegionSelection`` (``None`` stays ``None``)."""
    from memdiver.core.region_view_filter import coerce_region_filter

    return coerce_region_filter(region_filter)


def _consensus_artifacts(variance_path: str) -> Tuple[Path, Path]:
    """The two JSON files a consensus stage writes beside ``variance.npy``."""
    parent = Path(variance_path).parent
    return parent / "consensus.json", parent / "state.json"


def _consensus_region_filter(
    variance_path: str, explicit: Any = None,
) -> Optional[str]:
    """The view filter a stage reading against ``variance_path`` must use.

    ``explicit`` wins; otherwise the filter the consensus stage recorded beside
    the variance (``consensus.json`` / ``state.json``), else ``None``.
    """
    return _resolve_stage_region_filter(
        explicit, *_consensus_artifacts(variance_path))


def _read_reference_bytes(
    reference_path: str,
    key_material: Dict[str, Any],
    on_source: Optional[Callable[[Any], None]] = None,
    region_filter: Optional[str] = None,
) -> bytes:
    """Read a reference dump's bytes through the key-aware ``open_dump`` path.

    Unifies the CLI's key-aware read with the pipeline producers' historical
    ``Path(...).read_bytes()``: a plain artifact (``reference.bin`` / ``.npy``)
    opens as a :class:`RawDumpSource` whose ``read_all()`` equals the raw file
    bytes, so unkeyed callers are byte-identical to before; an encrypted
    ``.msl`` supplied with key material is decrypted through the same call, and
    the offsets stay in the space they were derived in (VAS for ``.msl``).

    ``on_source`` — when given — is invoked on the opened source before the
    read, letting a surface report AEAD/tag status (the CLI passes its
    ``_warn_tag_status``) without the producer importing any presentation code.

    ``region_filter`` reads an ``.msl`` reference through the region view
    filter its consensus used (the offsets are filtered-view offsets). A
    filtered read bypasses the shared reference cache, which is keyed by path
    alone; ``None`` keeps the historical (cached) read.
    """
    from memdiver.app.composition import open_dump

    def _load() -> bytes:
        with open_dump(Path(reference_path), region_filter=region_filter,
                       **key_material) as source:
            source.open()
            if on_source is not None:
                on_source(source)
            return source.read_all()

    # Cache only plaintext, non-observed reads. Key material carries secrets
    # (must never enter a shared cache); an ``on_source`` hook must observe a
    # real open on every call (a cache hit would skip it). Both bypass to a
    # direct load. With no active reference_cache_scope, cache_reference_bytes
    # is a no-op wrapper over _load, so the CLI/MCP path stays byte-identical.
    if (on_source is not None or has_key_material(key_material)
            or region_filter is not None):
        return _load()
    return cache_reference_bytes(reference_path, _load)


def _is_msl_source(source: Any) -> bool:
    """True for a native MSL source (mirrors ``pipeline_runner._is_msl``)."""
    return getattr(source, "format_name", "") == "msl"


def _select_hit(hits_path: Path, hit_index: int) -> Dict[str, Any]:
    """Load hits.json and pick one hit, reproducing the validation errors
    :func:`engine.vol3_emit.emit_plugin_from_hits_file` raises verbatim.

    Lets the ``emit_plugin`` producer forward a ``progress_callback`` to the
    :func:`emit_plugin_for_hit` leaf (which the file-level wrapper cannot) and
    reuse the selected hit for the inferred-fields artifact, without changing
    the errors an unkeyed caller sees for an empty / out-of-range hits file.
    """
    payload = json.loads(Path(hits_path).read_text())
    hits = payload.get("hits", [])
    if not hits:
        raise ValueError(f"{hits_path}: no hits to emit plugin from")
    if hit_index < 0 or hit_index >= len(hits):
        raise ValueError(
            f"{hits_path}: requested hit {hit_index} but only "
            f"{len(hits)} present"
        )
    return hits[hit_index]


#: Diagnostic codes :func:`analyze_candidates` can attach to a result. Stable
#: strings, because a surface (or a test) keys off them rather than off the
#: prose, which is free to improve.
CANDIDATES_EMPTY_CODE = "analysis.candidates.empty"
CANDIDATES_UNCLASSIFIED_CODE = "analysis.candidates.unclassified"
CANDIDATES_NOT_PERSISTED_CODE = "analysis.candidates.not_persisted"

#: Diagnostic codes :func:`locate_key` can attach. Same rationale as the
#: ``CANDIDATES_*`` block above: a surface (or a test) keys off the CODE, never
#: off the prose, which is free to improve.
LOCATE_KEY_NOT_SEARCHED_CODE = "analysis.locate_key.not_searched"
LOCATE_KEY_ABSENT_CODE = "analysis.locate_key.absent"
LOCATE_KEY_PARTIAL_CODE = "analysis.locate_key.partial"
LOCATE_KEY_OFFSET_DRIFT_CODE = "analysis.locate_key.offset_drift"
LOCATE_KEY_MULTI_HIT_CODE = "analysis.locate_key.multiple_occurrences"
LOCATE_KEY_TRUNCATED_CODE = "analysis.locate_key.offsets_truncated"

#: Diagnostic codes :func:`export_key_pattern` can attach. These are QUALITY
#: judgements on the emitted rule, not errors: every one of them still returns a
#: pattern, because a weak signature the analyst can see is worth more than a
#: refusal they cannot inspect.
KEY_PATTERN_STATIC_KEY_CODE = "export.key_pattern.key_fully_static"
KEY_PATTERN_DEGENERATE_ANCHORS_CODE = "export.key_pattern.degenerate_anchors"
KEY_PATTERN_SUBSET_CODE = "export.key_pattern.mask_subset"
KEY_PATTERN_NO_ANCHORS_CODE = "export.key_pattern.no_static_anchors"

#: The emitted pattern is WIDER than the installed libyara will verify, so the
#: artifact about to be written matches nothing at all. Shared by the
#: key-anchored export and the auto/manual pattern exports, because all three
#: can write a dead rule and none of them used to say so.
#:
#: Emit-time rather than scan-time is the point: ``scan_yara_rule`` can only
#: refuse to call a dead rule "clean" AFTER someone runs it, and a signature
#: written to disk outlives the session that made it. Note the trap this
#: closes: ``degenerate_anchors`` above advises raising ``--context`` to reach
#: structural bytes, and following that advice to ``--context 512`` produces a
#: ~1072-byte pattern that is silently dead. The two diagnostics are meant to
#: be read together.
PATTERN_OVER_SCAN_LIMIT_CODE = "export.pattern.over_scan_limit"

#: ``degenerate_anchors`` thresholds, CALIBRATED ON MEASURED SELECTIVITY.
#:
#: The previous values (4 distinct bytes / 1.0 bit per byte) were reasoned from
#: two points on one run -- pad 64 on the OpenSSL TLS 1.2 anchor key carries 0.0
#: bits, pad 256 carries 1.26 -- so 1.0 looked like a boundary. Pad 128 was never
#: measured. It is 0.6502 bits and its rule is PERFECT (one firing per dump,
#: ``key_offset`` precision 1.0), so the 1.0-bit floor warned about a flawless
#: rule. That is the worst failure mode a diagnostic has: it teaches the reader
#: to skip the firing that matters. ``engine/candidate_stats.py`` is this repo's
#: standing scar for calibrating on reasoning instead of data, so these two
#: numbers were re-derived by measuring.
#:
#: THE SWEEP. 99 ``(run, pad)`` cells: pads 64/128/256/512 over 25 runs spanning
#: all 13 corpus TLS libraries and both TLS 1.2 and 1.3. Each cell was emitted
#: through the real ``export_key_pattern`` -> ``PatternGenerator`` ->
#: ``YaraExporter`` chain from the run's own ``keylog.csv``, then scanned with
#: ``scan_yara_rule(max_matches=None, include_matches=False)`` -- the uncapped
#: COUNT-ONLY census, the only affordable way to ask the question (an uncapped
#: pad-64 scan of eight dumps materialises 6.6M matches of 352 hex characters
#: each: a 4.0 GB JSON). Precision came from ``score_detector_matches`` on the
#: ``key_offset`` criterion. 92 cells were judgeable; 7 are excluded because
#: libyara declines to match the pattern at all (see the last note below).
#:
#: THE RESULT. Selectivity is governed by ``distinct_bytes``, and the outcome is
#: in three sharply separated groups -- there is nothing between 6 firings and
#: 750,000:
#:
#: ============  =====  ====================  ==============  =================
#: distinct       cells  firings / dump        precision       verdict
#: ============  =====  ====================  ==============  =================
#: 1                20  752,908 - 1,000,000   1.0e-06         non-detector
#: 2                 2  2 and 6               0.5 and 0.167   imprecise
#: >= 3             70  exactly 1, all 70     1.0             perfect
#: ============  =====  ====================  ==============  =================
#:
#: So ``distinct_bytes < 3`` is a PERFECT classifier over all 92 judgeable
#: cells: 22 true alarms, **0 false alarms**, 0 missed, 70 correctly quiet. The
#: old gate scored 22 true and **21 FALSE** on the same cells -- it cried wolf
#: on nearly half of its firings. The boundary is measured on BOTH sides:
#: ``distinct_bytes == 2`` fires 2-6 times per dump (TLS13 libressl pads 64/128)
#: and ``== 3`` fires exactly once (5 cells, mbedtls and libressl).
#:
#: WHY BYTES IS 3 AND NOT 2. An earlier, narrower sweep (36 cells, 9 runs) saw
#: only ``distinct_bytes`` 1 and >= 3 and would have justified 2. Widening the
#: sweep to every library turned up the two ``== 2`` cells, which are imprecise.
#: A threshold of 2 would have gone silent on them -- the exact mistake of
#: fitting a boundary to a value nothing had measured.
#:
#: WHY THE BITS FLOOR IS RETIRED (set to 0.0, and doing no work).
#: ``shannon_bits`` was measured to be a POOR PREDICTOR -- not merely
#: mis-calibrated. The failing cells span ``[0.0, 0.2623]`` and the passing ones
#: span ``[0.0521, 6.7383]``: those ranges OVERLAP, so no floor of any value can
#: separate them. A cell at 0.2623 bits is unselective while one at 0.0521 is
#: perfect, because per-byte entropy says nothing about how much anchor there is
#: or whether a real process image contains the same filler. Nor can a positive
#: floor even express "more than one distinct value": the smallest non-zero
#: entropy an anchor can carry shrinks with its size -- 0.1068 at 71 static
#: bytes, 0.0659 at 128, 0.0261 at 385, 0.0107 at 1072 -- and ``context`` is
#: unbounded, so every positive constant becomes a false alarm at some window
#: width. 0.0 is therefore not a tuned value but the retirement of the signal:
#: it fires only on "the anchors carry no information whatsoever", which is
#: arithmetically identical to ``distinct_bytes == 1`` and hence already inside
#: the bytes clause. Measured confusion is byte-for-byte identical with and
#: without it. It is KEPT rather than dropped because the payload publishes
#: ``shannon_bits`` in ``details``, and a gate that ignored a number it shows
#: the operator would be free to drift from it.
#:
#: A SEPARATE DEFECT THE SWEEP TURNED UP, unrelated to these thresholds and NOT
#: fixed here: 7 cells at pad 512 emitted a ~1056-1072-byte pattern that libyara
#: matches ZERO times, even in the dump the bytes were read from (verified
#: byte-identical at ``region["offset"]``). The cause is ``YR_RE_SCAN_LIMIT``,
#: which yara-python 4.5.3/4.5.4 regressed from 4096 to **1024** (upstream PR
#: #2144, reverted in 4.5.5): a hex string containing ``??`` compiles to a
#: regexp, and libyara verifies backward and forward from one chosen atom with
#: each direction clamped to that limit, silently reporting no match on overrun.
#: A rule therefore matches only while both ``atom_offset`` and
#: ``pattern_length - atom_offset`` stay under 1024, and the atom's position is
#: content-chosen -- which is why pad 512 works on wolfssl (atom at ~496) and
#: fails on openssl and gnutls. Recall 0 is worse than a false-positive storm,
#: ``scan_yara_rule`` reports it as a confident ``clean``, and no emit-time
#: signal sees it. Those cells are EXCLUDED above rather than counted as
#: "selective". Guarding it means checking ``pattern_length`` against the
#: engine's reachable span at emit time -- a different diagnostic than this one.
#:
#: ``tests/test_degenerate_anchor_calibration.py`` re-derives every claim here.
KEY_PATTERN_MIN_ANCHOR_BYTES = 3
KEY_PATTERN_MIN_ANCHOR_BITS = 0.0


# ----------------------------------------------------------------------
# shared secret-dict validation  (export-keylog AND the key-location path)
# ----------------------------------------------------------------------


def _crypto_secret_from_dict(
    item: Any, *, index: Optional[int] = None,
) -> Any:
    """Validate one JSON secret dict into a :class:`CryptoSecret`.

    Extracted VERBATIM from :func:`keylog_result`'s inline loop body (the three
    guards and their exact wording are unchanged) so the key-location producers
    validate a ``secret=`` argument identically. Two producers with two copies
    of "is this secret_type canonical?" is how one of them ends up accepting a
    label Wireshark cannot load, or rejecting one it can.

    ``index`` names the item inside a list (``secrets[3] ...``); leave it
    ``None`` for a single ``secret=`` argument (``secret ...``). Everything
    after the label is byte-identical between the two spellings.

    Raises:
        CapabilityError: INVALID_INPUT for a missing required key, a
            non-canonical ``secret_type`` label, or malformed hex.
    """
    from memdiver.core.keylog import ALL_SECRET_TYPES
    from memdiver.core.models import CryptoSecret

    label = "secret" if index is None else f"secrets[{index}]"
    try:
        secret_type = item["secret_type"]
        client_random = item["client_random"]
        secret = item["secret"]
    except (KeyError, TypeError) as exc:
        raise CapabilityError(
            f"{label} missing required key {exc}; each item needs "
            "'secret_type', 'client_random', 'secret'",
            category=ErrorCategory.INVALID_INPUT,
        ) from exc
    if secret_type not in ALL_SECRET_TYPES:
        raise CapabilityError(
            f"{label} has non-canonical secret_type {secret_type!r}; "
            f"expected one of {sorted(ALL_SECRET_TYPES)}",
            category=ErrorCategory.INVALID_INPUT,
        )
    try:
        return CryptoSecret(
            secret_type=secret_type,
            identifier=bytes.fromhex(client_random),
            secret_value=bytes.fromhex(secret),
        )
    except (ValueError, TypeError) as exc:
        raise CapabilityError(
            f"{label} has malformed hex: {exc}",
            category=ErrorCategory.INVALID_INPUT,
        ) from exc

"""``score_detector_matches`` (D2: scoring the detectors D1 runs).

Moved verbatim out of :mod:`memdiver.app.tools_pipeline` (move-only split, H12).
Still importable from ``memdiver.app.tools_pipeline``, which re-exports every
name defined here. A test that patches a name THIS module looks up must patch
``memdiver.app.tools_detector_score``, not the facade.
"""

from __future__ import annotations

import time
from typing import Any, Dict, List, Mapping, NamedTuple, Optional, Sequence, Tuple

from memdiver.core.service_errors import CapabilityError, ErrorCategory
from memdiver.core.service_result import Diagnostic, Severity
from memdiver.engine.detector_metrics import DEFAULT_TOLERANCE_BYTES


# ---------------------------------------------------------------------------
# D2 — scoring the detectors D1 runs
# ---------------------------------------------------------------------------
#
# ``scan_yara_rule`` above answers "did the rule fire?". It cannot answer "was
# it RIGHT?", and a census of firings with no ground truth beside it measures
# nothing: a rule that matches every 4 KiB page produces a beautiful
# ``dumps_matched`` count and is worthless. ``engine/detector_metrics.py``
# is the other half — interval precision/recall under three criteria, with the
# fan-in/fan-out structure kept visible — and until this producer it was, like
# ``engine/yara_scan.py`` before it, fully built, fully tested, and reachable
# from NO surface. This is the join: feed a scan's ``dumps[].scan.matches``
# straight in with the key's known intervals and you get the score.
#
# This producer reads NO dump. It takes matches and truths as data, so there is
# no ``open_dump_source``, no key material and no locked-container guard here —
# ``_raise_if_locked`` guards producers that read bytes, and adding it to one
# that reads a list would be cargo cult.

#: What could be established about ONE (detector, dump) row. Two-valued, and
#: the split is the recall DENOMINATOR: a row with no truth intervals has
#: nothing to be measured against, so its rates are vacuous zeros rather than
#: bad ones. See :data:`SCORE_ROW_UNSCORABLE`.
SCORE_ROW_SCORED = "scored"
#: The row carried ZERO truth intervals. Its ``metrics`` is ``None`` — not a
#: block of zeros — and it is left OUT of the roll-up entirely, because
#: including it would charge its firings to the precision denominator and so
#: assert they are false positives, which is exactly the claim a row with no
#: truth set cannot support. Its firing count is still published, so a caller
#: who KNOWS those dumps hold no key can compute the strict rate themselves.
SCORE_ROW_UNSCORABLE = "unscorable"
SCORE_ROW_STATUSES = (SCORE_ROW_SCORED, SCORE_ROW_UNSCORABLE)

#: The cross-row verdict. THREE-valued, and only ONE of the three is a
#: measurement — read it before any number in the report:
#:
#: * ``"scored"``      — at least one row had both truths and firings, so the
#:                       precision and recall in ``report`` mean something.
#: * ``"no_matches"``  — rows carried truths and the detector fired on NONE of
#:                       them. ``recall == 0.0`` here is a MEASURED total miss:
#:                       a real result, and the one that should hurt.
#: * ``"no_truths"``   — no row carried a truth interval, so nothing was
#:                       scorable. ``report`` is ``None`` and every rate that
#:                       would have been reported would have been a vacuous
#:                       zero. Claims NOTHING — least of all that the
#:                       detector's firings were wrong.
SCORE_SCORED = "scored"
SCORE_NO_MATCHES = "no_matches"
SCORE_NO_TRUTHS = "no_truths"
SCORE_DETECTOR_VERDICTS = (SCORE_SCORED, SCORE_NO_MATCHES, SCORE_NO_TRUTHS)

#: How the work was supplied: ONE (matches, truths) pair, or N pre-grouped
#: rows. Echoed on the payload so a reader need not re-derive it from which
#: argument happened to be set.
SCORE_INTAKE_PAIR = "pair"
SCORE_INTAKE_ROWS = "rows"
SCORE_DETECTOR_INTAKES = (SCORE_INTAKE_PAIR, SCORE_INTAKE_ROWS)

SCORE_DETECTOR_SCORED_CODE = "analysis.score_detector.scored"
SCORE_DETECTOR_NO_TRUTHS_CODE = "analysis.score_detector.no_truths"
SCORE_DETECTOR_NO_MATCHES_CODE = "analysis.score_detector.no_matches"
SCORE_DETECTOR_UNSCORABLE_ROWS_CODE = "analysis.score_detector.unscorable_rows"
SCORE_DETECTOR_FAN_OUT_CODE = "analysis.score_detector.fan_out"
SCORE_DETECTOR_FAN_IN_CODE = "analysis.score_detector.fan_in"
SCORE_DETECTOR_NO_KEY_OFFSET_CODE = "analysis.score_detector.no_key_offset"


class _ScoredMatch(NamedTuple):
    """One detector firing, as an ATTRIBUTE-carrying object.

    THIS CLASS IS THE WHOLE POINT of the normalisation below, so it is worth
    being blunt about why it exists. ``engine/detector_metrics.py`` reads every
    input through ``getattr`` — deliberately, and documented as such: "anything
    exposing those attributes works", which is what keeps the metric module
    independent of whichever scanner produced the hits (see
    ``engine/detector_metrics.py`` lines 146-152, and the two test modules that
    rely on it with ad-hoc objects). Combined with ``_int_or(None) -> 0``, that
    duck typing has one sharp edge:

        getattr({"offset": 370672, "length": 48}, "offset", None)  ->  None
        _int_or(None)                                              ->  0

    A plain dict therefore scores as ``offset 0, length 0`` — SILENTLY, with
    nothing raised and a full, plausible-looking report of entirely fictional
    precision and recall. And dicts are precisely what arrives here:
    ``scan_yara_rule`` serialises its matches through ``RuleMatch.to_dict()``,
    and the web and MCP surfaces deliver JSON.

    The fix belongs on THIS side of the boundary — the engine's duck typing is
    a designed property, not an oversight — so every incoming row is converted
    into one of these before the engine ever sees it, and a row that cannot be
    converted is REFUSED (see :func:`_score_offset`) rather than quietly
    becoming a firing at offset 0.
    """

    offset: int
    length: int
    key_offset: Optional[int]
    key_length: Optional[int]


class _ScoredTruth(NamedTuple):
    """One known-true key interval, shaped like ``TruthInterval``.

    ``start`` (with ``offset`` accepted as the alias the engine itself falls
    back to) and ``length`` are the geometry; ``source`` is the provenance the
    engine reads to keep a sparse ledger corroboration from being mistaken for
    complete key-log truth. It is carried here for exactly that reason and
    defaults to ``""``, which the engine drops rather than reporting as a
    source named "empty string".
    """

    start: int
    length: int
    source: str


class _ScoreRow(NamedTuple):
    """One (detector, dump) row, normalised — the single internal shape.

    Both intakes funnel into a list of these (the pair form is simply a list of
    one), so the scoring below has exactly one input shape to reason about,
    exactly as ``_PcapPair`` does for ``locate_field_across_pairs``.
    """

    detector: str
    dump: str
    matches: Tuple[_ScoredMatch, ...]
    truths: Tuple[_ScoredTruth, ...]
    truth_sources: Tuple[str, ...]


def _score_field(row: Any, name: str) -> Any:
    """Read *name* off a dict-shaped OR an attribute-shaped input row.

    Both are supported on purpose: the web, MCP and CLI surfaces hand over
    JSON dicts, while a library caller can pass the real
    ``engine.yara_scan.RuleMatch`` / ``engine.truth_labels.TruthInterval``
    objects it already holds and should not have to serialise first.
    """
    if isinstance(row, Mapping):
        return row.get(name)
    return getattr(row, name, None)


def _score_coerce_int(value: Any, field: str, *, kind: str, index: int) -> int:
    """``int()`` one incoming field, refusing anything that would only LOOK right.

    ``bool`` is refused explicitly because ``int(True) == 1``: a ``key_offset``
    of ``true`` would otherwise score as a one-byte prediction instead of as
    the mistake it is. A non-integral float is refused for the same reason —
    truncation would move a byte boundary and never say so.
    """
    coerced: Optional[int] = None
    if isinstance(value, bool):
        coerced = None
    elif isinstance(value, int):
        coerced = value
    elif isinstance(value, float) and value.is_integer():
        coerced = int(value)
    elif isinstance(value, str):
        try:
            coerced = int(value.strip(), 10)
        except ValueError:
            coerced = None
    if coerced is None:
        raise CapabilityError(
            f"{kind}[{index}].{field} must be a whole number of bytes, got "
            f"{value!r} ({type(value).__name__})",
            category=ErrorCategory.INVALID_INPUT,
        )
    return coerced


def _score_offset(
    row: Any, field: str, *, kind: str, index: int, alt: Optional[str] = None,
) -> int:
    """A REQUIRED, non-negative byte position — absent is an error, not a zero.

    This refusal is the second half of the ``getattr`` guard described on
    :class:`_ScoredMatch`. The metrics engine coerces a missing field to ``0``,
    so a row that simply forgot ``offset`` would be scored as a firing at the
    start of the dump and would contribute real-looking true positives or false
    positives to the report. There is no safe default for "where did it fire",
    so the row is refused BY INDEX and BY FIELD and the caller fixes it.
    """
    value = _score_field(row, field)
    used = field
    if value is None and alt is not None:
        value, used = _score_field(row, alt), alt
    if value is None:
        raise CapabilityError(
            f"{kind}[{index}] carries no {field!r}"
            + (f" (nor {alt!r})" if alt else "")
            + f": every {kind[:-1]} needs an explicit byte position, because a "
            f"missing one would be scored as {field}=0 — a firing at the very "
            f"start of the dump — and would produce a plausible-looking report "
            f"of entirely fictional precision and recall. Supply it, or drop "
            f"the row.",
            category=ErrorCategory.INVALID_INPUT,
        )
    coerced = _score_coerce_int(value, used, kind=kind, index=index)
    if coerced < 0:
        raise CapabilityError(
            f"{kind}[{index}].{used} must be >= 0, got {coerced}",
            category=ErrorCategory.INVALID_INPUT,
        )
    return coerced


def _score_optional_int(row: Any, field: str, *, kind: str, index: int) -> Optional[int]:
    """An OPTIONAL field: ``None`` stays ``None``, and that is meaningful.

    A match with no ``key_offset`` makes no positional claim at all, and the
    engine excludes it from the ``key_offset``/``exact`` precision denominator
    rather than charging it as a false positive. Defaulting it to ``0`` here
    would turn "this rule predicts nothing about where the key is" into "this
    rule predicts the key is at the start of its window", which is a different
    and much worse claim.
    """
    value = _score_field(row, field)
    if value is None:
        return None
    return _score_coerce_int(value, field, kind=kind, index=index)


def _as_scored_match(match: Any, index: int) -> _ScoredMatch:
    """Normalise one incoming firing. See :class:`_ScoredMatch` for the why."""
    return _ScoredMatch(
        offset=_score_offset(match, "offset", kind="matches", index=index),
        length=_score_offset(match, "length", kind="matches", index=index),
        key_offset=_score_optional_int(
            match, "key_offset", kind="matches", index=index),
        key_length=_score_optional_int(
            match, "key_length", kind="matches", index=index),
    )


def _as_scored_truth(truth: Any, index: int) -> _ScoredTruth:
    """Normalise one incoming truth interval.

    ``start`` falls back to ``offset`` because the engine's own ``_truth_start``
    accepts both, and a caller pasting a hit row from ``locate_key`` has
    ``offset``. The fallback is spelled here so the two sides cannot diverge.
    """
    return _ScoredTruth(
        start=_score_offset(
            truth, "start", kind="truths", index=index, alt="offset"),
        length=_score_offset(truth, "length", kind="truths", index=index),
        source=str(_score_field(truth, "source") or ""),
    )


def _as_score_row(
    row: Any,
    index: int,
    *,
    matches: Any = None,
    truths: Any = None,
    detector: Optional[str] = None,
    dump: Optional[str] = None,
    truth_sources: Optional[Sequence[str]] = None,
) -> _ScoreRow:
    """Build one :class:`_ScoreRow` from a row mapping, or from loose parts.

    *row* is ``None`` for the single-pair intake, where the parts arrive as the
    producer's own keyword arguments instead. Either way the geometry goes
    through the same converters, so the two intakes cannot be scored by
    different rules.
    """
    if row is not None:
        if not isinstance(row, Mapping):
            raise CapabilityError(
                f"rows[{index}] must be an object with 'matches' / 'truths' "
                f"keys, got {type(row).__name__}",
                category=ErrorCategory.INVALID_INPUT,
            )
        matches = row.get("matches")
        truths = row.get("truths")
        detector = row.get("detector")
        dump = row.get("dump")
        truth_sources = row.get("truth_sources")
    scored_truths = tuple(
        _as_scored_truth(t, i) for i, t in enumerate(truths or ()))
    # Derived exactly as ``engine.detector_metrics._row_truth_sources`` derives
    # it, and then handed to the engine EXPLICITLY on every row, so the sources
    # this payload echoes are the ones the report was actually grouped by —
    # there is no second derivation to drift from this one.
    sources = (
        tuple(str(s) for s in truth_sources) if truth_sources
        else tuple(sorted({t.source for t in scored_truths} - {""}))
    )
    return _ScoreRow(
        detector=str(detector or "unknown"),
        dump=str(dump or ""),
        matches=tuple(_as_scored_match(m, i) for i, m in enumerate(matches or ())),
        truths=scored_truths,
        truth_sources=sources,
    )


def _score_detector_row(
    row: _ScoreRow,
    *,
    status: str,
    metrics: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """One row's payload, in ONE shape whatever could be established about it.

    ``metrics`` carries one ``IntervalDetectionMetrics.to_dict()`` per criterion
    on a scored row and is ``None`` on an unscorable one, mirroring
    ``_yara_scan_row``'s ``scan``. Nesting it — rather than flattening zeros
    onto a row that had nothing to be measured against — is what keeps "the
    detector missed every key" distinguishable from "there were no keys to
    miss": there is simply no ``recall: 0.0`` to misread.

    The status/metrics biconditional is asserted for the same reason
    ``_yara_scan_row`` asserts its own: the roll-up and the verdict below trust
    it, so a violation is a programming error rather than a strange result.
    """
    if status not in SCORE_ROW_STATUSES:
        raise ValueError(
            "unknown detector-score row status " + repr(status)
            + "; expected one of "
            + ", ".join(repr(s) for s in SCORE_ROW_STATUSES))
    if (status == SCORE_ROW_SCORED) != (metrics is not None):
        raise ValueError(
            "detector-score row status " + repr(status)
            + " contradicts metrics payload "
            + ("present" if metrics is not None else "absent"))
    return {
        "detector": row.detector,
        "dump": row.dump,
        "status": status,
        # Both denominators, on every row including an unscorable one: they are
        # what the engine's own docstring says a consumer must check before
        # treating a zero as a failure, so they must be readable without
        # descending into ``metrics`` (which is ``None`` exactly when the
        # question is sharpest).
        "matches": len(row.matches),
        "truths": len(row.truths),
        "truth_sources": list(row.truth_sources),
        "metrics": metrics,
    }


def _score_detector_diagnostics(
    rows: List[Dict[str, Any]],
    *,
    verdict: str,
    counts: Dict[str, int],
    tolerance_bytes: int,
    containment: Optional[Dict[str, Any]],
    key_offset: Optional[Dict[str, Any]],
) -> List[Diagnostic]:
    """Qualify a score — every way these numbers can mislead gets a voice.

    ``engine/detector_metrics.py`` publishes ``max_matches_per_truth`` and
    ``max_truths_per_match`` "precisely so that structure stays visible rather
    than being laundered into a single flattering score". A caller reading a
    rendered payload will not go looking for them, so the two ways they turn a
    good-looking rate into a meaningless one are lifted into diagnostics here
    as well as left on the metrics.

    *containment* / *key_offset* are the micro-averaged blocks from the
    report's ``overall``, or ``None`` when nothing was scorable.
    """
    diagnostics: List[Diagnostic] = []

    if verdict == SCORE_NO_TRUTHS:
        diagnostics.append(Diagnostic(
            code=SCORE_DETECTOR_NO_TRUTHS_CODE,
            message=(
                f"NOTHING was scorable: none of the {counts['rows_total']} "
                f"row(s) carried a truth interval, so the "
                f"{counts['matches_total']} firing(s) are neither confirmed "
                f"nor refuted. ``report`` is null rather than a block of "
                f"zeros — a precision of 0.0 here would read as 'every firing "
                f"was wrong', which is not what an empty truth set says."
            ),
            severity=Severity.WARNING,
            details={
                "rows_total": counts["rows_total"],
                "matches_total": counts["matches_total"],
            },
        ))
    elif verdict == SCORE_NO_MATCHES:
        diagnostics.append(Diagnostic(
            code=SCORE_DETECTOR_NO_MATCHES_CODE,
            message=(
                f"The detector fired on NONE of the {counts['truths_total']} "
                f"truth interval(s) across {counts['rows_scored']} scored "
                f"row(s). Unlike the no_truths case this recall of 0.0 is a "
                f"MEASURED total miss: the denominator is real, and the rule "
                f"generalises to none of these dumps."
            ),
            severity=Severity.INFO,
            details={
                "truths_total": counts["truths_total"],
                "rows_scored": counts["rows_scored"],
            },
        ))
    elif containment is not None and key_offset is not None:
        diagnostics.append(Diagnostic(
            code=SCORE_DETECTOR_SCORED_CODE,
            message=(
                f"Scored {counts['rows_scored']} row(s): containment "
                f"precision {containment['precision']:.3f} recall "
                f"{containment['recall']:.3f} (F1 {containment['f1']:.3f}) "
                f"over {containment['matches']} firing(s) and "
                f"{containment['truths']} key(s); key_offset recall "
                f"{key_offset['recall']:.3f} within {tolerance_bytes}B. Read "
                f"the criteria TOGETHER: containment says the window enclosed "
                f"the key, key_offset says the predicted position was right to "
                f"within alignment slack."
            ),
            severity=Severity.INFO,
            details={
                "containment": {
                    "precision": containment["precision"],
                    "recall": containment["recall"],
                    "f1": containment["f1"],
                },
                "key_offset": {
                    "precision": key_offset["precision"],
                    "recall": key_offset["recall"],
                    "f1": key_offset["f1"],
                },
            },
        ))

    if counts["rows_unscorable"]:
        diagnostics.append(Diagnostic(
            code=SCORE_DETECTOR_UNSCORABLE_ROWS_CODE,
            message=(
                f"{counts['rows_unscorable']} of {counts['rows_total']} row(s) "
                f"carried NO truth interval and were EXCLUDED from the report, "
                f"along with their {counts['matches_unscorable']} firing(s), so "
                f"no rate below is over them. Pooling them in would assert "
                f"those firings are false positives — a claim a row with no "
                f"truth set cannot support. If you KNOW those dumps hold no "
                f"key, matches_unscorable is published so you can compute the "
                f"stricter precision yourself."
            ),
            severity=Severity.WARNING,
            details={
                "rows": [r["dump"] or r["detector"] for r in rows
                         if r["status"] == SCORE_ROW_UNSCORABLE],
                "matches_unscorable": counts["matches_unscorable"],
            },
        ))

    if containment is not None and containment["max_truths_per_match"] > 1:
        swallowed = (
            containment["truths"] > 1
            and containment["max_truths_per_match"] == containment["truths"]
        )
        diagnostics.append(Diagnostic(
            code=SCORE_DETECTOR_FAN_OUT_CODE,
            message=(
                f"FAN-OUT {containment['max_truths_per_match']}: one firing's "
                f"window contained that many distinct keys"
                + (
                    f" — EVERY key in its row. A recall of "
                    f"{containment['recall']:.3f} reached this way is a "
                    f"property of how wide the emitted window is, not of the "
                    f"detector localising anything; narrow the pattern before "
                    f"reporting that number."
                    if swallowed else
                    ". Recall is truth-indexed, so a wide window can lift it "
                    "without the detector localising any single key."
                )
            ),
            severity=Severity.WARNING if swallowed else Severity.INFO,
            details={
                "max_truths_per_match": containment["max_truths_per_match"],
                "truths": containment["truths"],
                "recall": containment["recall"],
            },
        ))

    if containment is not None and containment["max_matches_per_truth"] > 1:
        diagnostics.append(Diagnostic(
            code=SCORE_DETECTOR_FAN_IN_CODE,
            message=(
                f"FAN-IN {containment['max_matches_per_truth']}: one key was "
                f"hit by that many separate firings. Precision is "
                f"match-indexed, so all of them count as true positives — "
                f"which flatters a rule set whose members overlap. This is "
                f"published rather than deduplicated because collapsing it "
                f"would hide whichever rule is redundant."
            ),
            severity=Severity.INFO,
            details={
                "max_matches_per_truth": containment["max_matches_per_truth"],
            },
        ))

    if (containment is not None and key_offset is not None
            and key_offset["matches"] < containment["matches"]):
        silent = containment["matches"] - key_offset["matches"]
        diagnostics.append(Diagnostic(
            code=SCORE_DETECTOR_NO_KEY_OFFSET_CODE,
            message=(
                f"{silent} of {containment['matches']} firing(s) carry no "
                f"key_offset, make NO positional claim, and are excluded from "
                f"the key_offset/exact precision denominator rather than "
                f"charged as false positives. Every MemDiver-emitted rule "
                f"carries the meta; a hand-written one may not — so those two "
                f"criteria are measured over {key_offset['matches']} firing(s) "
                f"while containment is measured over {containment['matches']}."
            ),
            severity=Severity.INFO,
            details={
                "matches_without_key_offset": silent,
                "key_offset_matches": key_offset["matches"],
                "containment_matches": containment["matches"],
            },
        ))
    return diagnostics


def score_detector_matches(
    *,
    matches: Optional[Sequence[Any]] = None,
    truths: Optional[Sequence[Any]] = None,
    detector: Optional[str] = None,
    dump: Optional[str] = None,
    truth_sources: Optional[Sequence[str]] = None,
    rows: Optional[Sequence[Any]] = None,
    tolerance_bytes: int = DEFAULT_TOLERANCE_BYTES,
) -> Dict[str, Any]:
    """Score detector firings against known-true key intervals.

    The single implementation behind the CLI ``score-detector`` command, the
    HTTP ``POST /api/scan/score`` route, the MCP ``score_detector_matches``
    tool and ``memdiver.services.score_detector_matches``.

    This is the second half of :func:`scan_yara_rule`. That producer answers
    "did the rule fire?"; it cannot answer "was it right?", and a census of
    firings with no ground truth beside it measures nothing — a rule matching
    every page yields a perfect ``dumps_matched`` and is worthless. Hand this
    producer a scan's ``dumps[].scan.matches`` and the key's known intervals
    and you get interval precision/recall under all three of the engine's
    criteria, with the many-to-many structure kept visible.

    NO dump is opened. Everything arrives as data, which is why there is no key
    material, no view and no locked-container guard in this signature.

    Supply the work in exactly ONE of two intakes:

    * ``matches`` + ``truths`` (+ optional ``detector`` / ``dump`` /
      ``truth_sources``) — ONE (detector, dump) pair.
    * ``rows`` — N pre-grouped rows, each a mapping with those same five keys.
      Rows are scored INDEPENDENTLY and only their counts are summed; pooling
      the intervals first would let a firing from one dump pair with a truth
      from another whose offsets happen to line up, inventing true positives.

    Each match may be a dict (``RuleMatch.to_dict()``, or JSON off the wire) or
    an object carrying the attributes; likewise each truth
    (``TruthInterval.to_dict()``, or the dataclass). Dicts are converted into
    attribute-carrying rows HERE, before the engine sees them, because
    ``engine/detector_metrics.py`` reads its inputs by ``getattr`` and coerces
    a missing field to ``0`` — so an unconverted dict scores as a firing at
    offset 0 with nothing raised. :class:`_ScoredMatch` spells that out; a row
    missing ``offset`` or ``length`` is refused rather than defaulted.

    Args:
        matches: Detector firings for the single-pair intake. Each needs
            ``offset`` and ``length``; ``key_offset`` / ``key_length`` are
            optional, and a firing without ``key_offset`` makes no positional
            claim and is excluded from the ``key_offset``/``exact``
            denominators rather than charged as a false positive.
        truths: Known-true key intervals. Each needs ``start`` (or ``offset``)
            and ``length``; ``source`` is carried so ledger corroboration is
            never laundered into a key-log recall denominator.
        detector: Rule/detector name for the single-pair intake. Defaults to
            ``"unknown"``, which is also what the engine would use.
        dump: Optional label for the single-pair intake, carried through for
            provenance.
        truth_sources: Optional override of the provenance derived from the
            intervals' own ``source`` fields.
        rows: The N-row intake. Mutually exclusive with the four arguments
            above, with no precedence.
        tolerance_bytes: Slack for the ``key_offset`` criterion. Defaults to
            :data:`DEFAULT_TOLERANCE_BYTES` (16), matching the ``alignment=16``
            of :func:`core.alignment_filter.alignment_filter`, so a detected
            region starting up to 15 bytes below the true key still counts as
            the same finding. The ``exact`` criterion always runs at 0.

    Returns:
        A bare dict carrying ``verdict``, the ``intake``, ``counts``, one row
        per input row, the micro-averaged ``report``, and ``diagnostics``.

        Read ``verdict`` before any number — only ``"scored"`` is a
        measurement (see :data:`SCORE_DETECTOR_VERDICTS`) — and read each row's
        ``truths`` count before its ``metrics``, exactly as the engine's own
        docstring requires: ``recall == 0.0`` with ``truths == 0`` means there
        was nothing to find, and only ``recall == 0.0`` with ``truths > 0``
        means the detector missed.

        ``report`` is ``None`` — not a block of zeros — when no row was
        scorable, for the same reason an unreadable dump's ``scan`` is ``None``
        in :func:`scan_yara_rule`.

    Raises:
        CapabilityError: INVALID_INPUT for zero or both intakes, for the
            pair-only decorations passed alongside ``rows``, for a negative
            ``tolerance_bytes``, and for any match/truth row whose byte
            geometry is missing or is not a whole non-negative number;
            PRECONDITION for an empty ``rows`` list.
    """
    # Function-local, the repo-wide idiom: the ``app`` layer must not pull the
    # engine's compute at module import time. Only DEFAULT_TOLERANCE_BYTES is
    # imported at module scope, because it is a keyword default in this
    # signature and so has to resolve when the signature is built.
    from memdiver.engine.detector_metrics import (
        CRITERIA,
        CRITERION_CONTAINMENT,
        CRITERION_KEY_OFFSET,
        aggregate_detector_report,
        score_intervals,
    )
    from memdiver.engine.key_location import ELAPSED_PRECISION

    # ``detector`` / ``dump`` / ``truth_sources`` count as the pair form too:
    # in the rows intake every row carries its own, so one supplied out here is
    # provenance the caller asked to record that nothing would ever read. It is
    # refused rather than ignored.
    supplied = [
        name for name, arg in (
            ("matches", matches), ("truths", truths), ("detector", detector),
            ("dump", dump), ("truth_sources", truth_sources),
        )
        if arg is not None
    ]
    # Exactly one intake, naming BOTH forms and every colliding argument, with
    # no precedence — the same posture ``scan_yara_rule`` takes over its two
    # rule forms, and for the same reason: silently preferring one would hand
    # the caller a complete, confident report scored over data they did not
    # mean.
    if bool(supplied) == (rows is not None):
        raise CapabilityError(
            "score_detector_matches() takes exactly ONE of matches=/truths= "
            "(one detector, one dump, optionally labelled with detector=/"
            "dump=/truth_sources=) or rows= (N pre-grouped rows, each carrying "
            "its own labels); "
            + (
                f"both were supplied (rows= alongside "
                f"{'=, '.join(supplied)}=)" if rows is not None
                else "neither was"
            )
            + ". There is no precedence between them.",
            category=ErrorCategory.INVALID_INPUT,
        )
    if tolerance_bytes < 0:
        # Refused rather than clamped: the engine clamps the RELATION to 0
        # (``max(tolerance_bytes, 0)``) but publishes ``tolerance_bytes``
        # verbatim on every metrics block, so a negative value would be
        # reported as the slack that was applied when it was not.
        raise CapabilityError(
            f"tolerance_bytes must be >= 0, got {tolerance_bytes}; 0 is the "
            f"exact-match criterion and is already reported alongside every "
            f"tolerant one",
            category=ErrorCategory.INVALID_INPUT,
        )

    started = time.perf_counter()
    if rows is not None:
        supplied = list(rows)
        if not supplied:
            raise CapabilityError(
                "Need at least 1 row to score, got 0",
                category=ErrorCategory.PRECONDITION,
            )
        normalized = [_as_score_row(r, i) for i, r in enumerate(supplied)]
        intake = SCORE_INTAKE_ROWS
    else:
        normalized = [_as_score_row(
            None, 0, matches=matches, truths=truths, detector=detector,
            dump=dump, truth_sources=truth_sources)]
        intake = SCORE_INTAKE_PAIR

    payload_rows: List[Dict[str, Any]] = []
    for row in normalized:
        if not row.truths:
            # Unscorable, and NOT merely "scored badly": with an empty truth
            # set every rate the engine would return is a vacuous zero, so the
            # row gets ``metrics: None`` and stays out of the roll-up.
            payload_rows.append(
                _score_detector_row(row, status=SCORE_ROW_UNSCORABLE))
            continue
        # Per-row metrics come from ``score_intervals`` and the roll-up from
        # ``aggregate_detector_report``, which scores each row again
        # internally. The relation is therefore computed twice — knowingly:
        # it is pure compute over two small interval lists, and the pass is
        # what buys the per-row ``pairs`` (every related (match, truth, delta)
        # triple) that the micro-average deliberately empties because its
        # indices are only meaningful within one row. Without it a report over
        # eight dumps could say the detector is imprecise and never say which
        # dump, nor by how many bytes it was off.
        scored = score_intervals(
            row.matches, row.truths, tolerance_bytes=tolerance_bytes)
        payload_rows.append(_score_detector_row(
            row,
            status=SCORE_ROW_SCORED,
            metrics={c: m.to_dict() for c, m in scored.items()},
        ))

    scorable = [r for r in normalized if r.truths]
    counts = {
        "rows_total": len(normalized),
        "rows_scored": len(scorable),
        "rows_unscorable": len(normalized) - len(scorable),
        # Rows that HAD keys to find and where the detector fired at all. A
        # scored row with no firings is a genuine total miss for that row, and
        # is counted here so it cannot be confused with an unscorable one.
        "rows_without_matches": sum(1 for r in scorable if not r.matches),
        "matches_total": sum(len(r.matches) for r in normalized),
        # THE precision denominator: firings on scorable rows only.
        "matches_scored": sum(len(r.matches) for r in scorable),
        "matches_unscorable": sum(
            len(r.matches) for r in normalized if not r.truths),
        "truths_total": sum(len(r.truths) for r in normalized),
        "detectors": len({r.detector for r in normalized}),
        "dumps": len({r.dump for r in normalized if r.dump}),
    }

    # Only the scorable rows are handed to the engine. See
    # :data:`SCORE_ROW_UNSCORABLE`: including a row with no truth set would put
    # its firings in the precision denominator with nothing to match them
    # against, which asserts they are false positives.
    report = aggregate_detector_report(
        [
            {
                "matches": row.matches,
                "truths": row.truths,
                "detector": row.detector,
                "dump": row.dump,
                "truth_sources": list(row.truth_sources),
            }
            for row in scorable
        ],
        tolerance_bytes=tolerance_bytes,
    ) if scorable else None

    if scorable and counts["matches_scored"]:
        verdict = SCORE_SCORED
    elif scorable:
        # Truths existed and the detector fired on none of them anywhere. A
        # real, measured total miss — which is exactly why it is NOT folded in
        # with ``no_truths`` below.
        verdict = SCORE_NO_MATCHES
    else:
        verdict = SCORE_NO_TRUTHS

    overall = report["overall"]["metrics"] if report else {}
    return {
        "verdict": verdict,
        "intake": intake,
        "tolerance_bytes": tolerance_bytes,
        "criteria": list(CRITERIA),
        "counts": counts,
        "rows": payload_rows,
        # ``None``, never a block of zeros, when nothing was scorable.
        "report": report,
        "elapsed_s": round(time.perf_counter() - started, ELAPSED_PRECISION),
        "diagnostics": [
            d.to_dict() for d in _score_detector_diagnostics(
                payload_rows,
                verdict=verdict,
                counts=counts,
                tolerance_bytes=tolerance_bytes,
                containment=overall.get(CRITERION_CONTAINMENT),
                key_offset=overall.get(CRITERION_KEY_OFFSET),
            )
        ],
    }

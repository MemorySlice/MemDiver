"""``scan_yara_rule`` (D1: running the rules MemDiver emits).

Moved verbatim out of :mod:`memdiver.app.tools_pipeline` (move-only split, H12).
Still importable from ``memdiver.app.tools_pipeline``, which re-exports every
name defined here. A test that patches a name THIS module looks up must patch
``memdiver.app.tools_yara_scan``, not the facade.
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

from memdiver.core.service_errors import (
    CapabilityError,
    ErrorCategory,
    FileNotFoundServiceError,
)
from memdiver.core.service_result import Diagnostic, Severity
from memdiver.engine.yara_scan import DEFAULT_MAX_MATCHES, DEFAULT_TIMEOUT_S

from .composition import open_dump_source
from ._pipeline_common import _raise_if_locked, logger
from .tools_export_pattern import _resolve_key_material


# ---------------------------------------------------------------------------
# D1 — running the rules MemDiver emits
# ---------------------------------------------------------------------------
#
# ``architect.yara_exporter`` has been able to WRITE a YARA rule since the
# architect layer landed, and ``engine.yara_scan`` can now RUN one. Between the
# two sat nothing: no surface could ask "does the detector I just emitted
# actually fire on my corpus?", which is the only question that makes an
# emitted detector worth anything. This producer is that missing middle, and it
# is deliberately shaped like ``locate_field_across_pairs`` — N sources in,
# one typed row per source out, a roll-up and a verdict — because a scan is the
# same kind of census as a search and should read like one.

#: What HAPPENED to one dump, two-valued for exactly the reason
#: :data:`PAIR_STATUSES` is three-valued: "scanned, and nothing matched" and
#: "could not be scanned" are DIFFERENT facts. Collapsing them deflates the
#: denominator of every detection rate computed from the result, which is the
#: precise failure mode a detector evaluation cannot survive.
YARA_SCANNED = "scanned"
YARA_UNREADABLE = "unreadable"
YARA_SCAN_STATUSES = (YARA_SCANNED, YARA_UNREADABLE)

#: The cross-dump verdict. FOUR-valued rather than three, because a YARA scan
#: has a degraded state a byte search does not: libyara can exhaust its timeout
#: budget, or a chunk can fail to read, and the dump is then neither "matched"
#: nor honestly "clean" — part of it was never looked at.
#:
#: * ``"matched"``      — at least one dump matched.
#: * ``"clean"``        — at least one dump was scanned end to end and matched
#:                        nothing, and NO scanned dump was degraded. This is
#:                        the only value that may be rendered as an absence.
#: * ``"inconclusive"`` — every zero-match scan in the set was degraded
#:                        (timed out, or hit a read error), so the zeros are
#:                        unproven. Claims nothing.
#: * ``"not_scanned"``  — no dump was scanned at all. Claims nothing either.
YARA_MATCHED = "matched"
YARA_CLEAN = "clean"
YARA_INCONCLUSIVE = "inconclusive"
YARA_NOT_SCANNED = "not_scanned"
YARA_SCAN_VERDICTS = (
    YARA_MATCHED, YARA_CLEAN, YARA_INCONCLUSIVE, YARA_NOT_SCANNED,
)

#: How the rule set was supplied. Recorded on the payload so a reader can tell
#: an inline rule apart from one compiled off disk without re-deriving it from
#: which request field happened to be set.
YARA_INTAKE_SOURCE = "source"
YARA_INTAKE_PATHS = "paths"

YARA_SCAN_NOT_SCANNED_CODE = "analysis.yara_scan.not_scanned"
YARA_SCAN_INCONCLUSIVE_CODE = "analysis.yara_scan.inconclusive"
YARA_SCAN_CLEAN_CODE = "analysis.yara_scan.clean"
YARA_SCAN_PARTIAL_CODE = "analysis.yara_scan.partial"
YARA_SCAN_UNREADABLE_CODE = "analysis.yara_scan.unreadable"
YARA_SCAN_TRUNCATED_CODE = "analysis.yara_scan.truncated"
YARA_SCAN_TIMED_OUT_CODE = "analysis.yara_scan.timed_out"
YARA_SCAN_ERRORS_CODE = "analysis.yara_scan.scan_errors"
YARA_SCAN_ZERO_BYTES_CODE = "analysis.yara_scan.zero_bytes"
YARA_SCAN_COUNT_ONLY_CODE = "analysis.yara_scan.count_only"

#: The rule set cannot match AT ALL, because its widest wildcard pattern is
#: wider than the installed libyara will verify. Not an error and not a clean
#: result -- the one verdict such a scan may never be given. See
#: :func:`engine.yara_scan.regexp_scan_limit`.
YARA_SCAN_OVER_SCAN_LIMIT_CODE = "analysis.yara_scan.pattern_over_scan_limit"

#: We could not establish how wide the rules' patterns are, so we could not
#: check them against the limit above. Fires only on an otherwise-CLEAN
#: verdict, which is the only place the unknown actually costs the reader
#: anything: a zero they might otherwise trust.
YARA_SCAN_WIDTH_UNKNOWN_CODE = "analysis.yara_scan.pattern_width_unknown"

#: Whether a scan payload carries its per-match LISTS. ``True`` — the historical
#: and only previous behaviour — is the default on every surface, so nothing
#: about an existing call changes.
#:
#: It exists as a named constant for the same reason ``DEFAULT_MAX_RETURNED_REGIONS``
#: does: the CLI flag, the Pydantic model and the MCP tool must advertise the
#: SAME shape the library produces, and a re-literalled ``True``/``False`` in
#: four places is exactly how that drifts. The CLI spells its flag as the
#: negation of this constant rather than a bare ``False``.
DEFAULT_INCLUDE_MATCHES = True


def _yara_scan_payload(
    scan: Dict[str, Any], *, include_matches: bool
) -> Dict[str, Any]:
    """Shape ONE scanned row's payload for the requested verbosity.

    ``include_matches=True`` returns :meth:`engine.yara_scan.ScanResult.to_dict`
    completely untouched — the same dict object, not a copy — so the default
    payload is byte-identical to the one this producer has always returned.

    ``include_matches=False`` REMOVES the ``matches`` key and marks the row
    ``matches_omitted``. Removing it is deliberate, and the alternative is the
    bug: setting ``matches`` to ``[]`` would make a count-only row with 825,779
    hits indistinguishable from a proven-clean one to any caller that checks
    ``len(scan["matches"])`` or ``if scan["matches"]``, which is the same silent
    false-absence the ``scan: None`` nesting in :func:`_yara_scan_row` exists to
    prevent. An ABSENT key cannot be misread as an empty one; a ``KeyError`` or
    an ``undefined`` is a question, while ``[]`` is a confident wrong answer.

    Every COUNT and every degraded flag survives untouched — ``match_count``,
    ``truncated``, ``timed_out``, ``errors``, ``scanned_bytes``, ``chunks``,
    ``strategy``, ``view``, ``rule_names`` — because those are the whole point
    of asking for a count-only census, and the roll-up below reads them (it
    never reads ``matches``), so the verdict and every number in ``counts`` are
    identical to the full form's.

    Note that a count-only row is NOT scorable: ``score_detector_matches``
    consumes ``dumps[].scan.matches``, so a count-only scan has to be re-run in
    the full form to be measured. The count-only diagnostic says so.
    """
    if include_matches:
        return scan
    stripped = {k: v for k, v in scan.items() if k != "matches"}
    stripped["matches_omitted"] = True
    return stripped


def _yara_scan_row(
    path: Path,
    *,
    status: str,
    scan: Optional[Dict[str, Any]] = None,
    detail: str = "",
) -> Dict[str, Any]:
    """One dump's row, in ONE shape whatever happened to that dump.

    ``scan`` carries :meth:`engine.yara_scan.ScanResult.to_dict` verbatim on a
    scanned row and is ``None`` on every other, mirroring :func:`_pair_row`'s
    ``location``. Nesting it — rather than flattening zeros onto an unreadable
    row — is what keeps "we scanned and found nothing" distinguishable from "we
    never scanned this": there is simply no ``match_count: 0`` to misread.

    The status/scan biconditional is asserted for the same reason
    :func:`_pair_row` asserts its own: the roll-up below trusts it, so a
    ``"scanned"`` row without a payload (or an ``"unreadable"`` one with one) is
    a programming error rather than a strange result to be tolerated.
    """
    if status not in YARA_SCAN_STATUSES:
        raise ValueError(
            "unknown yara scan status " + repr(status) + "; expected one of "
            + ", ".join(repr(s) for s in YARA_SCAN_STATUSES))
    if (status == YARA_SCANNED) != (scan is not None):
        raise ValueError(
            "yara scan status " + repr(status) + " contradicts scan payload "
            + ("present" if scan is not None else "absent"))
    return {
        "dump_path": str(path),
        "name": path.name,
        "status": status,
        # Why this dump could not be scanned; "" on a scanned row. A scanned
        # row's own degraded state lives in ``scan.errors`` / ``scan.timed_out``
        # instead, because it is per-chunk and there can be several.
        "detail": detail,
        "scan": scan,
    }


def _yara_row_degraded(scan: Dict[str, Any]) -> bool:
    """True when a scanned row did NOT cover the bytes it claims to have.

    ``timed_out`` means at least one chunk's bytes were never handed to
    libyara; ``errors`` means at least one chunk could not be read or the
    overlap could not be sized wide enough for the rules' widest pattern. In
    both cases a zero match count is unproven, so the roll-up must not fold
    such a row into ``dumps_clean`` — that fold is precisely how a scan reports
    a silent miss as an all-clear.

    ``scanned_bytes == 0`` is the MAXIMAL case of the same fault and belongs
    here for exactly the same reason, even though it arrives by a quieter road:
    a view that sizes to 0 -- an empty file, or an ``.msl`` whose container
    holds nothing this view can project -- runs the chunk loop zero times, so it
    reports no timeout and no error and would otherwise fall straight through
    into ``dumps_clean``. Declaring a dump clean having compared ZERO bytes
    against the rules is the same false all-clear the four-valued verdict exists
    to prevent, and it is the worst instance of it: not "we missed a chunk" but
    "we looked at nothing at all".

    ``truncated`` is deliberately NOT degradation: it can only occur when
    matches were found (the cap is a cap on hits), so it never manufactures a
    zero. It is reported separately, and in its own diagnostic.
    """
    return (
        bool(scan["timed_out"])
        or bool(scan["errors"])
        or not scan["scanned_bytes"]
    )


def _yara_scan_diagnostics(
    rows: List[Dict[str, Any]],
    *,
    verdict: str,
    counts: Dict[str, int],
    rule_labels: Sequence[str],
    include_matches: bool = DEFAULT_INCLUDE_MATCHES,
    max_matches: Optional[int] = DEFAULT_MAX_MATCHES,
    widest_pattern: Optional[int] = None,
    scan_limit: Optional[int] = None,
    exceeds_scan_limit: bool = False,
    width_unknown: bool = False,
) -> List[Diagnostic]:
    """Qualify a scan result — every degraded channel gets a voice.

    The three "bad news" fields on :class:`engine.yara_scan.ScanResult` exist so
    a caller that ignores them does so knowingly. A caller reading a rendered
    payload cannot ignore what it never sees, so each one is lifted into a
    diagnostic here as well as left on the row.

    ``include_matches`` / ``max_matches`` are the shape of the REQUEST rather
    than of any row, and they are here because the count-only form's honesty
    depends on both of them together: a count taken under a cap is a FLOOR, and
    the caller who asked for counts instead of lists is precisely the one most
    likely to read ``matches_total`` as a census. Both default to the values
    every pre-existing call used, so a default scan's diagnostic list is
    unchanged.
    """
    diagnostics: List[Diagnostic] = []
    names = ", ".join(rule_labels) or "(no rules)"

    # FIRST, and unconditional on the verdict, because it disqualifies every
    # zero in the result at once rather than degrading one dump: a pattern the
    # installed libyara will not verify matches nothing anywhere, including in
    # the dump its own bytes were read from.
    if exceeds_scan_limit:
        diagnostics.append(Diagnostic(
            code=YARA_SCAN_OVER_SCAN_LIMIT_CODE,
            message=(
                f"{names} carries a {widest_pattern}-byte wildcard pattern, "
                f"wider than the {scan_limit} bytes the installed libyara will "
                f"verify — so it matches NOTHING, anywhere, including the dump "
                f"its own bytes came from. libyara compiles a hex string "
                f"containing '??' to a regexp and verifies it outward from one "
                f"chosen atom, clamped to YR_RE_SCAN_LIMIT, reporting no match "
                f"on overrun without any error. Every zero below is therefore "
                f"UNPROVEN and this result is not an absence. Re-emit the "
                f"signature with a smaller --context so the pattern fits under "
                f"{scan_limit} bytes."
            ),
            severity=Severity.WARNING,
            details={
                "widest_pattern_length": widest_pattern,
                "scan_limit": scan_limit,
            },
        ))
    elif width_unknown and verdict == YARA_CLEAN:
        # Only on a CLEAN verdict. Anywhere else the reader is already being
        # told not to trust the zeros, and an unknown we cannot act on is
        # noise; here it is the difference between a proven absence and an
        # unfalsifiable one.
        diagnostics.append(Diagnostic(
            code=YARA_SCAN_WIDTH_UNKNOWN_CODE,
            message=(
                f"{names} declares no pattern_length meta and its hex "
                f"string(s) use syntax this producer does not measure (jump, "
                f"alternation or negation), so the widest wildcard pattern is "
                f"UNKNOWN and could not be checked against the "
                f"{scan_limit}-byte libyara verification limit. A pattern over "
                f"that limit matches nothing at all, silently — so read this "
                f"clean result as unverified rather than as an absence. Emit "
                f"the rules through YaraExporter (which sets pattern_length), "
                f"or confirm by hand that no wildcarded hex string exceeds "
                f"{scan_limit} bytes."
            ),
            severity=Severity.WARNING,
            details={"scan_limit": scan_limit},
        ))

    if verdict == YARA_NOT_SCANNED:
        diagnostics.append(Diagnostic(
            code=YARA_SCAN_NOT_SCANNED_CODE,
            message=(
                f"NOTHING was scanned: all {counts['dumps_total']} dump(s) were "
                f"unreadable. This is not a clean result — no bytes were "
                f"compared against {names}, so the rule set is neither "
                f"confirmed nor refuted."
            ),
            severity=Severity.WARNING,
            details={"dumps_total": counts["dumps_total"]},
        ))
    elif verdict == YARA_INCONCLUSIVE and (
        counts["dumps_timed_out"]
        or counts["dumps_with_errors"]
        or counts["dumps_zero_bytes"]
    ):
        diagnostics.append(Diagnostic(
            code=YARA_SCAN_INCONCLUSIVE_CODE,
            message=(
                f"No dump matched, and every zero-match scan was DEGRADED "
                f"({counts['dumps_timed_out']} timed out, "
                f"{counts['dumps_with_errors']} reported read/overlap errors, "
                f"{counts['dumps_zero_bytes']} scanned ZERO bytes). "
                f"Those zeros are unproven — raise timeout_s, widen "
                f"overlap_bytes, or check that --view names a view these dumps "
                f"actually have, before reading this as an absence."
            ),
            severity=Severity.WARNING,
            details={
                "dumps_inconclusive": counts["dumps_inconclusive"],
                "dumps_timed_out": counts["dumps_timed_out"],
                "dumps_with_errors": counts["dumps_with_errors"],
                "dumps_zero_bytes": counts["dumps_zero_bytes"],
            },
        ))
    elif verdict == YARA_CLEAN:
        diagnostics.append(Diagnostic(
            code=YARA_SCAN_CLEAN_CODE,
            message=(
                f"{names} matched NOTHING in "
                f"{counts['dumps_clean']} fully-scanned dump(s). For an emitted "
                f"key signature that is a recall result, not an error: the rule "
                f"generalises to none of these dumps."
            ),
            severity=Severity.INFO,
            details={"dumps_clean": counts["dumps_clean"]},
        ))

    if counts["dumps_matched"] and counts["dumps_clean"]:
        diagnostics.append(Diagnostic(
            code=YARA_SCAN_PARTIAL_CODE,
            message=(
                f"PARTIAL: matched in {counts['dumps_matched']} of "
                f"{counts['dumps_scanned']} scanned dump(s) and clean in "
                f"{counts['dumps_clean']}. Partial coverage is the NORMAL shape "
                f"of a real signature across a process lifecycle, not a failure."
            ),
            severity=Severity.INFO,
            details={
                "dumps_matched": counts["dumps_matched"],
                "dumps_clean": counts["dumps_clean"],
            },
        ))

    if counts["dumps_unreadable"]:
        diagnostics.append(Diagnostic(
            code=YARA_SCAN_UNREADABLE_CODE,
            message=(
                f"{counts['dumps_unreadable']} of {counts['dumps_total']} dump(s) "
                f"could not be scanned at all. They are ROWS with "
                f"status={YARA_UNREADABLE!r} and no scan payload, so every rate "
                f"below is over dumps_scanned — never over dumps_total."
            ),
            severity=Severity.WARNING,
            details={
                "dumps": [r["dump_path"] for r in rows
                          if r["status"] == YARA_UNREADABLE],
            },
        ))

    if counts["dumps_truncated"]:
        diagnostics.append(Diagnostic(
            code=YARA_SCAN_TRUNCATED_CODE,
            message=(
                f"{counts['dumps_truncated']} dump(s) hit the max_matches cap, so "
                f"their match lists STOP at the cap and matches_total is a floor, "
                f"not a total. Pass max_matches=None for an uncapped census."
            ),
            severity=Severity.WARNING,
            details={
                "dumps": [r["dump_path"] for r in rows
                          if r["scan"] and r["scan"]["truncated"]],
            },
        ))

    if counts["dumps_zero_bytes"]:
        diagnostics.append(Diagnostic(
            code=YARA_SCAN_ZERO_BYTES_CODE,
            message=(
                f"{counts['dumps_zero_bytes']} dump(s) were opened but scanned "
                f"ZERO bytes: the view sized to 0, so the rules were never "
                f"compared against a single byte. Such a row is INCONCLUSIVE, "
                f"never clean — check the file is not empty and that the view "
                f"scanned (see each row's scan.view) is one these dumps have."
            ),
            severity=Severity.WARNING,
            details={
                "dumps": [r["dump_path"] for r in rows
                          if r["scan"] and not r["scan"]["scanned_bytes"]],
            },
        ))

    if counts["dumps_timed_out"]:
        diagnostics.append(Diagnostic(
            code=YARA_SCAN_TIMED_OUT_CODE,
            message=(
                f"{counts['dumps_timed_out']} dump(s) exhausted the "
                f"libyara timeout budget; the bytes in the affected chunk(s) "
                f"were NEVER scanned."
            ),
            severity=Severity.WARNING,
            details={
                "dumps": [r["dump_path"] for r in rows
                          if r["scan"] and r["scan"]["timed_out"]],
            },
        ))

    if counts["dumps_with_errors"]:
        diagnostics.append(Diagnostic(
            code=YARA_SCAN_ERRORS_CODE,
            message=(
                f"{counts['dumps_with_errors']} dump(s) reported per-chunk "
                f"errors (unreadable chunk, or an overlap too narrow for the "
                f"widest pattern). Read scan.errors on those rows: a match that "
                f"straddles such a boundary is simply not found."
            ),
            severity=Severity.WARNING,
            details={
                "errors": {r["dump_path"]: r["scan"]["errors"] for r in rows
                           if r["scan"] and r["scan"]["errors"]},
            },
        ))

    if not include_matches:
        # ALWAYS emitted in the count-only form, even on a clean or unscanned
        # result, because the omission is a property of the ANSWER and not of
        # what was found: a reader handed a row with no ``matches`` key has to
        # be told that this is a requested shape rather than a truncated
        # payload or an older version of the producer.
        #
        # The message splits on the cap for the reason the truncated diagnostic
        # above exists at all. Under a cap, a count-only ``matches_total`` is a
        # floor and the numbers a selectivity question wants ("how many
        # positions does this rule fire on?") are simply not in the payload —
        # and unlike the full form there is not even a match list whose length
        # betrays the cap. Uncapped, it is the honest census, and saying so
        # explicitly is what stops a cautious reader discounting a real number.
        capped = max_matches is not None
        diagnostics.append(Diagnostic(
            code=YARA_SCAN_COUNT_ONLY_CODE,
            message=(
                (
                    f"COUNT-ONLY under a max_matches={max_matches} cap: every "
                    f"count and degraded flag is present and the per-match "
                    f"lists were omitted, but each row's match_count STOPS at "
                    f"the cap, so matches_total ({counts['matches_total']}) is "
                    f"a FLOOR, not a census. Pass max_matches=None "
                    f"(--no-max-matches) for the honest total."
                ) if capped else (
                    f"COUNT-ONLY, uncapped: the per-match lists were omitted "
                    f"and every count and degraded flag is present, so "
                    f"matches_total ({counts['matches_total']}) is the full "
                    f"census. Nothing bounds the SCAN — libyara still finds "
                    f"every match — only the payload."
                )
                + " Scoring needs the lists: re-run without count-only to "
                  "feed score_detector_matches."
            ),
            severity=Severity.WARNING if capped else Severity.INFO,
            details={
                "matches_total": counts["matches_total"],
                "max_matches": max_matches,
                "matches_total_is_floor": capped,
            },
        ))
    return diagnostics


def scan_yara_rule(
    *,
    dump_paths: Sequence[str],
    rule_source: Optional[str] = None,
    rule_paths: Optional[Sequence[str]] = None,
    view: Optional[str] = None,
    max_matches: Optional[int] = DEFAULT_MAX_MATCHES,
    timeout_s: int = DEFAULT_TIMEOUT_S,
    overlap_bytes: int = 0,
    include_matches: bool = DEFAULT_INCLUDE_MATCHES,
    key_file: Optional[str] = None,
    passphrase: Optional[str] = None,
    kem_key_file: Optional[str] = None,
    key_material: Optional[Dict[str, Any]] = None,
    on_source: Optional[Callable[[Any], None]] = None,
) -> Dict[str, Any]:
    """Compile ONE YARA rule set and scan N dumps with it.

    The single implementation behind the CLI ``scan-yara`` command, the HTTP
    ``POST /api/scan/yara`` route, the MCP ``scan_yara_rule`` tool and
    ``memdiver.services.scan_yara_rule``.

    This closes MemDiver's own loop. ``export_key_pattern`` /
    ``export_pattern`` EMIT a signature; until now nothing could RUN one, so
    every emitted detector was unevaluated by construction — you could publish
    a rule and never learn whether it fires on the corpus it was derived from,
    let alone on a held-out one. Point this at the rule and the dumps and the
    answer is a census.

    Rules arrive as TEXT or as rule FILES, in exactly ONE of ``rule_source`` /
    ``rule_paths``, and never as a precompiled ``.yarc``: a compiled rule file
    is executable libyara bytecode, so loading one has the trust properties of
    importing a module (see :func:`engine.yara_scan.compile_rules`). Do not add
    such a form here either.

    The rule set is compiled ONCE and reused for every dump. That is the whole
    point of the engine's content-addressed rule cache — on a corpus sweep,
    recompiling per dump dominates the runtime — and it is also what makes the
    per-dump rows comparable: they were all produced by the same rules.

    Args:
        dump_paths: The dumps to scan. Rows come back in THIS order.
        rule_source: Inline YARA rule text. Mutually exclusive with
            *rule_paths*, with no precedence.
        rule_paths: Paths to ``.yar`` rule files, each compiled into its own
            namespace so two files may define the same rule name.
        view: Byte view to scan. ``None`` keeps each format's own default
            (``"raw"`` for raw dumps, ``"vas"`` for ``.msl``), so a mixed set
            is scanned in the coordinates each dump actually has.
        max_matches: Matches kept per dump; the row's ``scan.truncated`` says
            when the cap bit. Must be positive, or ``None`` for no cap at all
            (the engine refuses ``0`` rather than reading it as "unlimited").
        timeout_s: libyara budget, per chunk on the chunked strategy and once
            for the whole file on the filepath strategy.
        overlap_bytes: Bytes stitched between chunks so a straddling match is
            still seen whole. ``0`` means "size it from the rules'
            ``pattern_length`` meta", which is what an emitted rule carries.
        include_matches: Whether each scanned row carries its per-match LIST.
            ``True`` (the default, and the only previous behaviour) is
            byte-identical to before. ``False`` — the count-only census — drops
            the ``matches`` key from every row and marks it ``matches_omitted``,
            keeping every count and every flag: ``match_count`` per row,
            ``matches_total``, ``truncated``, ``timed_out``, ``errors``,
            ``scanned_bytes``, ``chunks``, ``strategy`` and the ``verdict`` are
            all identical to the full form's.

            This is an OUTPUT bound, not a scan bound, and the distinction
            matters: libyara still finds every match and the engine still
            builds every ``RuleMatch``, so count-only is no faster and saves no
            peak memory — it bounds only what is serialized. That is the part
            that had run away: a 64-byte-pad rule over an 8-dump corpus emits
            6.6M matches, each carrying up to 512 bytes of ``matched_hex``
            (352+ hex characters), for a 4.0 GB JSON. ``max_matches`` bounds
            MEMORY and never bounded the payload's per-match cost.

            It is deliberately ORTHOGONAL to ``max_matches``: neither implies
            the other. Asking for counts does not silently uncap the scan (that
            would change the cost of a request the caller sized on purpose) and
            a cap does not silently disable the counts. The consequence is that
            a count-only run UNDER a cap reports a floor, which is why it always
            carries the ``analysis.yara_scan.count_only`` diagnostic saying so —
            pass ``max_matches=None`` alongside it for the honest census.

            A count-only payload is not scorable: ``score_detector_matches``
            reads ``dumps[].scan.matches``.
        key_file / passphrase / kem_key_file / key_material: Decryption
            material for encrypted ``.msl`` containers.
        on_source: Called with each freshly opened source before anything is
            read from it; runs AFTER the locked-container guard below.

    Returns:
        A bare dict carrying ``verdict``, the ``rules`` that were compiled, the
        ``caps`` they ran under, ``counts``, one row per dump in the SUPPLIED
        order, and ``diagnostics``.

        Read ``verdict`` before any count — only ``"clean"`` is an absence;
        ``"inconclusive"`` and ``"not_scanned"`` claim NOTHING (see
        :data:`YARA_SCAN_VERDICTS`) — and read each row's ``status`` before its
        ``scan``, which is ``None`` on every unreadable row.

        With ``include_matches=False`` the shape is the same one key lighter:
        each scanned row's ``scan`` has NO ``matches`` key (see
        :func:`_yara_scan_payload` for why it is absent rather than empty) and
        carries ``matches_omitted: True`` instead. Everything else — including
        every number in ``counts`` — is unchanged.

    Raises:
        CapabilityError: INVALID_INPUT for zero or both rule forms and for the
            engine's own argument refusals (``yara.bad_max_matches``,
            ``yara.bad_overlap``, ``yara.rules_too_large``,
            ``yara.namespace_collision``, a libyara compile error);
            PRECONDITION for an empty ``dump_paths`` and for a missing
            ``yara-python`` (a BASE dependency, so its absence is a broken
            environment — the engine owns that message and it is deliberately
            not re-categorised here).
        FileNotFoundServiceError: when any supplied dump or rule file does not
            exist. Checked up front, so a typo is reported before N dumps are
            read.
        EncryptedDumpLockedError: for a locked encrypted container. Non-
            negotiable: a locked ``.msl`` reads back EMPTY rather than failing,
            so without the guard every locked dump would be reported as an
            honest zero-match scan — a silent false negative, and the exact
            class ``test_g9_producers_surface_locked_dump`` exists to prevent.
    """
    # Function-local so the ``app`` layer does not pull the engine's compute at
    # module import time (the repo-wide idiom; see ``locate_field_across_pairs``
    # above). Only the two keyword DEFAULTS are imported at module scope, since
    # those must resolve when this signature is built. ELAPSED_PRECISION is
    # shared with the key-location producers so ``elapsed_s`` rounds identically
    # across the whole family.
    from memdiver.engine.key_location import ELAPSED_PRECISION
    from memdiver.engine.yara_scan import (
        compile_rules,
        max_pattern_length,
        measure_hex_string_widths,
        pattern_exceeds_scan_limit,
        regexp_scan_limit,
        rule_names,
        scan_source,
    )

    # Exactly one rule form, named by BOTH names in the refusal. No precedence:
    # silently preferring one would mean a caller who set the wrong field gets a
    # complete, confident census produced by rules they did not intend.
    if (rule_source is None) == (rule_paths is None):
        raise CapabilityError(
            "scan_yara_rule() takes exactly ONE of rule_source= (inline rule "
            "text) or rule_paths= (.yar files); "
            + ("both were supplied" if rule_source is not None else "neither was")
            + ". There is no precedence between them.",
            category=ErrorCategory.INVALID_INPUT,
        )

    paths = [Path(p).expanduser() for p in dump_paths]
    if not paths:
        raise CapabilityError(
            "Need at least 1 dump to scan, got 0",
            category=ErrorCategory.PRECONDITION,
        )
    rule_files = [Path(p).expanduser() for p in (rule_paths or ())]
    # Existence over BOTH the dumps and the rule files, up front, so a mistyped
    # path is a NOT_FOUND rather than eight scans followed by one. Same posture
    # as ``locate_key`` / ``locate_field_across_pairs``.
    missing = [str(p) for p in [*paths, *rule_files] if not p.exists()]
    if missing:
        raise FileNotFoundServiceError(f"File not found: {', '.join(missing)}")

    # ONE compile for N dumps. Every ``CapabilityError`` this can raise — a
    # missing yara-python, oversized rule text, a namespace collision, a libyara
    # syntax error — propagates verbatim, so all four surfaces report a bad rule
    # in the engine's own words.
    if rule_source is not None:
        rules = compile_rules(source=rule_source)
        intake = YARA_INTAKE_SOURCE
    else:
        rules = compile_rules(paths=rule_files)
        intake = YARA_INTAKE_PATHS
    compiled_names = list(rule_names(rules))

    # How wide is the widest WILDCARD pattern in this rule set, and will the
    # installed libyara actually verify something that wide?
    #
    # This is not a nicety. A hex string containing '??' compiles to a regexp,
    # and libyara verifies a regexp outward from one chosen atom with each
    # direction clamped to YR_RE_SCAN_LIMIT -- a constant that yara-python
    # 4.5.3/4.5.4 regressed from 4096 to 1024. Past the clamp libyara reports
    # NO MATCH, with no error and no warning, for a pattern that is present in
    # the data byte for byte. Scanning with such a rule and calling the result
    # "clean" is a false all-clear, so the width has to be known BEFORE the
    # zeros are interpreted.
    #
    # TWO sources, because neither alone covers both kinds of rule set:
    #
    # * ``max_pattern_length`` reads the ``pattern_length`` meta, which only
    #   rules MemDiver emitted carry. Authoritative when present.
    # * ``measure_hex_string_widths`` measures the rule TEXT, which is what a
    #   third-party ``.yar`` gives us. Without it, a hand-written rule with a
    #   2 KiB wildcard pattern would be waved through as "no meta, assume
    #   fine" -- reopening the hole for exactly the rules MemDiver did not
    #   write.
    #
    # The wider of the two wins, and ``unmeasured`` counts the blocks whose
    # syntax the measurer declines to parse; together with an absent meta that
    # is the "we do not know" state, reported as its own diagnostic rather
    # than resolved in either direction.
    declared_width = max_pattern_length(rules)
    if rule_source is not None:
        rule_text = rule_source
        unmeasured = 0
    else:
        # Re-read rather than thread the text out of ``compile_rules``: the
        # files are already known to exist (checked above) and a rule file is
        # kilobytes. An unreadable one cannot have been compiled, but the read
        # is guarded anyway so a race degrades to "unknown width" instead of
        # taking down a scan that libyara already accepted.
        chunks: List[str] = []
        unmeasured = 0
        for rule_file in rule_files:
            try:
                chunks.append(rule_file.read_text(errors="replace"))
            except OSError as exc:
                logger.warning(
                    "%s: could not re-read rule file to measure its pattern "
                    "widths (%s); width will be reported as unknown.",
                    rule_file, exc)
                unmeasured += 1
        rule_text = "\n".join(chunks)
    measured_widths, text_unmeasured = measure_hex_string_widths(rule_text)
    unmeasured += text_unmeasured
    # Does this rule set contain a WILDCARDED hex string at all? The limit
    # clamps libyara's regexp verification, and a wildcard-free hex string
    # compiles to a literal, which is not clamped (verified: an 8 KiB literal
    # matches fine). So the declared meta may only be believed once we have
    # seen a wildcard somewhere -- otherwise a fully-static 2 KiB pattern,
    # which is a perfectly good rule, gets flagged as dead. The measured
    # widths already carry that exemption (they skip literal blocks); the meta
    # does not, because ``pattern_length`` describes the window's width and
    # says nothing about whether any byte of it is volatile.
    has_wildcard_string = bool(measured_widths) or unmeasured > 0
    candidate_widths = [w for w in measured_widths if w]
    if has_wildcard_string and declared_width:
        candidate_widths.append(declared_width)
    widest_pattern = max(candidate_widths) if candidate_widths else None
    scan_limit = regexp_scan_limit()
    exceeds_scan_limit = pattern_exceeds_scan_limit(widest_pattern)
    # "Unknown" means we found no width we trust AND something was there we
    # could not measure. A rule set of pure literals yields no widths at all
    # and is NOT unknown: the verification limit does not apply to literals.
    width_unknown = widest_pattern is None and unmeasured > 0

    def _observe(source: Any) -> None:
        # FIRST, before a single byte is read. A locked encrypted dump reads
        # back EMPTY instead of raising, so this is the difference between "we
        # could not open your container" and N confident zero-match rows over
        # bytes nobody decrypted.
        _raise_if_locked(source)
        if on_source is not None:
            on_source(source)

    km = _resolve_key_material(key_material, key_file, passphrase, kem_key_file)
    started = time.perf_counter()
    rows: List[Dict[str, Any]] = []

    for path in paths:
        try:
            with open_dump_source(str(path), km) as source:
                _observe(source)
                result = scan_source(
                    source,
                    rules,
                    view=view,
                    overlap_bytes=overlap_bytes,
                    max_matches=max_matches,
                    timeout_s=timeout_s,
                )
        except (OSError, ValueError) as exc:
            # NARROW ON PURPOSE, exactly as ``locate_key_across_dumps``'s own
            # handler is. ``EncryptedDumpLockedError`` is a ``CapabilityError``
            # and neither an ``OSError`` nor a ``ValueError``, so it propagates
            # straight through here; widening this tuple to ``Exception`` would
            # silently convert a forgotten key into N clean scans. The engine's
            # argument refusals (bad overlap, bad max_matches) propagate for the
            # same reason: they are a mistake in the request, not a bad dump.
            logger.warning(
                "%s: unreadable while scanning with YARA (%s); claiming nothing"
                " about this dump.", path, exc)
            rows.append(_yara_scan_row(
                path, status=YARA_UNREADABLE, detail=str(exc)))
            continue
        # ``_yara_scan_payload`` returns ``result.to_dict()`` UNTOUCHED in the
        # default form, so the shaping hook costs the historical payload
        # nothing — not even a copy.
        rows.append(_yara_scan_row(
            path, status=YARA_SCANNED,
            scan=_yara_scan_payload(
                result.to_dict(), include_matches=include_matches)))

    scanned = [r for r in rows if r["status"] == YARA_SCANNED]
    matched = [r for r in scanned if r["scan"]["match_count"]]
    # A zero-match scan is only "clean" when the whole view was actually
    # covered; a timed-out or erroring one is INCONCLUSIVE. See
    # :func:`_yara_row_degraded` — this split is the silent-miss guard.
    zero_match = [r for r in scanned if not r["scan"]["match_count"]]
    if exceeds_scan_limit:
        # The SECOND way a zero can be unproven, and it is not per-dump like
        # the first: nothing is wrong with these dumps or with how much of them
        # we read: the RULE cannot fire, so every zero in the set is
        # meaningless at once. Folding even one such row into ``dumps_clean``
        # would let a rule that matches nothing anywhere report an all-clear
        # over a fully-scanned corpus -- the worst shape of this bug, because
        # every coverage signal reads perfect.
        #
        # A ``matched`` row is left alone deliberately. ``widest_pattern`` is a
        # MAXIMUM over the set, so a mixed rule file can hold one over-limit
        # pattern and one that is fine; the fine one's hits are real. Only the
        # zeros are in doubt.
        clean = []
        inconclusive = list(zero_match)
    else:
        clean = [r for r in zero_match if not _yara_row_degraded(r["scan"])]
        inconclusive = [r for r in zero_match if _yara_row_degraded(r["scan"])]

    counts = {
        "dumps_total": len(rows),
        "dumps_scanned": len(scanned),
        "dumps_unreadable": len(rows) - len(scanned),
        "dumps_matched": len(matched),
        "dumps_clean": len(clean),
        "dumps_inconclusive": len(inconclusive),
        # The degraded-state census, kept as counts of its own rather than
        # inferred from the verdict: a dump can match AND have timed out, in
        # which case its match list is real but incomplete.
        "dumps_truncated": sum(1 for r in scanned if r["scan"]["truncated"]),
        "dumps_timed_out": sum(1 for r in scanned if r["scan"]["timed_out"]),
        "dumps_with_errors": sum(1 for r in scanned if r["scan"]["errors"]),
        # The quiet third degraded channel: a row that was opened and handed to
        # the scanner but whose view sized to 0. It reports neither a timeout
        # nor an error, so it is counted here explicitly rather than inferred
        # from the absence of the other two.
        "dumps_zero_bytes": sum(
            1 for r in scanned if not r["scan"]["scanned_bytes"]),
        # A FLOOR when dumps_truncated is non-zero, which is what that count is
        # there to tell you.
        "matches_total": sum(r["scan"]["match_count"] for r in scanned),
        "scanned_bytes": sum(r["scan"]["scanned_bytes"] for r in scanned),
    }

    if matched:
        verdict = YARA_MATCHED
    elif clean and not inconclusive:
        verdict = YARA_CLEAN
    elif scanned:
        # Something was read, nothing matched, and at least one of the zeros is
        # unproven. Reporting "clean" here is the all-clear-over-unscanned-bytes
        # error; reporting "not_scanned" would be equally wrong, because bytes
        # WERE compared.
        verdict = YARA_INCONCLUSIVE
    else:
        verdict = YARA_NOT_SCANNED

    return {
        "verdict": verdict,
        "intake": intake,
        "view": view,
        "rules": {
            "names": compiled_names,
            "count": len(compiled_names),
            # Echoed as SUPPLIED (not resolved) so a caller can see which files
            # it named; the compiled identities are ``names`` above.
            "paths": [str(p) for p in rule_files],
            # The widest pattern the rules declare, i.e. exactly the width a
            # chunk overlap has to cover. ``None`` when the rules carry no
            # ``pattern_length`` meta — which is itself the signal that the
            # automatic overlap had nothing to size itself from.
            "max_pattern_length": declared_width,
            # The widest wildcard pattern actually in the set, from the meta or
            # measured off the rule text, and what the installed libyara will
            # verify. ``exceeds_scan_limit`` true means the rule set matches
            # nothing at all and every zero above is unproven.
            "widest_pattern_length": widest_pattern,
            "scan_limit": scan_limit,
            "exceeds_scan_limit": exceeds_scan_limit,
            "pattern_width_unknown": width_unknown,
        },
        "caps": {
            "max_matches": max_matches,
            "timeout_s": timeout_s,
            "overlap_bytes": overlap_bytes,
        },
        "counts": counts,
        "dumps": rows,
        "elapsed_s": round(time.perf_counter() - started, ELAPSED_PRECISION),
        "diagnostics": [
            d.to_dict() for d in _yara_scan_diagnostics(
                rows,
                verdict=verdict,
                counts=counts,
                rule_labels=compiled_names,
                # The request's shape, so the count-only form can say whether
                # its matches_total is a census or a floor.
                include_matches=include_matches,
                max_matches=max_matches,
                widest_pattern=widest_pattern,
                scan_limit=scan_limit,
                exceeds_scan_limit=exceeds_scan_limit,
                width_unknown=width_unknown,
            )
        ],
    }

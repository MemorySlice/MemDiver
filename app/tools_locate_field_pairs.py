"""``locate_field_across_pairs`` ((dump, pcap) pairing).

Moved verbatim out of :mod:`memdiver.app.tools_pipeline` (move-only split, H12).
Still importable from ``memdiver.app.tools_pipeline``, which re-exports every
name defined here. A test that patches a name THIS module looks up must patch
``memdiver.app.tools_locate_field_pairs``, not the facade.
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import (
    Any,
    Callable,
    Dict,
    List,
    Mapping,
    NamedTuple,
    Optional,
    Sequence,
    Tuple,
)

from memdiver.core.service_errors import (
    CapabilityError,
    ErrorCategory,
    FileNotFoundServiceError,
)
from memdiver.core.service_result import Diagnostic, Severity
from memdiver.engine.key_location import DEFAULT_MAX_KEY_OFFSETS

from ._pipeline_common import _raise_if_locked
from .tools_brute_force import _validate_pcap_caps
from .tools_export_pattern import _resolve_key_material
from .tools_locate_key import _locate_key_payload, _needle_from_pcap_field


#: The keys ONE explicit ``pairs`` entry may carry. ``client_random`` is the
#: only optional one and does exactly the job it does in ``pcap_field``: it
#: picks one session out of a capture that holds several.
PCAP_PAIR_KEYS = ("dump_path", "pcap_path", "client_random")

#: How a pair's capture was arrived at. ``"unpaired"`` is a VALUE here, not an
#: absence: a dump whose capture could not be found is a row, because dropping
#: it would shrink the denominator every ratio in the result is computed over.
PAIRING_EXPLICIT = "explicit"
PAIRING_DISCOVERED = "discovered"
PAIRING_UNPAIRED = "unpaired"
PAIRINGS = (PAIRING_EXPLICIT, PAIRING_DISCOVERED, PAIRING_UNPAIRED)

#: What HAPPENED to a pair, three-valued for the same reason
#: :attr:`engine.key_location.DumpKeyLocation.status` is:
#:
#: * ``"searched"`` — a needle was resolved and the dump was read. ``location``
#:   is non-NULL and carries the honest per-dump verdict.
#: * ``"unpaired"`` — no capture belongs to this dump, so there was no needle to
#:   search for. ``location`` is NULL.
#: * ``"field_unresolved"`` — a capture was found but it does not yield the
#:   requested field (no session, no such id, or the id is not searchable).
#:   ``location`` is NULL.
#:
#: The last two are the whole point of the type. A pair that was never searched
#: rendered as a zero-hit row is an absence claim over bytes nobody read.
PAIR_SEARCHED = "searched"
PAIR_UNPAIRED = "unpaired"
PAIR_FIELD_UNRESOLVED = "field_unresolved"
PAIR_STATUSES = (PAIR_SEARCHED, PAIR_UNPAIRED, PAIR_FIELD_UNRESOLVED)

#: The field every real pairing hunt starts from: the ClientHello random is 32
#: bytes, unique per handshake, and present in every TLS version, which makes it
#: the one field that is both a usable needle and guaranteed to exist.
DEFAULT_PAIR_FIELD_ID = "client_random"

LOCATE_PAIRS_UNPAIRED_CODE = "analysis.locate_field_pairs.unpaired"
LOCATE_PAIRS_FIELD_UNRESOLVED_CODE = "analysis.locate_field_pairs.field_unresolved"
LOCATE_PAIRS_NOT_SEARCHED_CODE = "analysis.locate_field_pairs.not_searched"
LOCATE_PAIRS_ABSENT_CODE = "analysis.locate_field_pairs.absent"
LOCATE_PAIRS_PARTIAL_CODE = "analysis.locate_field_pairs.partial"
LOCATE_PAIRS_OFFSET_DRIFT_CODE = "analysis.locate_field_pairs.offset_drift"
LOCATE_PAIRS_SHARED_CAPTURE_CODE = "analysis.locate_field_pairs.shared_capture"


class _PcapPair(NamedTuple):
    """One ``(dump, capture)`` pairing, however it was arrived at.

    The single internal shape both input forms normalise into, so the search
    loop below cannot behave differently for an explicit pair than for a
    discovered one. ``pcap_path`` is ``""`` exactly when ``pairing`` is
    ``"unpaired"``.
    """

    dump_path: str
    pcap_path: str
    client_random: str
    pairing: str
    capture_status: str


def _normalise_explicit_pairs(
    pairs: Sequence[Mapping[str, str]],
) -> List[_PcapPair]:
    """Validate the explicit ``pairs`` form into :class:`_PcapPair` records.

    Every entry is checked BEFORE anything is read, so a typo in pair 9 is
    reported instead of arriving after eight dumps have been swept. An unknown
    key is refused by name rather than ignored, mirroring
    :func:`_needle_from_pcap_field`'s guard over :data:`PCAP_FIELD_KEYS`: a
    misspelt ``pcap`` silently dropped would leave the pair looking unpaired,
    which reads as a finding about the corpus rather than a mistake in the
    request.

    ``capture_status`` is ``"supplied"`` on this path — the caller asserted the
    pairing, so there is no probe whose three-state verdict could be reported.
    """
    normalised: List[_PcapPair] = []
    for index, entry in enumerate(pairs):
        if not isinstance(entry, Mapping):
            raise CapabilityError(
                f"pairs[{index}] is {type(entry).__name__}, expected a mapping "
                f"{{'dump_path': ..., 'pcap_path': ...}}",
                category=ErrorCategory.INVALID_INPUT,
            )
        unknown = [key for key in entry if key not in PCAP_PAIR_KEYS]
        if unknown:
            raise CapabilityError(
                f"pairs[{index}] has unknown key(s) {sorted(unknown)}; expected "
                f"{list(PCAP_PAIR_KEYS)} (client_random optional)",
                category=ErrorCategory.INVALID_INPUT,
            )
        dump_path = str(entry.get("dump_path") or "").strip()
        pcap_path = str(entry.get("pcap_path") or "").strip()
        missing = [name for name, value in
                   (("dump_path", dump_path), ("pcap_path", pcap_path))
                   if not value]
        if missing:
            raise CapabilityError(
                f"pairs[{index}] is missing required key(s) {missing}; each "
                f"pair takes {{'dump_path': ..., 'pcap_path': ..., "
                f"'client_random': <optional>}}",
                category=ErrorCategory.INVALID_INPUT,
            )
        normalised.append(_PcapPair(
            dump_path=dump_path,
            pcap_path=pcap_path,
            client_random=str(entry.get("client_random") or "").strip(),
            pairing=PAIRING_EXPLICIT,
            capture_status="supplied",
        ))
    return normalised


def _discover_pcap_pairs(dump_paths: Sequence[str]) -> List[_PcapPair]:
    """Let each dump find its OWN capture, via the run-discovery walker.

    The pairing this producer exists for: N dumps go in, and each comes back
    matched to the capture of the run it belongs to — not to one capture chosen
    for all of them. The probe is
    :meth:`core.discovery.RunDiscovery.find_capture_for`, i.e. the SAME
    ``_find_capture`` the dataset scanner uses, so a dump and its run can never
    disagree about which capture is theirs.

    A dump with no capture becomes a ``"unpaired"`` record rather than being
    dropped. ``capture_status`` carries the walker's own three-state verdict, so
    ``"absent"`` (there is no capture here) stays distinguishable from
    ``"unreadable"`` (there is one and we could not use it) — a zero-byte
    ``traffic.pcap`` is a corpus defect, not a corpus fact.
    """
    # Function-local, matching every other engine/core import in this module.
    from memdiver.core.discovery import RunDiscovery

    pairs: List[_PcapPair] = []
    for dump_path in dump_paths:
        capture, status = RunDiscovery.find_capture_for(dump_path)
        if capture is None or status != "present":
            pairs.append(_PcapPair(
                dump_path=dump_path,
                pcap_path="" if capture is None else str(capture),
                client_random="",
                pairing=PAIRING_UNPAIRED,
                capture_status=status,
            ))
            continue
        pairs.append(_PcapPair(
            dump_path=dump_path,
            pcap_path=str(capture),
            client_random="",
            pairing=PAIRING_DISCOVERED,
            capture_status=status,
        ))
    return pairs


def _resolve_pair_inputs(
    pairs: Optional[Sequence[Mapping[str, str]]],
    dump_paths: Optional[Sequence[str]],
) -> Tuple[List[_PcapPair], str]:
    """Take EXACTLY ONE of the two input forms and normalise it.

    The same discipline — and for the same reason — as
    :func:`_resolve_key_needle`'s exactly-one-of guard. There is deliberately no
    precedence: a caller sending ``pairs`` together with ``dump_paths`` believes
    something specific about which capture each dump will be matched against,
    and honouring one of them silently would produce a fully-populated,
    confident census against the wrong captures. Refusing costs one round trip.

    Returns ``(pairs, mode)`` where mode is ``"explicit"`` or ``"discovery"``.
    """
    supplied = [name for name, value in
                (("pairs", pairs), ("dump_paths", dump_paths))
                if value is not None]
    if len(supplied) != 1:
        raise CapabilityError(
            f"Supply exactly ONE of ['pairs', 'dump_paths']; got "
            f"{supplied or 'none'}. 'pairs' names the capture for each dump "
            f"explicitly; 'dump_paths' lets each dump discover its own run's "
            f"capture. There is no precedence between them on purpose: the two "
            f"forms disagreeing about a pairing would yield a confident census "
            f"read from the wrong capture.",
            category=ErrorCategory.INVALID_INPUT,
        )
    if pairs is not None:
        if not pairs:
            raise CapabilityError(
                "Need at least 1 (dump, pcap) pair to search, got 0",
                category=ErrorCategory.PRECONDITION,
            )
        return _normalise_explicit_pairs(pairs), "explicit"
    resolved = list(dump_paths or [])
    if not resolved:
        raise CapabilityError(
            "Need at least 1 dump to search, got 0",
            category=ErrorCategory.PRECONDITION,
        )
    return _discover_pcap_pairs(resolved), "discovery"


def _pair_row(
    pair: _PcapPair,
    *,
    field_id: str,
    status: str,
    needle_hex: str = "",
    detail: str = "",
    location: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Assemble ONE pair row, with the status/location biconditional enforced.

    ``location`` is non-NULL if and ONLY IF ``status == "searched"``. That is the
    same invariant :meth:`engine.key_location.DumpKeyLocation.__post_init__`
    enforces over ``status`` / ``present``, lifted one level up: a ``location``
    on an unsearched pair is a census over bytes nobody read, and a NULL one on
    a searched pair is a row that contributes to neither a presence nor an
    absence in the consumer that renders it.

    Unlike :func:`_locate_key_payload`, this DOES echo ``needle_hex``. The
    contrast is deliberate and is the same distinction ``export_key_pattern``
    draws when it refuses the ``pcap_field`` form: a handshake field is public
    wire material, so disclosing it in a ticket or an agent transcript leaks
    nothing, and it is the one value that makes the row reproducible — without
    it a reader cannot tell whether two pairs searched for the same bytes.
    ``""`` means no needle was resolved, never "the empty needle".
    """
    if status not in PAIR_STATUSES:
        raise ValueError(
            "unknown pair status " + repr(status) + "; expected one of "
            + ", ".join(repr(s) for s in PAIR_STATUSES))
    if (status == PAIR_SEARCHED) != (location is not None):
        raise ValueError(
            "pair status " + repr(status) + " contradicts location "
            + ("present" if location is not None else "NULL") + " for "
            + repr(pair.dump_path))
    return {
        "dump_path": pair.dump_path,
        "dump_name": Path(pair.dump_path).name,
        "pcap_path": pair.pcap_path,
        "pairing": pair.pairing,
        "capture_status": pair.capture_status,
        "field_id": field_id,
        "needle_hex": needle_hex,
        "status": status,
        "detail": detail,
        "location": location,
    }


def _locate_field_pairs_diagnostics(
    rows: Sequence[Dict[str, Any]],
    *,
    verdict: str,
    field_id: str,
    pairs_present: int,
    pairs_absent: int,
    captures: Sequence[str],
    first_offsets: Sequence[int],
) -> List[Diagnostic]:
    """The honest qualifications on one paired-field search.

    Every one is a QUALIFICATION, not an error, exactly as in
    :func:`_locate_key_diagnostics`: the census is already computed and the
    caller is entitled to it. What these encode is the gap between the verdict
    and what the pairing actually supports.
    """
    diagnostics: List[Diagnostic] = []
    total = len(rows)

    unpaired = [r for r in rows if r["status"] == PAIR_UNPAIRED]
    if unpaired:
        diagnostics.append(Diagnostic(
            code=LOCATE_PAIRS_UNPAIRED_CODE,
            message=(
                f"{len(unpaired)} of {total} dump(s) have no capture to take a "
                f"needle from ("
                + "; ".join(
                    f"{r['dump_name']}: {r['capture_status']}"
                    for r in unpaired[:5])
                + f"). They were never searched, so their content is UNKNOWN "
                f"for {field_id!r} — not absent."
            ),
            severity=Severity.WARNING,
            details={
                "pairs_unpaired": len(unpaired),
                "pairs_total": total,
                "capture_statuses": {
                    r["dump_path"]: r["capture_status"] for r in unpaired
                },
            },
        ))

    unresolved = [r for r in rows if r["status"] == PAIR_FIELD_UNRESOLVED]
    if unresolved:
        diagnostics.append(Diagnostic(
            code=LOCATE_PAIRS_FIELD_UNRESOLVED_CODE,
            message=(
                f"{len(unresolved)} of {total} pair(s) have a capture that "
                f"yields no usable {field_id!r} ("
                + "; ".join(
                    f"{r['dump_name']}: {r['detail']}" for r in unresolved[:3])
                + "). Their needle_hex is empty and no search was run, so these "
                "are not absences."
            ),
            severity=Severity.WARNING,
            details={
                "pairs_field_unresolved": len(unresolved),
                "pairs_total": total,
                "details": {r["dump_path"]: r["detail"] for r in unresolved},
            },
        ))

    if verdict == "not_searched":
        diagnostics.append(Diagnostic(
            code=LOCATE_PAIRS_NOT_SEARCHED_CODE,
            message=(
                f"NOTHING was searched: none of the {total} pair(s) produced "
                f"both a needle and a readable dump. This result claims no "
                f"presence and no absence — fix the pairing before reading it "
                f"as a finding."
            ),
            severity=Severity.WARNING,
            details={"pairs_total": total},
        ))
    elif verdict == "absent":
        diagnostics.append(Diagnostic(
            code=LOCATE_PAIRS_ABSENT_CODE,
            message=(
                f"Each searched dump was read for the {field_id!r} of ITS OWN "
                f"capture, and none of the {pairs_absent} contains it. That is "
                f"a measured absence over a known denominator, not a failure "
                f"to look."
            ),
            severity=Severity.INFO,
            details={"pairs_absent": pairs_absent},
        ))
    elif pairs_absent:
        diagnostics.append(Diagnostic(
            code=LOCATE_PAIRS_PARTIAL_CODE,
            message=(
                f"{field_id!r} survives in {pairs_present} of the "
                f"{pairs_present + pairs_absent} searched dump(s) and is "
                f"provably absent from {pairs_absent}. Partial survival is the "
                f"normal shape of a real value across a process lifecycle — "
                f"the absent dumps are evidence, not a shortfall."
            ),
            severity=Severity.INFO,
            details={
                "pairs_present": pairs_present,
                "pairs_absent": pairs_absent,
                "present_dumps": [
                    r["dump_path"] for r in rows
                    if r["location"] and r["location"]["verdict"] == "found"
                ],
            },
        ))

    distinct_captures = sorted({c for c in captures if c})
    if len(distinct_captures) == 1 and total > 1:
        diagnostics.append(Diagnostic(
            code=LOCATE_PAIRS_SHARED_CAPTURE_CODE,
            message=(
                f"All {total} pair(s) resolved to the SAME capture "
                f"({Path(distinct_captures[0]).name}), so this is one session's "
                f"{field_id!r} traced across N dumps — not N independently "
                f"paired sessions. The per-dump verdicts are still per-dump; "
                f"only the needle is shared."
            ),
            severity=Severity.INFO,
            details={"capture": distinct_captures[0], "pairs_total": total},
        ))

    if len(set(first_offsets)) > 1:
        diagnostics.append(Diagnostic(
            code=LOCATE_PAIRS_OFFSET_DRIFT_CODE,
            message=(
                f"The field sits at DIFFERENT offsets across the "
                f"{len(first_offsets)} dump(s) that hold it "
                f"({sorted(set(first_offsets))}). No single offset "
                f"generalises, so an offset-based rule derived from one of "
                f"them will not locate it in the others."
            ),
            severity=Severity.INFO,
            details={
                "first_offsets": {
                    r["dump_path"]: r["location"]["first_offset"]
                    for r in rows
                    if r["location"] and r["location"]["first_offset"] is not None
                },
            },
        ))
    return diagnostics


def locate_field_across_pairs(
    *,
    pairs: Optional[Sequence[Dict[str, str]]] = None,
    dump_paths: Optional[Sequence[str]] = None,
    field_id: str = DEFAULT_PAIR_FIELD_ID,
    view: Optional[str] = None,
    max_offsets: int = DEFAULT_MAX_KEY_OFFSETS,
    pcap_max_records: Optional[int] = None,
    pcap_max_challenges: Optional[int] = None,
    key_file: Optional[str] = None,
    passphrase: Optional[str] = None,
    kem_key_file: Optional[str] = None,
    key_material: Optional[Dict[str, Any]] = None,
    on_source: Optional[Callable[[Any], None]] = None,
) -> Dict[str, Any]:
    """Search N dumps for a handshake field, each dump taking it from ITS OWN capture.

    The single implementation behind the CLI ``locate-field-pairs`` command, the
    HTTP ``POST /api/pcaps/locate-field`` route, the MCP
    ``locate_field_across_pairs`` tool and
    ``memdiver.services.locate_field_across_pairs``.

    :func:`locate_key` already searches N dumps — for ONE needle. That is the
    right question when a single session is under investigation and the wrong
    one for a corpus: 40 runs of the same client each negotiated their own
    handshake, so "is *this* client random in these 400 dumps" answers about 39
    runs it was never in. This producer asks the question that scales instead:
    *for each dump, is the ``field_id`` of the capture that belongs to that dump
    present in it, and where?* The needle varies per pair; the verdict is over
    the pairs.

    Supply the pairing in exactly ONE of two forms:

    * ``pairs`` — explicit: ``[{"dump_path": ..., "pcap_path": ...,
      "client_random": <optional>}, ...]``. The caller asserts each pairing, and
      ``client_random`` picks a session when a capture holds several.
    * ``dump_paths`` — discovery: each dump finds the capture of the run it
      lives in, via :meth:`core.discovery.RunDiscovery.find_capture_for` (the
      same ``_find_capture`` probe the dataset scanner uses:
      ``meta.capture``, then ``run_data/traffic.pcap*``, then a capture sitting
      beside the dumps).

    Both forms is INVALID_INPUT with no precedence — see
    :func:`_resolve_pair_inputs`.

    NO KEY LOG IS READ. That is the point of the capability, and it is what
    separates it from ``app.pipeline.corpus_pcap_runner.prove_run`` (which stays
    keylog-driven): the needle comes off the wire, so the search works on a
    corpus that ships captures but no ground truth. Only ``searchable`` fields
    are accepted, and that gate is C2's — a short field or a wire-encoding
    artifact matches everywhere, so a hit on one carries no information.

    Nothing is PERSISTED, for the same reason :func:`locate_key` persists
    nothing: the only table this would fit holds ORACLE-CONFIRMED hits, and a
    handshake field found in memory is a location, not a confirmation.

    Returns:
        A bare dict carrying ``verdict``, ``counts``, one row per pair in the
        SUPPLIED (or discovered) order, and ``diagnostics``. Read ``verdict``
        before any count: ``"not_searched"`` claims NOTHING.

        Each row carries ``pairing`` (``"explicit"`` / ``"discovered"`` /
        ``"unpaired"``), ``capture_status``, the resolved ``needle_hex``, a
        three-valued ``status`` (see :data:`PAIR_STATUSES`) and — only when that
        status is ``"searched"`` — a ``location`` block in exactly
        :func:`locate_key`'s shape, over that one dump.

    Raises:
        CapabilityError: INVALID_INPUT for zero or both input forms and for a
            malformed ``pairs`` entry; PRECONDITION for an empty sequence.
        FileNotFoundServiceError: when any supplied dump — or any explicitly
            paired capture — does not exist. Checked up front, so a typo is
            reported before N dumps are swept.
        EncryptedDumpLockedError: for a locked encrypted container; every
            answer in the set would otherwise be a confident absence over bytes
            nobody decrypted.
    """
    # Function-local so the ``app`` layer does not pull ``engine`` at module
    # import time (the repo-wide idiom; see ``locate_key``). ELAPSED_PRECISION
    # is imported rather than re-literalled so this producer's ``elapsed_s``
    # rounds exactly as every per-pair ``location.elapsed_s`` inside it does.
    from memdiver.engine.key_location import (
        ELAPSED_PRECISION,
        locate_key_across_dumps,
    )

    _validate_pcap_caps(pcap_max_records, pcap_max_challenges)
    resolved_field_id = field_id.strip()
    if not resolved_field_id:
        raise CapabilityError(
            "Empty field_id; name the handshake field to search for (browse "
            "them with inspect_pcap(include_fields=True))",
            category=ErrorCategory.INVALID_INPUT,
        )
    pair_records, mode = _resolve_pair_inputs(pairs, dump_paths)

    # Existence up front, over BOTH sides of every pair, so a mistyped path is
    # a NOT_FOUND rather than eight sweeps followed by one. Same posture as
    # ``locate_key``; a discovered capture is skipped here because the walker
    # already classified it (an "unreadable" one becomes an unpaired row).
    missing = [p.dump_path for p in pair_records
               if not Path(p.dump_path).expanduser().exists()]
    missing += [p.pcap_path for p in pair_records
                if p.pairing == PAIRING_EXPLICIT
                and not Path(p.pcap_path).expanduser().exists()]
    if missing:
        raise FileNotFoundServiceError(f"File not found: {', '.join(missing)}")

    def _observe(source: Any) -> None:
        # A locked encrypted dump reads back EMPTY, which would otherwise be
        # reported as a confident absence in every locked dump.
        _raise_if_locked(source)
        if on_source is not None:
            on_source(source)

    km = _resolve_key_material(key_material, key_file, passphrase, kem_key_file)
    started = time.perf_counter()
    rows: List[Dict[str, Any]] = []
    # Memoised per CALL, not globally: N dumps of one run share one capture, and
    # ``inspect_pcap(include_fields=True)`` re-reads the file every time, so
    # without this a 10-dump run parses the same 6 KB capture ten times. The key
    # includes the session selector because two pairs may legitimately name
    # different sessions of the SAME capture.
    needles: Dict[Tuple[str, str], Any] = {}

    for pair in pair_records:
        if pair.pairing == PAIRING_UNPAIRED:
            rows.append(_pair_row(
                pair, field_id=resolved_field_id, status=PAIR_UNPAIRED,
                detail=(
                    f"no capture for this dump's run "
                    f"(capture_status={pair.capture_status})"),
            ))
            continue

        cache_key = (str(Path(pair.pcap_path).expanduser()), pair.client_random)
        if cache_key not in needles:
            request = {"pcap_path": pair.pcap_path, "field_id": resolved_field_id}
            if pair.client_random:
                request["client_random"] = pair.client_random
            try:
                needles[cache_key] = _needle_from_pcap_field(
                    request,
                    pcap_max_records=pcap_max_records,
                    pcap_max_challenges=pcap_max_challenges,
                )
            except CapabilityError as exc:
                # CAUGHT, not propagated. One capture that lacks the field is a
                # fact about that pair; raising would discard the census for
                # every other pair in the set, which is the same
                # all-or-nothing failure the three-valued row model exists to
                # avoid. The resolver's own message is carried through verbatim
                # so the remedy (a different field_id, a client_random
                # selector) reads identically to ``locate_key``'s.
                needles[cache_key] = exc
        cached = needles[cache_key]
        if isinstance(cached, CapabilityError):
            rows.append(_pair_row(
                pair, field_id=resolved_field_id,
                status=PAIR_FIELD_UNRESOLVED, detail=str(cached),
            ))
            continue

        needle, resolved_id, session_random = cached
        result = locate_key_across_dumps(
            [pair.dump_path],
            needle,
            view=view,
            key_material=km,
            max_offsets=max_offsets,
            on_source=_observe,
        )
        rows.append(_pair_row(
            pair, field_id=resolved_field_id, status=PAIR_SEARCHED,
            needle_hex=needle.hex(),
            location=_locate_key_payload(
                result,
                needle=needle,
                # ``secret_type`` carries the resolved field id and
                # ``input_form`` says to read it as one — the same convention
                # ``locate_key``'s pcap_field form uses, so a reader parses one
                # ``location`` block, not two.
                secret_type=resolved_id,
                client_random=session_random,
                input_form="pcap_field",
                view=view,
                max_offsets=max_offsets,
            ),
        ))

    searched = [r for r in rows if r["status"] == PAIR_SEARCHED]
    present = [r for r in searched if r["location"]["verdict"] == "found"]
    absent = [r for r in searched if r["location"]["verdict"] == "absent"]
    dumps_searched = sum(r["location"]["dumps_searched"] for r in searched)
    # Verdict, in the SAME three-valued vocabulary
    # ``engine.key_location.KEY_LOCATION_VERDICTS`` uses, so a consumer that
    # already renders a ``locate_key`` verdict renders this one unchanged.
    # ``dumps_searched`` and not ``len(searched)`` gates the absence: a pair can
    # hold a needle and still read nothing (an unreadable or too-small dump).
    if present:
        verdict = "found"
    elif dumps_searched:
        verdict = "absent"
    else:
        verdict = "not_searched"

    first_offsets = [r["location"]["first_offset"] for r in present
                     if r["location"]["first_offset"] is not None]
    return {
        "verdict": verdict,
        "mode": mode,
        "field_id": resolved_field_id,
        "view": view,
        "caps": {
            "pcap_max_records": pcap_max_records,
            "pcap_max_challenges": pcap_max_challenges,
        },
        "counts": {
            "pairs_total": len(rows),
            "pairs_searched": len(searched),
            "pairs_unpaired": sum(
                1 for r in rows if r["status"] == PAIR_UNPAIRED),
            "pairs_field_unresolved": sum(
                1 for r in rows if r["status"] == PAIR_FIELD_UNRESOLVED),
            "pairs_present": len(present),
            "pairs_absent": len(absent),
            "dumps_searched": dumps_searched,
            "dumps_unreadable": sum(
                r["location"]["dumps_unreadable"] for r in searched),
            "dumps_too_small": sum(
                r["location"]["dumps_too_small"] for r in searched),
            # The two facts that say whether this was a real PAIRING or one
            # needle wearing N hats: how many distinct captures were consulted,
            # and how many distinct needles they yielded.
            "captures_distinct": len({r["pcap_path"] for r in rows
                                      if r["pcap_path"]}),
            "needles_distinct": len({r["needle_hex"] for r in rows
                                     if r["needle_hex"]}),
        },
        # Only meaningful across pairs that FOUND the field; ``None`` /``False``
        # when fewer than two did, exactly as ``KeyLocationResult`` treats them.
        "offsets_agree": len(set(first_offsets)) <= 1,
        "common_offset": (
            first_offsets[0] if len(set(first_offsets)) == 1 else None),
        "pairs": rows,
        "elapsed_s": round(time.perf_counter() - started, ELAPSED_PRECISION),
        "diagnostics": [
            d.to_dict() for d in _locate_field_pairs_diagnostics(
                rows,
                verdict=verdict,
                field_id=resolved_field_id,
                pairs_present=len(present),
                pairs_absent=len(absent),
                captures=[r["pcap_path"] for r in rows],
                first_offsets=first_offsets,
            )
        ],
    }

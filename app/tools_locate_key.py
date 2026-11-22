"""``locate_key`` (where ONE known secret sits across N dumps).

Moved verbatim out of :mod:`memdiver.app.tools_pipeline` (move-only split, H12).
Still importable from ``memdiver.app.tools_pipeline``, which re-exports every
name defined here. A test that patches a name THIS module looks up must patch
``memdiver.app.tools_locate_key``, not the facade.
"""

from __future__ import annotations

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

from memdiver.core.needle import parse_needle
from memdiver.core.service_errors import (
    CapabilityError,
    ErrorCategory,
    FileNotFoundServiceError,
)
from memdiver.core.service_result import Diagnostic, Severity
from memdiver.engine.key_location import DEFAULT_MAX_KEY_OFFSETS

from ._pipeline_common import (
    LOCATE_KEY_ABSENT_CODE,
    LOCATE_KEY_MULTI_HIT_CODE,
    LOCATE_KEY_NOT_SEARCHED_CODE,
    LOCATE_KEY_OFFSET_DRIFT_CODE,
    LOCATE_KEY_PARTIAL_CODE,
    LOCATE_KEY_TRUNCATED_CODE,
    _crypto_secret_from_dict,
    _raise_if_locked,
)
from .tools_export_pattern import _resolve_key_material
from .tools_inspect_pcap import inspect_pcap


# ----------------------------------------------------------------------
# locate-key  (where ONE known secret sits across N dumps)  +  the
# key-anchored pattern export built on top of it
# ----------------------------------------------------------------------
#
# Neither producer returns a ``ServiceResult``. That envelope belongs to the
# ``tools_inspect`` / ``tools_xref`` families, whose payloads must carry a
# per-dump key/decrypt StatusBlock; these two are pipeline producers like every
# other function in this module and return a bare dict with a ``diagnostics``
# list. Hard errors are RAISED as ``CapabilityError`` — never returned as
# ``{"error": ...}``, which ``tests/test_architecture_invariants.py`` enforces
# with a zero-tolerance ratchet.


class _KeyNeedle(NamedTuple):
    """The resolved secret plus the provenance of HOW it was supplied.

    ``input_form`` travels all the way into the payload on purpose: three input
    forms that agree on the bytes still differ in what the caller knew, and an
    analyst reading a result months later needs to see whether the 48 bytes came
    from a key log (labelled, with a client random) or from a bare hex paste.
    """

    needle: bytes
    secret_type: str
    client_random: str
    input_form: str


#: The three accepted spellings of "here is the secret", in the order the
#: error message lists them.
KEY_INPUT_FORMS = ("key_hex", "keylog_line", "secret")

#: :func:`locate_key`'s forms: the three above plus C2's SYMBOLIC one, which
#: names a handshake field in a capture instead of pasting its bytes.
#:
#: A separate tuple rather than four entries in ``KEY_INPUT_FORMS`` because
#: :func:`export_key_pattern` shares the resolver but NOT this form: a signature
#: anchored on a public handshake field is not a key pattern (the field is on the
#: wire, so wildcarding it proves nothing), and its "supply exactly ONE of ..."
#: message must therefore keep naming three forms rather than advertising a
#: fourth it would refuse.
LOCATE_KEY_INPUT_FORMS = KEY_INPUT_FORMS + ("pcap_field",)


def _resolve_key_needle(
    key_hex: str,
    keylog_line: str,
    secret: Optional[Dict[str, str]],
    pcap_field: Optional[Dict[str, str]] = None,
    *,
    accepted_forms: Sequence[str] = KEY_INPUT_FORMS,
) -> _KeyNeedle:
    """Resolve EXACTLY ONE of the accepted input forms into needle bytes.

    Shared by :func:`locate_key` and :func:`export_key_pattern` so the two
    cannot disagree about what a given input means.

    There is deliberately NO precedence and NO autodetection. A caller that
    sends ``key_hex`` together with a ``keylog_line`` naming DIFFERENT bytes has
    a bug, and silently answering about one of them produces a confident,
    fully-populated per-dump census of the wrong secret — the single most
    expensive wrong answer this capability can give. Refusing costs one round
    trip. The precedent is :func:`brute_force`'s ``--oracle`` / ``--pcap``
    mutual exclusion, made for the same reason.

    ``accepted_forms`` is which spellings THIS caller takes — the three-form
    :data:`KEY_INPUT_FORMS` by default, :data:`LOCATE_KEY_INPUT_FORMS` from
    :func:`locate_key`. It is a parameter rather than a global so the error
    message can only ever name forms the call would actually honour.

    Raises:
        CapabilityError: INVALID_INPUT when zero or more than one accepted form
            is supplied (the message names what WAS supplied), when a form this
            caller does not accept is supplied, for malformed hex, for a key-log
            line that does not parse, for an unresolvable ``pcap_field``, and for
            an empty secret.
    """
    present = {
        "key_hex": bool(key_hex and key_hex.strip()),
        "keylog_line": bool(keylog_line and keylog_line.strip()),
        "secret": secret is not None,
        "pcap_field": pcap_field is not None,
    }
    # A form this caller does not accept is refused BY NAME rather than
    # dropped. Silently ignoring a ``pcap_field`` passed to
    # ``export_key_pattern`` would answer about whichever OTHER form came with
    # it — the same confident-wrong-secret failure the exactly-one rule exists
    # to prevent, just arrived at from the other side.
    unaccepted = [name for name, given in present.items()
                  if given and name not in accepted_forms]
    if unaccepted:
        raise CapabilityError(
            f"Input form(s) {unaccepted} are not accepted here; this call takes "
            f"exactly ONE of {list(accepted_forms)}.",
            category=ErrorCategory.INVALID_INPUT,
        )
    supplied = [name for name in accepted_forms if present[name]]
    if len(supplied) != 1:
        raise CapabilityError(
            f"Supply exactly ONE of {list(accepted_forms)}; got "
            f"{supplied or 'none'}. There is no precedence between them on "
            f"purpose: two forms naming different bytes would otherwise yield a "
            f"confident per-dump answer about the wrong secret.",
            category=ErrorCategory.INVALID_INPUT,
        )
    form = supplied[0]

    if form == "key_hex":
        needle = _needle_from_key_hex(key_hex)
        secret_type, client_random = "", ""
    elif form == "keylog_line":
        crypto_secret = _secret_from_keylog_line(keylog_line)
        needle = bytes(crypto_secret.secret_value)
        secret_type = str(crypto_secret.secret_type)
        client_random = bytes(crypto_secret.identifier).hex()
    elif form == "pcap_field":
        needle, secret_type, client_random = _needle_from_pcap_field(pcap_field or {})
    else:
        crypto_secret = _crypto_secret_from_dict(secret)
        needle = bytes(crypto_secret.secret_value)
        secret_type = str(crypto_secret.secret_type)
        client_random = bytes(crypto_secret.identifier).hex()

    if not needle:
        # Mirrors ``search_bytes_result``'s "Empty byte pattern": an empty
        # needle would come back "searched, present=False" for every dump — a
        # green-looking absent verdict for a secret nobody searched for.
        # ``locate_key_across_dumps`` refuses it too (as a ValueError, i.e. a
        # writer bug); this is the user-facing spelling, raised first.
        raise CapabilityError(
            "Empty secret; nothing to locate",
            category=ErrorCategory.INVALID_INPUT,
        )
    return _KeyNeedle(
        needle=needle,
        secret_type=secret_type,
        client_random=client_random,
        input_form=form,
    )


def _needle_from_key_hex(key_hex: str) -> bytes:
    """Normalise a pasted hex key into bytes.

    Shares ``core.needle.parse_needle`` with the byte-search box rather than
    re-implementing its normalisation, so a hex string that works in the hex
    viewer works here — an analyst pastes the same ``aa bb cc`` into both.
    This used to be a hand-maintained VERBATIM copy held in agreement only by
    ``test_api_locate_key.test_hex_normalisation_matches_the_byte_search_box``;
    that test now guards a delegation instead of a duplicate.
    """
    if not key_hex.strip():
        raise CapabilityError(
            "Empty hex key", category=ErrorCategory.INVALID_INPUT)
    try:
        return parse_needle(key_hex, "hex")
    except CapabilityError as exc:
        # Re-word for this call site: the caller pasted a KEY, not a search
        # pattern, and saying "byte pattern" here sends them looking at the
        # wrong field.
        raise CapabilityError(
            f"Invalid hex key: {key_hex!r}",
            category=ErrorCategory.INVALID_INPUT,
        ) from exc


def _secret_from_keylog_line(keylog_line: str) -> Any:
    """Parse ONE NSS key-log line, saying WHY it failed when it does.

    ``core.keylog.parse_keylog_line`` returns ``None`` for three distinct
    mistakes and the fix differs for each: a wrong field count means the paste
    lost a column, an unknown label means the wrong protocol was picked, and bad
    hex means a truncated copy. One "could not parse that line" message would
    send the analyst hunting through all three.
    ``core.keylog.is_well_formed_keylog_line`` is what splits them apart.
    """
    from memdiver.core.keylog import (
        ALL_SECRET_TYPES,
        is_well_formed_keylog_line,
        parse_keylog_line,
    )

    line = keylog_line.strip()
    parsed = parse_keylog_line(line)
    if parsed is not None:
        return parsed

    fields = line.split()
    if len(fields) != 3:
        raise CapabilityError(
            f"keylog_line has {len(fields)} whitespace-separated field(s), "
            f"expected 3: '<LABEL> <client_random_hex> <secret_hex>'",
            category=ErrorCategory.INVALID_INPUT,
        )
    if fields[0] not in ALL_SECRET_TYPES:
        raise CapabilityError(
            f"keylog_line has non-canonical label {fields[0]!r}; expected one "
            f"of {sorted(ALL_SECRET_TYPES)}",
            category=ErrorCategory.INVALID_INPUT,
        )
    if not is_well_formed_keylog_line(line):
        raise CapabilityError(
            f"keylog_line has malformed hex in the client_random or secret "
            f"field: {line!r}",
            category=ErrorCategory.INVALID_INPUT,
        )
    # Unreachable: both the parser and the well-formedness probe consult
    # ``keylog._get_all_secret_types()``, so a well-formed line with a canonical
    # label and valid hex always parses. Kept as INTERNAL rather than silently
    # re-raising INVALID_INPUT, because reaching it means the two diverged.
    raise CapabilityError(
        f"keylog_line is well-formed but did not parse: {line!r}",
        category=ErrorCategory.INTERNAL,
    )


#: The keys a ``pcap_field`` mapping may carry. ``client_random`` is the only
#: optional one: it selects ONE session out of a capture that holds several.
PCAP_FIELD_KEYS = ("pcap_path", "field_id", "client_random")


def _needle_from_pcap_field(
    pcap_field: Mapping[str, str],
    *,
    pcap_max_records: Optional[int] = None,
    pcap_max_challenges: Optional[int] = None,
) -> Tuple[bytes, str, str]:
    """Resolve ``{pcap_path, field_id, client_random?}`` into needle bytes.

    C2's SYMBOLIC input form: instead of pasting 64 hex characters, the caller
    says *"use this capture's ``client_random``"* (or its ``sni``, or its
    ``certificate.0``) and the bytes are read off the wire. That matters for two
    reasons. It removes the transcription step — the single most common way a
    hunt ends in a confident, fully-populated census of the wrong bytes — and it
    makes the request REPRODUCIBLE: ``field_id="client_random"`` re-resolves
    against a re-captured session, whereas a pasted hex string is frozen to one
    handshake.

    The field catalogue comes from :func:`inspect_pcap` with
    ``include_fields=True`` — not from ``TlsPcapResource`` directly — so the
    dpkt guard, the cap validation and the unreadable-capture funnel are the
    ones a caller already gets from the arm step, spelled once.

    Returns ``(needle, field_id, client_random)``. The ``field_id`` rides home in
    the payload's ``secret_type`` slot and the resolved session's
    ``client_random`` in its own, which keeps :func:`_locate_key_payload`'s shape
    frozen while still recording WHICH field of WHICH session produced the bytes
    (``input_form == "pcap_field"`` is what tells a reader to read
    ``secret_type`` as a field id rather than an NSS secret label).

    ``pcap_max_records`` / ``pcap_max_challenges`` are forwarded to that arm
    step so the caps the caller asked for are the caps the needle was read
    under; both default to ``None`` (the resource defaults), which is what
    :func:`locate_key` passes.

    Raises:
        CapabilityError: INVALID_INPUT for an unknown key, a missing
            ``pcap_path`` / ``field_id``, a capture with no parsed session, a
            ``client_random`` no session carries, an unknown ``field_id``, and a
            field whose ``searchable`` is False. PRECONDITION when the capture
            holds several sessions and no ``client_random`` picks one — the one
            case where guessing would silently answer about another handshake.
    """
    unknown = [key for key in pcap_field if key not in PCAP_FIELD_KEYS]
    if unknown:
        raise CapabilityError(
            f"pcap_field has unknown key(s) {sorted(unknown)}; expected "
            f"{list(PCAP_FIELD_KEYS)} (client_random optional)",
            category=ErrorCategory.INVALID_INPUT,
        )
    pcap_path = str(pcap_field.get("pcap_path") or "").strip()
    field_id = str(pcap_field.get("field_id") or "").strip()
    missing = [name for name, value in
               (("pcap_path", pcap_path), ("field_id", field_id)) if not value]
    if missing:
        raise CapabilityError(
            f"pcap_field is missing required key(s) {missing}; it takes "
            f"{{'pcap_path': ..., 'field_id': ..., 'client_random': <optional>}}",
            category=ErrorCategory.INVALID_INPUT,
        )
    # ``include_fields=True`` is the only extra work this asks for; every other
    # part of the arm step (caps, dpkt probe, error funnel) is unchanged. The
    # two caps default to ``None`` -- i.e. every existing caller reaches exactly
    # the call it always made -- and are forwarded for one reason:
    # :func:`locate_field_across_pairs` accepts them, and a cap it honoured for
    # the search but dropped for the needle extraction would silently answer
    # about a different parse of the capture than the one it reported.
    inspected = inspect_pcap(
        pcap_path=pcap_path,
        pcap_max_records=pcap_max_records,
        pcap_max_challenges=pcap_max_challenges,
        include_fields=True,
    )
    session = _select_pcap_field_session(
        inspected["sessions"], str(pcap_field.get("client_random") or "").strip()
    )
    field = _select_pcap_field(session.get("fields") or [], field_id)
    if not field["searchable"]:
        # Function-local so this ``app`` module still pulls no ``engine`` at
        # import time (the repo-wide idiom); the floor is quoted rather than
        # restated so the message cannot drift from the rule that set the flag.
        from memdiver.engine.resources.protocol_fields import MIN_SEARCHABLE_LEN

        raise CapabilityError(
            f"pcap_field {field_id!r} is not searchable (type "
            f"{field['type']}, length {field['length']}). A needle must be a "
            f"literal run of at least {MIN_SEARCHABLE_LEN} bytes: shorter runs "
            f"and wire-encoding artifacts (uint / uint[]) match everywhere, so "
            f"a hit on one carries no information. Searchable in this session: "
            f"{_searchable_field_ids(session)}.",
            category=ErrorCategory.INVALID_INPUT,
        )
    return bytes.fromhex(field["value_hex"]), field_id, session["client_random"]


def _select_pcap_field_session(
    sessions: Sequence[Dict[str, Any]], client_random: str,
) -> Dict[str, Any]:
    """Pick the ONE session a ``pcap_field`` request refers to.

    Pure over ``inspect_pcap``'s session dicts so the selection rule is testable
    without a capture. The rule, in order:

    * an explicit ``client_random`` selects that session (hex, case-insensitive,
      a leading ``0x`` tolerated exactly as :func:`_needle_from_key_hex` does);
    * with no selector, a single-session capture — the overwhelmingly common
      case — selects itself;
    * with no selector and several sessions, REFUSE. Defaulting to the first
      would answer about a different handshake than the one the caller meant,
      and the answer would look completely healthy.
    """
    if not sessions:
        raise CapabilityError(
            "capture holds no parsed TLS session, so it has no fields to name",
            category=ErrorCategory.INVALID_INPUT,
        )
    wanted = client_random.strip().lower()
    if wanted.startswith("0x"):
        wanted = wanted[2:]
    if wanted:
        for session in sessions:
            if str(session["client_random"]).lower() == wanted:
                return session
        raise CapabilityError(
            f"no session in this capture has client_random {client_random!r}; "
            f"it holds {[s['client_random'] for s in sessions]}",
            category=ErrorCategory.INVALID_INPUT,
        )
    if len(sessions) == 1:
        return sessions[0]
    raise CapabilityError(
        f"capture holds {len(sessions)} sessions; name one with "
        f"pcap_field['client_random'] "
        f"({[s['client_random'] for s in sessions]}). There is no default on "
        f"purpose: the wrong session's field is a valid-looking needle from "
        f"another handshake.",
        category=ErrorCategory.PRECONDITION,
    )


def _select_pcap_field(
    fields: Sequence[Dict[str, Any]], field_id: str,
) -> Dict[str, Any]:
    """Look one ``field_id`` up in a session's field list.

    Id-keyed, which is why C1 prefixes extension ids ``client_ext.``/
    ``server_ext.``: extension 0x000b appears in BOTH hellos of a real
    handshake, so a bare ``ext.0x000b`` would resolve to whichever came last.
    The not-found message lists the SEARCHABLE ids rather than all of them,
    because those are the only ones this form can go on to use.
    """
    for field in fields:
        if field["field_id"] == field_id:
            return field
    available = sorted(f["field_id"] for f in fields if f["searchable"])
    raise CapabilityError(
        f"unknown pcap field_id {field_id!r}; searchable ids in this session: "
        f"{available}",
        category=ErrorCategory.INVALID_INPUT,
    )


def _searchable_field_ids(session: Mapping[str, Any]) -> List[str]:
    """The field ids of one session that a dump search can usefully take."""
    return sorted(
        field["field_id"]
        for field in (session.get("fields") or [])
        if field["searchable"]
    )


def _locate_key_diagnostics(
    result: Any, *, max_offsets: int,
) -> List[Diagnostic]:
    """The honest qualifications on one key-location verdict.

    Every one of these is a QUALIFICATION, never an error: the result is already
    computed and the caller is entitled to it. What they encode is the gap
    between "found" / "absent" and what the numbers actually support.
    """
    diagnostics: List[Diagnostic] = []

    unsearched = [d for d in result.dumps if not d.searched]
    if unsearched:
        # Fires EVEN when the verdict is ``found``. A found verdict needs only
        # one dump, but every count beside it (``dumps_absent``, the survival
        # ratio a caller computes from it) is over a SHORT denominator, and the
        # unsearched rows are exactly the ones that might also hold the key.
        diagnostics.append(Diagnostic(
            code=LOCATE_KEY_NOT_SEARCHED_CODE,
            message=(
                f"{len(unsearched)} of {result.dumps_total} dumps were never "
                f"searched ("
                + "; ".join(
                    f"{d.name}: {d.status}" + (f" — {d.detail}" if d.detail else "")
                    for d in unsearched[:5])
                + f"). Their presence is UNKNOWN, not absent, so every count "
                f"here is over {result.dumps_searched} dumps, not "
                f"{result.dumps_total}."
            ),
            severity=Severity.WARNING,
            details={
                "dumps_not_searched": len(unsearched),
                "dumps_total": result.dumps_total,
                "dumps_searched": result.dumps_searched,
                "statuses": {d.dump_path: d.status for d in unsearched},
            },
        ))

    if result.verdict == "absent":
        diagnostics.append(Diagnostic(
            code=LOCATE_KEY_ABSENT_CODE,
            message=(
                f"The secret occurs in none of the {result.dumps_searched} "
                f"dumps that were actually searched. This is a measured "
                f"absence over a known denominator, not a failure to look."
            ),
            severity=Severity.INFO,
            details={"dumps_searched": result.dumps_searched},
        ))

    if result.verdict == "found" and not result.unanimous:
        # THE ordinary case on real memory, not an edge case: on the reference
        # 8-dump OpenSSL TLS 1.2 run the master secret survives in 2 of the 8
        # phases and is wiped in the other 6.
        diagnostics.append(Diagnostic(
            code=LOCATE_KEY_PARTIAL_CODE,
            message=(
                f"Present in {result.dumps_present} of "
                f"{result.dumps_searched} searched dumps ("
                + ", ".join(d.name for d in result.present[:8])
                + f"), and provably absent from {result.dumps_absent}. Partial "
                f"survival is the normal shape of a real key across a process "
                f"lifecycle — the absent dumps are evidence, not a shortfall."
            ),
            severity=Severity.INFO,
            details={
                "dumps_present": result.dumps_present,
                "dumps_absent": result.dumps_absent,
                "present_dumps": [d.dump_path for d in result.present],
                "absent_dumps": [d.dump_path for d in result.absent],
            },
        ))

    if result.dumps_present > 1 and not result.offsets_agree:
        diagnostics.append(Diagnostic(
            code=LOCATE_KEY_OFFSET_DRIFT_CODE,
            message=(
                f"The secret sits at DIFFERENT offsets across the "
                f"{result.dumps_present} dumps that hold it "
                f"({sorted(set(result.anchor_offsets.values()))}). No single "
                f"offset generalises, so an offset-based rule derived from one "
                f"of them will not locate it in the others."
            ),
            severity=Severity.INFO,
            details={"anchor_offsets": dict(result.anchor_offsets)},
        ))

    multi = [d for d in result.present if d.hit_count > 1]
    if multi:
        diagnostics.append(Diagnostic(
            code=LOCATE_KEY_MULTI_HIT_CODE,
            message=(
                f"{len(multi)} dump(s) contain the secret more than once ("
                + ", ".join(f"{d.name}: {d.hit_count}" for d in multi[:8])
                + "). These are REAL copies, not a search artefact: a TLS "
                "library keeps the same secret in its key-schedule and its "
                "record-layer structs (see engine/truth_labels.py), so the "
                "extra occurrences are additional places to look, not noise."
            ),
            severity=Severity.INFO,
            details={d.dump_path: d.hit_count for d in multi},
        ))

    truncated = [d for d in result.dumps if d.offsets_truncated]
    if truncated:
        diagnostics.append(Diagnostic(
            code=LOCATE_KEY_TRUNCATED_CODE,
            message=(
                f"{len(truncated)} dump(s) returned only the first "
                f"{max_offsets} offsets (max_offsets={max_offsets}); "
                f"``hit_count`` is still the TRUE total, so the verdict and "
                f"every count are unaffected. Raise max_offsets to see them "
                f"all."
            ),
            severity=Severity.INFO,
            details={
                "max_offsets": int(max_offsets),
                "hit_counts": {d.dump_path: d.hit_count for d in truncated},
            },
        ))
    return diagnostics


def _locate_key_payload(
    result: Any,
    *,
    needle: bytes,
    secret_type: str,
    client_random: str,
    input_form: str,
    view: Optional[str],
    max_offsets: int,
) -> Dict[str, Any]:
    """Shape a :class:`KeyLocationResult` into the wire payload.

    Shared so :func:`export_key_pattern` can nest the IDENTICAL block under
    ``location`` — one shape for "where is this key", whether it was asked
    directly or as the first half of an export.

    The needle bytes are deliberately NOT echoed. The caller already holds them
    (they supplied them), and this payload is what gets pasted into tickets,
    agent transcripts and CI logs. ``needle_sha256`` correlates two results
    without disclosing anything, and ``client_random`` is public handshake
    material that identifies the session.
    """
    return {
        "verdict": result.verdict,
        "input_form": input_form,
        "secret_type": secret_type,
        "client_random": client_random,
        "needle_length": len(needle),
        "needle_sha256": result.needle_sha256,
        "view": view,
        "dumps_total": result.dumps_total,
        "dumps_searched": result.dumps_searched,
        "dumps_present": result.dumps_present,
        "dumps_absent": result.dumps_absent,
        "dumps_unreadable": result.dumps_unreadable,
        "dumps_too_small": result.dumps_too_small,
        "unanimous": result.unanimous,
        "first_offset": result.first_offset,
        "offsets_agree": result.offsets_agree,
        "common_offset": result.common_offset,
        "dumps": [d.to_dict() for d in result.dumps],
        "elapsed_s": result.elapsed_s,
        "diagnostics": [
            d.to_dict()
            for d in _locate_key_diagnostics(result, max_offsets=max_offsets)
        ],
    }


def locate_key(
    *,
    dump_paths: Sequence[str],
    key_hex: str = "",
    keylog_line: str = "",
    secret: Optional[Dict[str, str]] = None,
    pcap_field: Optional[Dict[str, str]] = None,
    view: Optional[str] = None,
    max_offsets: int = DEFAULT_MAX_KEY_OFFSETS,
    key_file: Optional[str] = None,
    passphrase: Optional[str] = None,
    kem_key_file: Optional[str] = None,
    key_material: Optional[Dict[str, Any]] = None,
    on_source: Optional[Callable[[Any], None]] = None,
    allocator: str = "auto",
) -> Dict[str, Any]:
    """Locate ONE known secret across N dumps, with an honest three-valued census.

    The single implementation behind the CLI ``locate-key`` command, the HTTP
    ``POST /api/analysis/locate-key`` route, the MCP ``locate_key`` tool and
    ``memdiver.services.locate_key``. The caller already HOLDS the secret — from
    a key log, a confirmed brute-force hit, or a paste into the key-log composer
    — and wants to know which dumps still contain it and where.

    Supply the secret in exactly ONE of four forms:

    * ``key_hex`` — bare hex bytes (``"aa bb cc"`` and ``"0xaabbcc"`` both work).
    * ``keylog_line`` — one NSS key-log row, ``"<LABEL> <client_random> <secret>"``.
      This form additionally reports ``secret_type`` and ``client_random``.
    * ``secret`` — a ``{secret_type, client_random, secret}`` dict, validated by
      the same helper ``export_keylog`` uses.
    * ``pcap_field`` — the SYMBOLIC form (C2):
      ``{"pcap_path": ..., "field_id": ..., "client_random": <optional>}``. The
      needle is read off the wire instead of pasted: ``field_id="client_random"``
      means *"whatever this capture's ClientHello.random actually is"*. Browse
      the available ids with ``inspect_pcap(include_fields=True)``. Only
      ``searchable`` fields are accepted — a 2-byte extension payload occurs
      everywhere in any real dump, so offering it as a needle could only produce
      a guaranteed false-positive sweep. ``secret_type`` carries the resolved
      ``field_id`` and ``client_random`` the session it came from; the
      ``input_form: "pcap_field"`` in the payload is what says to read the first
      as a field id rather than an NSS label.

    Zero or two-or-more forms is INVALID_INPUT, with no precedence between them
    — see :func:`_resolve_key_needle` for why silence would be worse.

    ONE dump is enough, unlike every sibling producer in this module. The
    >= 2 rule elsewhere exists because a cross-dump *comparison* of one dump is
    meaningless; "is this secret in this dump, and where" is a complete question
    about a single dump and the answer is the whole point of the capability.

    Nothing is PERSISTED and there is no ``project_id``. The only table this
    would fit is ``ground_truth``, and that table holds ORACLE-CONFIRMED hits: a
    key-log-derived location is corroborating evidence, not a confirmation, and
    filing it there would launder one into the other for every later query that
    trusts the ledger.

    ``allocator`` ("auto", an allocator name, or "off") adds heap context to
    every hit: each dump row with hits gains ``heap``, a list parallel to
    ``offsets`` of ``{allocator, chunk_va, chunk_size, state, offset_in_chunk,
    role}`` (``null`` for a hit outside every chunk). "off" omits it.

    Returns:
        A bare dict (not a ``ServiceResult``) carrying the verdict, the six
        per-status counts, the per-dump rows in the SUPPLIED order, and
        ``diagnostics``. Read ``verdict`` before any count: ``"not_searched"``
        claims NOTHING and must never be rendered as an absence.

    Raises:
        CapabilityError: PRECONDITION for an empty ``dump_paths``, INVALID_INPUT
            for the input-form and secret-parsing errors above.
        FileNotFoundServiceError: when any supplied dump does not exist.
        EncryptedDumpLockedError: for a locked encrypted container — every
            answer in the set would otherwise be a confident absence over bytes
            nobody decrypted.
    """
    # Function-local so the ``app`` layer does not pull ``engine`` at module
    # import time (the repo-wide idiom; see ``analyze_candidates``).
    from memdiver.engine.heap_hits import validate_allocator
    from memdiver.engine.key_location import locate_key_across_dumps

    try:
        validate_allocator(allocator)
    except ValueError as exc:
        raise CapabilityError(
            f"Invalid input: {exc}", category=ErrorCategory.INVALID_INPUT
        ) from exc
    resolved = _resolve_key_needle(
        key_hex, keylog_line, secret, pcap_field,
        accepted_forms=LOCATE_KEY_INPUT_FORMS,
    )

    paths = [Path(p).expanduser() for p in dump_paths]
    if not paths:
        raise CapabilityError(
            "Need at least 1 dump to search, got 0",
            category=ErrorCategory.PRECONDITION,
        )
    missing = [str(p) for p in paths if not p.exists()]
    if missing:
        raise FileNotFoundServiceError(f"File not found: {', '.join(missing)}")

    def _observe(source: Any) -> None:
        # A locked encrypted dump reads back EMPTY, which this producer would
        # otherwise report as a confident absence in every locked dump — the
        # single most misleading result it can return. Surface the lock, then
        # let the caller's own hook (the CLI's AEAD line) run.
        _raise_if_locked(source)
        if on_source is not None:
            on_source(source)

    km = _resolve_key_material(key_material, key_file, passphrase, kem_key_file)
    result = locate_key_across_dumps(
        [str(p) for p in paths],
        resolved.needle,
        view=view,
        key_material=km,
        max_offsets=max_offsets,
        on_source=_observe,
        allocator=allocator,
    )
    return _locate_key_payload(
        result,
        needle=resolved.needle,
        secret_type=resolved.secret_type,
        client_random=resolved.client_random,
        input_form=resolved.input_form,
        view=view,
        max_offsets=max_offsets,
    )

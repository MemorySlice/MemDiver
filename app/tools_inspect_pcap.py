"""``inspect_pcap`` (arm/validate a capture).

Moved verbatim out of :mod:`memdiver.app.tools_pipeline` (move-only split, H12).
Still importable from ``memdiver.app.tools_pipeline``, which re-exports every
name defined here. A test that patches a name THIS module looks up must patch
``memdiver.app.tools_inspect_pcap``, not the facade.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence

from memdiver.core.service_errors import CapabilityError, ErrorCategory

from .tools_brute_force import _validate_pcap_caps


# ----------------------------------------------------------------------
# inspect-pcap  (arm/validate a capture: summarise the TLS sessions it holds)
# ----------------------------------------------------------------------


def inspect_pcap(
    *,
    pcap_path: str,
    pcap_max_records: Optional[int] = None,
    pcap_max_challenges: Optional[int] = None,
    include_fields: bool = False,
    detect_protocols: bool = False,
) -> Dict[str, Any]:
    """Summarise the TLS sessions a capture contains, without decrypting.

    The "arm/validate" step of the pcap verification flow: before a recovered
    key is proven against a capture (see :func:`brute_force`'s ``pcap_path``
    oracle), this producer parses the capture's handshakes and reports the
    per-session facts the oracle keys off — client/server random, the
    negotiated cipher suite + version, and how many encrypted application-data
    records each direction carries. It reads only already-parsed state; it
    derives no keys and decrypts nothing.

    The single implementation behind the HTTP ``POST /api/pcaps/validate``
    route, the MCP ``inspect_pcap`` tool, and the CLI ``inspect-pcap`` command,
    so the summary cannot fork across surfaces.

    Raises :class:`CapabilityError` (UNSUPPORTED) when ``dpkt`` (a base
    dependency) is not installed, and (INVALID_INPUT) only when the capture
    itself is unreadable (truncated/corrupt/not a capture at all). A *parseable*
    capture with no TLS sessions is not an error: it returns ``session_count: 0``
    with an empty ``sessions`` list. Returns
    ``{"pcap_path": str, "session_count": int, "sessions": [...]}`` where each
    session is one :meth:`TlsPcapResource.describe_sessions` dict.

    ``pcap_max_records`` / ``pcap_max_challenges`` are the same two caps
    :func:`brute_force` applies to the oracle, and they are accepted here for
    one reason: the caps this producer *reports* must be the caps a run will
    actually use. Without them the arm step could only ever echo the resource
    DEFAULTS, so an operator capping a run read back "uncapped" and had no way
    to see the truncation coming. ``None`` (the default) leaves the resource
    default untouched; a value below 1 is rejected exactly as
    :func:`brute_force` rejects it, so the arm step cannot bless a cap the run
    would refuse.

    Alongside those it reports what the parse *dropped*, so a capture is never
    silently understated (the numbers a corpus sweep aggregates depend on it):

    * ``skipped_sessions`` — one dict per session the parser could not use, each
      with a machine-readable ``reason``, the ``flow`` it appeared on, and any
      reason-specific context (e.g. the out-of-table ``cipher_suite``). The
      reachable reasons are ``"no_client_hello"``, ``"no_server_hello"``,
      ``"unsupported_cipher_suite"``, ``"no_change_cipher_spec"`` (the session
      parsed but none of its application data is coverable) and
      ``"client_random_mismatch"`` (only when a resource is pinned to one
      session, which this producer never does). ``"no_cipher_suite"`` and
      ``"short_random"`` exist in the resource as defensive guards on malformed
      ServerHello shapes the bundled dpkt cannot produce — it raises first — so
      they are unreachable here and must not be advertised as expected output.
    * ``flow_count`` — directional TCP flows the capture yielded, so "1 session
      out of 40 flows" is distinguishable from "1 session out of 2".
    * ``caps`` — the parse caps in force:
      ``{"max_records_per_direction": int, "max_challenges": int | None}``.
    * ``records_truncated`` — True when a record was not covered, i.e. some
      session's ``records_returned`` is below its ``app_records_seen`` (both
      additive keys on each session dict).
    * ``challenges_available`` / ``challenges_returned`` /
      ``challenges_truncated`` — the capture-level challenge stream the oracle
      will see. ``max_challenges`` truncates that flat stream ACROSS sessions,
      so it is reported per capture (and mirrored per session by
      ``describe_capture``); ``challenges_returned < challenges_available`` is
      the signal that some verification work is being discarded.

    These keys are purely additive; every key this producer returned before is
    unchanged, including a zero-session capture's ``session_count: 0``.

    ``include_fields`` (C2) opts into the byte-addressed view of each handshake
    — "which bytes of this session could I go looking for in a memory dump, and
    where on the wire did each come from?". It is OFF by default and the default
    response is byte-identical to the one above, because every existing caller
    (the arm step, the run's cap echo, the corpus sweep) wants the session facts
    and would only pay for a second parse. Switched on, three keys appear:

    * ``fields`` on each session — one
      :meth:`~memdiver.engine.resources.protocol_fields.ProtocolField.as_dict`
      per extractable field, carrying ``field_id``, ``value_hex``, ``length``,
      ``source``, wire ``provenance`` and ``searchable``. Read ``searchable``
      before using a field as a dump needle: it is DERIVED (a byte/string run of
      at least ``MIN_SEARCHABLE_LEN``), and a field with ``searchable: false``
      matches everywhere, so a hit on it means nothing.
    * ``field_notes`` on each session — ``{"code", "detail"}`` entries saying why
      a field a caller might reasonably expect is legitimately absent. The
      load-bearing one is TLS 1.3: RFC 8446 encrypts the Certificate message, so
      no TLS 1.3 capture can carry one, and an empty ``certificate.0`` would
      claim a parse failure where there was nothing to parse.
    * ``field_index`` at the top level — a CATALOGUE, not values: ``field_id`` ->
      ``{label, type, source, searchable, sessions: [<session_index>, ...]}``, so
      a picker can offer "the ids this capture has" without walking every
      session. Field ids are unique per session by construction (C1 prefixes
      extension ids ``client_ext.``/``server_ext.`` precisely because 0x000b
      appears in both hellos), which is what makes an id-keyed index safe.

    Turning it on costs a second read of the capture: ``describe_fields`` parses
    independently of ``describe_capture`` and the resource caches nothing. That
    is the whole reason the flag exists rather than the fields always being
    there.

    ``detect_protocols`` (C4a) answers the question this producer could not
    answer before: **"if this capture has no TLS sessions, what does it have?"**
    A parseable capture with zero TLS handshakes already returns
    ``session_count: 0`` rather than erroring, and that zero was the whole
    report — true, and no help at all to someone who captured QUIC. Switched on,
    one additive key appears:

    * ``protocols`` — one dict per protocol the capture was found to carry
      (``protocol``, ``resource_type``, ``decryptable``, ``flows``, ``detail``,
      ``evidence``), decryptable ones first. See
      :func:`~memdiver.engine.resources.protocol_detect.detect_protocols`;
      ``decryptable`` is read from the LIVE resource registry, so a third-party
      oracle installed through the ``memdiver.oracles`` entry-point group makes
      its protocol report as decryptable with no change here.

    Detection NEVER raises: an unreadable or unrecognisable capture yields an
    empty ``protocols`` list, because this is the key a caller reads while
    working out why something else failed. Like ``include_fields`` it is off by
    default and costs an extra read of the capture (two, for the UDP peek QUIC
    and DTLS need), and the default response is byte-identical without it.
    """
    from memdiver.engine.resources.tls_pcap import (
        _PCAP_MISSING,
        HAS_PCAP,
        PcapParseError,
        TlsPcapResource,
    )

    if not HAS_PCAP:
        raise CapabilityError(
            f"pcap parsing needs dpkt. {_PCAP_MISSING}",
            category=ErrorCategory.UNSUPPORTED,
        )

    # ``TlsPcapResource.describe_sessions`` funnels every capture-read failure —
    # including dpkt's own ``dpkt.dpkt.NeedData`` on a truncated capture — through
    # ``_read_flows`` into ``PcapParseError`` (see ``tls_pcap._read_flows``), so no
    # bare dpkt error can reach here; map the funnelled errors to INVALID_INPUT.
    _validate_pcap_caps(pcap_max_records, pcap_max_challenges)
    # Only forward a cap the caller actually asked for, so an absent argument
    # leaves the resource default in place instead of re-stating it here.
    resource_caps: Dict[str, Any] = {}
    if pcap_max_records is not None:
        resource_caps["max_records_per_direction"] = int(pcap_max_records)
    if pcap_max_challenges is not None:
        resource_caps["max_challenges"] = int(pcap_max_challenges)

    try:
        resource = TlsPcapResource(pcap_path, **resource_caps)
        capture = resource.describe_capture()
        # Inside the SAME funnel as the summary parse: a capture that survives
        # ``describe_capture`` can still fail the second read (a file replaced
        # underneath us), and that has to surface as INVALID_INPUT rather than a
        # bare PcapParseError escaping the producer.
        described_fields = resource.describe_fields() if include_fields else []
    except (PcapParseError, OSError, ValueError) as exc:
        raise CapabilityError(
            f"could not parse capture {pcap_path!r}: {exc}",
            category=ErrorCategory.INVALID_INPUT,
        ) from exc

    sessions = capture["sessions"]
    if include_fields:
        sessions = _sessions_with_fields(sessions, described_fields)
    payload: Dict[str, Any] = {
        "pcap_path": pcap_path,
        "session_count": len(sessions),
        "sessions": sessions,
        "skipped_sessions": capture["skipped"],
        "flow_count": capture["flow_count"],
        "caps": capture["caps"],
        "records_truncated": capture["records_truncated"],
        "challenges_available": capture["challenges_available"],
        "challenges_returned": capture["challenges_returned"],
        "challenges_truncated": capture["challenges_truncated"],
    }
    if include_fields:
        # Added only under the flag, so ``include_fields=False`` leaves the
        # response byte-identical rather than growing an always-empty key.
        payload["field_index"] = _pcap_field_index(sessions)
    if detect_protocols:
        # Same rule, same reason: additive under the flag only. Aliased on
        # import because the parameter shadows the function name, and imported
        # lazily so a caller that never asks pays nothing for the UDP pass.
        from memdiver.engine.resources.protocol_detect import (
            detect_protocols as _detect_protocols,
        )

        payload["protocols"] = [
            candidate.as_dict() for candidate in _detect_protocols(pcap_path)
        ]
    return payload


def _sessions_with_fields(
    sessions: Sequence[Dict[str, Any]],
    described_fields: Sequence[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Attach each session's C2 fields + notes, WITHOUT mutating the input.

    ``describe_capture`` and ``describe_fields`` are two independent parses of
    the same file, so they are joined on ``client_random`` — the session's
    identity — rather than on list position. Position would work today (both
    walk ``_parse_sessions`` in flow order) and would silently mis-attribute a
    capture's fields the day either walk changes.

    A session with no matching entry gets an EMPTY ``fields`` list, not a
    missing key: a caller that asked for fields must be able to tell "this
    session yielded none" from "this response predates the flag".
    """
    by_random = {entry["client_random"]: entry for entry in described_fields}
    enriched: List[Dict[str, Any]] = []
    for session in sessions:
        entry = by_random.get(session["client_random"], {})
        enriched.append({
            **session,
            "fields": entry.get("fields", []),
            "field_notes": entry.get("notes", []),
        })
    return enriched


def _pcap_field_index(sessions: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """Catalogue the field IDS a capture offers, and which sessions carry each.

    Values are deliberately NOT in here: a capture's two sessions both have a
    ``client_random`` field with different bytes, so an id-keyed map of values
    could only be wrong. What a caller needs before it can name a field
    symbolically is the id, whether it is worth searching for, and where to look
    it up — which is exactly this.

    ``searchable`` here means "searchable in AT LEAST ONE of the listed
    sessions", because the flag is derived from a length and two sessions can
    legitimately disagree (one 3-byte SNI, one 12-byte). The authoritative
    per-session flag stays on the session's own field, and that is the one
    ``_needle_from_pcap_field`` checks — this key is a hint for a picker, not a
    permission.
    """
    index: Dict[str, Any] = {}
    for position, session in enumerate(sessions):
        for field in session.get("fields", []):
            entry = index.setdefault(field["field_id"], {
                "label": field["label"],
                "type": field["type"],
                "source": field["source"],
                "searchable": False,
                "sessions": [],
            })
            entry["searchable"] = entry["searchable"] or field["searchable"]
            entry["sessions"].append(position)
    return index

"""Describe packet capture sessions and verification coverage."""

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
    """Summarize TLS handshakes and eligible encrypted records.

    The result includes sessions, skipped sessions and their reasons,
    flow counts, and record and challenge limits. Check truncation
    before using the counts as totals. A readable capture can have
    zero TLS sessions. This inspection derives no keys.

    Set ``include_fields`` to report observed handshake fields and
    a field index. Check the searchable flag and wire provenance
    before using a field as a search pattern. Set ``detect_protocols``
    to identify other protocols and whether a registered verification
    resource supports them. Both options can read the capture again.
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
    """Attach fields and notes by client random and return new session records.

    A session without field evidence receives empty field and note lists.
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
    """Index field IDs and their session positions.

    A field is searchable here if any listed session marks it searchable.
    Use the session's own field record when selecting a search pattern.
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

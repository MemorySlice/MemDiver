"""Check capture protocol detection and verification diagnostics.

Protocol detection is optional in ``inspect_pcap``. The default response
retains the same fields and values when the caller requests detection.

Use synthetic captures and a committed TLS 1.3 capture to check protocol
names and flow counts. The resource registry determines which protocols
have a verifier. If several protocols have verifiers, the verification
tools ask the caller to select one with ``resource_type``. QUIC is
decryptable by ``tls-pcap``, which reads TLS 1.3 over QUIC; SSH has no
in-tree resource and is the unregistered protocol in these tests.
"""

from __future__ import annotations

import json
import socket
from pathlib import Path

import pytest

pytest.importorskip("dpkt")

import dpkt  # noqa: E402

from memdiver.app import tools_pipeline  # noqa: E402
from memdiver.app.tools_pipeline import (  # noqa: E402
    DEFAULT_RESOURCE_TYPE,
    inspect_pcap,
)
from memdiver.core.service_errors import CapabilityError, ErrorCategory  # noqa: E402
from memdiver.engine.resources import builtin_oracle  # noqa: E402
from memdiver.engine.resources.protocol_detect import (  # noqa: E402
    PROTOCOL_RESOURCE_TYPES,
    ProtocolCandidate,
    detect_protocols,
)

_FIXTURE_PCAP = (
    Path(__file__).resolve().parent / "e2e" / "fixtures" / "pcap" / "session_tls13.pcap"
)

CLIENT_IP, SERVER_IP = "10.0.0.1", "10.0.0.2"
CLIENT_PORT, SERVER_PORT = 40001, 443


# --------------------------------------------------------------------------- #
# Synthetic wire builders — one capture per protocol, none of them committed.
# --------------------------------------------------------------------------- #


def _frame(proto_layer, src_ip: str, dst_ip: str, proto: int) -> bytes:
    """Wrap a TCP/UDP layer in IP + Ethernet, the link type dpkt defaults to."""
    ip = dpkt.ip.IP(
        src=socket.inet_aton(src_ip), dst=socket.inet_aton(dst_ip),
        p=proto, data=proto_layer,
    )
    ip.len = len(ip)
    eth = dpkt.ethernet.Ethernet(
        src=b"\x00\x00\x00\x00\x00\x01", dst=b"\x00\x00\x00\x00\x00\x02",
        type=dpkt.ethernet.ETH_TYPE_IP, data=ip,
    )
    return bytes(eth)


def _tcp_frame(src_ip, dst_ip, sport, dport, seq, payload) -> bytes:
    tcp = dpkt.tcp.TCP(
        sport=sport, dport=dport, seq=seq, ack=0,
        flags=dpkt.tcp.TH_ACK, data=payload,
    )
    return _frame(tcp, src_ip, dst_ip, dpkt.ip.IP_PROTO_TCP)


def _udp_frame(src_ip, dst_ip, sport, dport, payload) -> bytes:
    udp = dpkt.udp.UDP(sport=sport, dport=dport, data=payload)
    udp.ulen = len(udp)
    return _frame(udp, src_ip, dst_ip, dpkt.ip.IP_PROTO_UDP)


def _write_pcap(path: Path, packets) -> str:
    with open(path, "wb") as handle:
        writer = dpkt.pcap.Writer(handle)
        for idx, pkt in enumerate(packets):
            writer.writepkt(pkt, ts=float(idx))
    return str(path)


def _tcp_exchange(request: bytes, response: bytes, *, client_port=CLIENT_PORT):
    """One bidirectional TCP connection carrying *request* / *response*."""
    return [
        _tcp_frame(CLIENT_IP, SERVER_IP, client_port, SERVER_PORT, 1000, request),
        _tcp_frame(SERVER_IP, CLIENT_IP, SERVER_PORT, client_port, 5000, response),
    ]


#: A handshake record dpkt's ``tls_multi_factory`` accepts. Deliberately NOT a
#: parseable ClientHello: this is the "record layer is TLS, handshake is not
#: minable" capture, which is exactly the state ``challenges()`` refuses.
_TLS_RECORD = b"\x16\x03\x01\x00\x05\x01\x00\x00\x01\x00"

#: A QUIC v1 long header: header-form + fixed bit set, then version 0x00000001.
_QUIC_INITIAL = b"\xc0\x00\x00\x00\x01" + b"\x00" * 40

#: A DTLS 1.2 handshake record header (type 22, version 0xfefd) + 8 bytes of
#: epoch/sequence/length, so the 13-byte header requirement is met.
_DTLS_RECORD = b"\x16\xfe\xfd" + b"\x00" * 10

#: Bytes that are not any protocol we sniff for: no TLS record version, no
#: HTTP start line, no SSH banner, and neither QUIC nor DTLS bits.
_OPAQUE = b"\x00\x01\x02\x03" * 16
#: An SSH identification string: detected as ``ssh``, whose ``ssh-pcap`` resource
#: nothing in-tree registers -- the stand-in for "a protocol no oracle decrypts".
_SSH_BANNER = b"SSH-2.0-OpenSSH_9.6\r\n"


@pytest.fixture
def fixture_pcap() -> str:
    """The committed one-session TLS 1.3 capture, or a clean skip."""
    if not _FIXTURE_PCAP.is_file():  # pragma: no cover - committed fixture
        pytest.skip(f"fixture capture missing: {_FIXTURE_PCAP}")
    return str(_FIXTURE_PCAP)


@pytest.fixture
def extra_resource_type(monkeypatch):
    """Register a third-party resource factory for the duration of the test.

    Set the entry-point loading flag while registering so the factory
    has third-party provenance. Restore the registry after the test.
    """
    monkeypatch.setattr(
        builtin_oracle, "RESOURCE_FACTORIES",
        dict(builtin_oracle.RESOURCE_FACTORIES),
    )
    monkeypatch.setattr(
        builtin_oracle, "RESOURCE_TYPE_PROVENANCE",
        dict(builtin_oracle.RESOURCE_TYPE_PROVENANCE),
    )
    monkeypatch.setattr(builtin_oracle, "_ENTRY_POINTS_LOADED", True)

    def _register(name: str) -> None:
        monkeypatch.setattr(builtin_oracle, "_LOADING_ENTRY_POINTS", True)
        try:
            builtin_oracle.register_resource_type(name, lambda config: object())
        finally:
            monkeypatch.setattr(builtin_oracle, "_LOADING_ENTRY_POINTS", False)

    return _register


# ---------------------------------------------------------------------------
# (1) the default is byte-identical — the whole reason the flag exists
# ---------------------------------------------------------------------------


def test_detect_protocols_off_is_byte_identical_to_today(fixture_pcap):
    """Keep the default response stable and add only ``protocols`` when requested."""
    baseline = inspect_pcap(pcap_path=fixture_pcap)
    again = inspect_pcap(pcap_path=fixture_pcap)
    assert baseline == again
    assert "protocols" not in baseline

    # And the flagged response is a strict SUPERSET: every pre-existing key
    # keeps its value, so an upgrading caller re-reads nothing.
    enriched = inspect_pcap(pcap_path=fixture_pcap, detect_protocols=True)
    assert {k: enriched[k] for k in baseline} == baseline
    assert set(enriched) - set(baseline) == {"protocols"}


def test_the_two_flags_are_independent(fixture_pcap):
    """``include_fields`` and ``detect_protocols`` compose without interfering.

    They are separate reads of the same capture, so a payload asked for both
    must carry both extra keys and neither must disturb the shared ones.
    """
    both = inspect_pcap(
        pcap_path=fixture_pcap, include_fields=True, detect_protocols=True
    )
    assert both["field_index"]
    assert both["protocols"]
    fields_only = inspect_pcap(pcap_path=fixture_pcap, include_fields=True)
    assert "protocols" not in fields_only


def test_inspect_pcap_publishes_the_candidate_dicts(fixture_pcap):
    """``protocols`` carries the documented six keys, decryptable TLS first."""
    protocols = inspect_pcap(
        pcap_path=fixture_pcap, detect_protocols=True
    )["protocols"]
    assert protocols
    assert set(protocols[0]) == {
        "protocol", "resource_type", "decryptable", "flows", "detail", "evidence",
    }
    assert protocols[0]["protocol"] == "tls"
    assert protocols[0]["resource_type"] == "tls-pcap"
    assert protocols[0]["decryptable"] is True
    # JSON-serialisable, because three of the four surfaces hand it to json.dumps.
    json.dumps(protocols)


# ---------------------------------------------------------------------------
# (2) detection is right about the cases that matter
# ---------------------------------------------------------------------------


def test_a_real_tls_capture_is_tls_and_decryptable(fixture_pcap):
    """The committed capture: one connection, ``tls``, first-party decryptable."""
    candidates = detect_protocols(fixture_pcap)
    assert [c.protocol for c in candidates] == ["tls"]
    only = candidates[0]
    assert only.resource_type == "tls-pcap"
    assert only.decryptable is True
    # One CONNECTION, not two directional flows — the de-duplication the TLS
    # session parser applies, so the two numbers cannot be read as two sessions.
    assert only.flows == 1
    assert only.evidence and ":" in only.evidence[0]


def test_plain_tcp_is_named_but_not_decryptable(tmp_path):
    """Classify opaque TCP as TCP without marking it decryptable."""
    path = _write_pcap(
        tmp_path / "opaque.pcap", _tcp_exchange(_OPAQUE, _OPAQUE)
    )
    candidates = detect_protocols(path)
    assert [c.protocol for c in candidates] == ["tcp"]
    assert candidates[0].resource_type == ""
    assert candidates[0].decryptable is False


def test_cleartext_http_is_named_as_http(tmp_path):
    """An HTTP/1.x start line in either direction names the connection."""
    path = _write_pcap(tmp_path / "http.pcap", _tcp_exchange(
        b"GET /index.html HTTP/1.1\r\nHost: example.test\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
    ))
    candidates = detect_protocols(path)
    assert [c.protocol for c in candidates] == ["http"]
    assert candidates[0].decryptable is False
    assert "nothing to decrypt" in candidates[0].detail


def test_ssh_is_named_from_its_identification_string(tmp_path):
    path = _write_pcap(tmp_path / "ssh.pcap", _tcp_exchange(
        b"SSH-2.0-OpenSSH_9.6\r\n", b"SSH-2.0-OpenSSH_9.6\r\n",
    ))
    candidates = detect_protocols(path)
    assert [c.protocol for c in candidates] == ["ssh"]
    assert candidates[0].decryptable is False


def test_plain_udp_is_named_but_not_decryptable(tmp_path):
    """Classify opaque UDP as UDP without marking it decryptable."""
    path = _write_pcap(tmp_path / "udp.pcap", [
        _udp_frame(CLIENT_IP, SERVER_IP, CLIENT_PORT, 443, _OPAQUE),
    ])
    candidates = detect_protocols(path)
    assert [c.protocol for c in candidates] == ["udp"]
    assert candidates[0].decryptable is False


def test_quic_is_recognised_from_its_long_header(tmp_path):
    path = _write_pcap(tmp_path / "quic.pcap", [
        _udp_frame(CLIENT_IP, SERVER_IP, CLIENT_PORT, 443, _QUIC_INITIAL),
    ])
    candidates = detect_protocols(path)
    assert [c.protocol for c in candidates] == ["quic"]
    # QUIC carries TLS 1.3, and the first-party pcap resource reads it from
    # UDP, so detection points at the same type it uses for TLS over TCP.
    assert candidates[0].resource_type == "tls-pcap"
    assert candidates[0].decryptable is True
    assert "version 0x00000001" in candidates[0].evidence[0]


def test_dtls_is_recognised_from_its_record_header(tmp_path):
    path = _write_pcap(tmp_path / "dtls.pcap", [
        _udp_frame(CLIENT_IP, SERVER_IP, CLIENT_PORT, 4433, _DTLS_RECORD),
    ])
    candidates = detect_protocols(path)
    assert [c.protocol for c in candidates] == ["dtls"]
    assert candidates[0].resource_type == "dtls-pcap"
    assert candidates[0].decryptable is True


def test_a_mixed_capture_reports_every_protocol_decryptable_first(tmp_path):
    """Ordering is part of the contract: decryptable, then most connections."""
    path = _write_pcap(tmp_path / "mixed.pcap", [
        *_tcp_exchange(_TLS_RECORD, _TLS_RECORD),
        *_tcp_exchange(_OPAQUE, _OPAQUE, client_port=CLIENT_PORT + 1),
        *_tcp_exchange(_OPAQUE, _OPAQUE, client_port=CLIENT_PORT + 2),
        *_tcp_exchange(_SSH_BANNER, _SSH_BANNER, client_port=CLIENT_PORT + 3),
    ])
    candidates = detect_protocols(path)
    assert [c.protocol for c in candidates] == ["tls", "tcp", "ssh"]
    assert [c.flows for c in candidates] == [1, 2, 1]
    assert [c.decryptable for c in candidates] == [True, False, False]


def test_both_directions_of_one_connection_count_as_one_flow(tmp_path):
    """A bidirectional pair is one connection, however many directions it has."""
    path = _write_pcap(tmp_path / "pair.pcap", _tcp_exchange(_OPAQUE, _OPAQUE))
    assert detect_protocols(path)[0].flows == 1


def test_evidence_is_bounded_and_deterministic(tmp_path):
    """Report four example flows and the number omitted in stable order."""
    packets = []
    for offset in range(12):
        packets += _tcp_exchange(_OPAQUE, _OPAQUE, client_port=CLIENT_PORT + offset)
    path = _write_pcap(tmp_path / "many.pcap", packets)

    first = detect_protocols(path)[0]
    assert first.flows == 12
    assert len(first.evidence) == 5          # 4 samples + the elision line
    assert first.evidence[-1] == "... and 8 more"
    # Stable across runs: flow dicts are ordered by packet arrival, and an error
    # naming different connections on each run is evidence of nothing.
    assert detect_protocols(path)[0].evidence == first.evidence


# ---------------------------------------------------------------------------
# (3) detection never raises
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("payload", [
    b"",                                        # empty file
    b"not a capture at all, just some text\n",  # wrong file entirely
    bytes(range(256)) * 4,                      # binary garbage
    b"\x0a\x0d\x0d\x0a" + b"\xff" * 32,         # pcapng magic, truncated body
])
def test_a_weird_file_yields_no_candidates_instead_of_raising(tmp_path, payload):
    """Return an empty candidate list for unsupported or malformed capture data."""
    path = tmp_path / "weird.bin"
    path.write_bytes(payload)
    assert detect_protocols(str(path)) == ()


def test_a_missing_file_yields_no_candidates(tmp_path):
    assert detect_protocols(str(tmp_path / "nope.pcap")) == ()


def test_a_capture_with_no_ip_traffic_yields_no_candidates(tmp_path):
    """An ARP-only capture is parseable and holds nothing we can name."""
    arp = dpkt.arp.ARP(sha=b"\x00" * 6, spa=b"\x0a\x00\x00\x01",
                       tha=b"\x00" * 6, tpa=b"\x0a\x00\x00\x02")
    eth = dpkt.ethernet.Ethernet(
        src=b"\x00" * 6, dst=b"\xff" * 6,
        type=dpkt.ethernet.ETH_TYPE_ARP, data=arp,
    )
    path = _write_pcap(tmp_path / "arp.pcap", [bytes(eth)])
    assert detect_protocols(path) == ()


# ---------------------------------------------------------------------------
# (4) decryptable is read from the LIVE registry, never a hardcoded list
# ---------------------------------------------------------------------------


def test_a_newly_registered_resource_type_makes_its_protocol_decryptable(
    tmp_path, extra_resource_type,
):
    """Mark a recognized protocol decryptable after its resource type is registered."""
    path = _write_pcap(tmp_path / "ssh.pcap",
                       _tcp_exchange(_SSH_BANNER, _SSH_BANNER, client_port=CLIENT_PORT + 3))
    assert detect_protocols(path)[0].decryptable is False

    extra_resource_type("ssh-pcap")
    only = detect_protocols(path)[0]
    assert only.protocol == "ssh"
    assert only.decryptable is True
    # Decryptable, but NOT trusted: an out-of-tree factory keeps the load
    # sandbox (the provenance rule C4b established).
    assert builtin_oracle.is_first_party_resource_type("ssh-pcap") is False


def test_the_resource_type_table_covers_every_detectable_protocol():
    """Check that the resource-type table covers every recognized protocol."""
    from memdiver.engine.resources import protocol_detect

    assert set(PROTOCOL_RESOURCE_TYPES) == set(protocol_detect._PROTOCOL_DETAILS)
    assert PROTOCOL_RESOURCE_TYPES["tls"] == DEFAULT_RESOURCE_TYPE


def test_detection_names_come_from_the_capture_adapter_table():
    """One entry per protocol: the adapter that verifies a protocol also names it here.

    The one deliberate exception is QUIC: its secrets are verified by the
    first-party ``tls-pcap`` resource (TLS 1.3 over QUIC), so detection names
    that type rather than the adapter's ``quic-pcap``.
    """
    from memdiver.engine.resources import protocol_detect
    from memdiver.engine.resources.pcap_adapters import ADAPTERS

    overridden = {"quic": "tls-pcap"}
    for adapter in ADAPTERS.values():
        expected = overridden.get(adapter.protocol, adapter.resource_type)
        assert PROTOCOL_RESOURCE_TYPES[adapter.protocol] == expected
        assert protocol_detect._PROTOCOL_DETAILS[adapter.protocol] == adapter.detection
        assert "{n}" in adapter.detection
    undecryptable = set(PROTOCOL_RESOURCE_TYPES) - set(ADAPTERS)
    assert undecryptable == {"http", "tcp", "udp"}
    assert all(PROTOCOL_RESOURCE_TYPES[name] == "" for name in undecryptable)


def test_a_candidate_describes_itself_for_an_error_message():
    decryptable = ProtocolCandidate(
        protocol="tls", resource_type="tls-pcap", decryptable=True,
        flows=1, detail="TLS record layer on 1 connection(s)",
    )
    assert "resource_type='tls-pcap'" in decryptable.describe()
    opaque = ProtocolCandidate(
        protocol="udp", resource_type="", decryptable=False,
        flows=2, detail="2 UDP association(s)",
    )
    assert "no registered resource can decrypt it" in opaque.describe()


# ---------------------------------------------------------------------------
# (5) the refusals — brute_force / n_sweep report, and refuse to guess
# ---------------------------------------------------------------------------


def _run_brute_force(tmp_path, pcap: str, **kwargs):
    """Run verification with a candidate file and the supplied packet capture."""
    reference = tmp_path / "ref.bin"
    reference.write_bytes(b"\x00" * 4096)
    candidates = tmp_path / "candidates.json"
    candidates.write_text(json.dumps({"regions": [{"offset": 0, "length": 32}]}))
    return tools_pipeline.brute_force(
        candidates_path=str(candidates),
        reference_path=str(reference),
        output_dir=str(tmp_path / "out"),
        pcap_path=pcap,
        **kwargs,
    )


def test_brute_force_error_names_what_the_capture_actually_holds(tmp_path):
    """Check that the verification error names the detected protocol and available resource types."""
    path = _write_pcap(tmp_path / "http.pcap", _tcp_exchange(
        b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n",
        b"HTTP/1.1 200 OK\r\n\r\n",
    ))
    with pytest.raises(CapabilityError) as excinfo:
        _run_brute_force(tmp_path, path)

    message = str(excinfo.value)
    assert excinfo.value.category is ErrorCategory.INVALID_INPUT
    # The original message, unchanged.
    assert "no complete TLS handshake found" in message
    # What is actually there, and that nothing can read it.
    assert "http" in message
    assert "no registered resource can decrypt it" in message
    assert "tls-pcap" in message


def test_brute_force_error_says_so_when_the_capture_is_unreadable(tmp_path):
    """A non-capture keeps its own diagnosis; detection adds only honesty."""
    path = tmp_path / "garbage.pcap"
    path.write_bytes(b"this is not a capture")
    with pytest.raises(CapabilityError) as excinfo:
        _run_brute_force(tmp_path, str(path))

    message = str(excinfo.value)
    assert excinfo.value.category is ErrorCategory.INVALID_INPUT
    assert "could not read capture" in message
    assert "no protocol MemDiver can name" in message


def test_brute_force_points_at_the_one_resource_type_that_could_work(
    tmp_path, extra_resource_type,
):
    """Name the usable resource type when the selected resource cannot read the capture.

    Report a precondition error so the caller can change the selection.
    """
    extra_resource_type("dtls-pcap")
    path = _write_pcap(tmp_path / "dtls.pcap", [
        _udp_frame(CLIENT_IP, SERVER_IP, CLIENT_PORT, 4433, _DTLS_RECORD),
    ])
    with pytest.raises(CapabilityError) as excinfo:
        _run_brute_force(tmp_path, path)

    message = str(excinfo.value)
    assert excinfo.value.category is ErrorCategory.PRECONDITION
    assert "resource_type='dtls-pcap'" in message
    assert "dtls" in message


def test_brute_force_refuses_to_pick_between_two_decryptable_protocols(
    tmp_path, extra_resource_type,
):
    """Require an explicit resource type when more than one protocol is decryptable.

    The diagnostic lists both supported protocol resources.
    """
    extra_resource_type("dtls-pcap")
    path = _write_pcap(tmp_path / "mixed.pcap", [
        *_tcp_exchange(_TLS_RECORD, _TLS_RECORD),
        _udp_frame(CLIENT_IP, SERVER_IP, CLIENT_PORT, 4433, _DTLS_RECORD),
    ])
    with pytest.raises(CapabilityError) as excinfo:
        _run_brute_force(tmp_path, path)

    message = str(excinfo.value)
    assert excinfo.value.category is ErrorCategory.PRECONDITION
    assert "2 protocols" in message
    assert "tls-pcap" in message and "dtls-pcap" in message
    assert "no default on purpose" in message


def test_tls_and_quic_share_one_resource_type_so_the_refusal_does_not_ask(tmp_path):
    """Two protocols, ONE resource type: there is nothing to choose between.

    ``tls-pcap`` reads TLS over TCP and over QUIC, so a capture holding both
    (and no minable handshake in either) already went through the only type
    that could help. Demanding a pick between ``['tls-pcap', 'tls-pcap']``
    would be a dead end; the refusal instead reports what is there, as for any
    capture the resource that was used cannot read.
    """
    path = _write_pcap(tmp_path / "mixed.pcap", [
        *_tcp_exchange(_TLS_RECORD, _TLS_RECORD),
        _udp_frame(CLIENT_IP, SERVER_IP, CLIENT_PORT, 443, _QUIC_INITIAL),
    ])
    with pytest.raises(CapabilityError) as excinfo:
        _run_brute_force(tmp_path, path)

    message = str(excinfo.value)
    assert excinfo.value.category is ErrorCategory.INVALID_INPUT
    assert "no complete TLS handshake found" in message
    assert "QUIC connection" in message
    assert "quic" in message and "tls" in message
    assert "protocols this build can decrypt" not in message


def test_the_refusal_is_shared_by_n_sweep(tmp_path, extra_resource_type):
    """One helper, two producers: a sweep and a brute force must not describe
    the same capture differently — a user comparing the two errors would
    reasonably conclude one of them is broken."""
    extra_resource_type("dtls-pcap")
    dump = tmp_path / "dump.bin"
    dump.write_bytes(b"\x00" * 4096)
    path = _write_pcap(tmp_path / "mixed.pcap", [
        *_tcp_exchange(_TLS_RECORD, _TLS_RECORD),
        _udp_frame(CLIENT_IP, SERVER_IP, CLIENT_PORT, 4433, _DTLS_RECORD),
    ])
    with pytest.raises(CapabilityError) as excinfo:
        tools_pipeline.n_sweep(
            source_paths=[str(dump)],
            output_dir=str(tmp_path / "out"),
            n_values=[1],
            pcap_path=path,
        )
    assert excinfo.value.category is ErrorCategory.PRECONDITION
    assert "2 protocols" in str(excinfo.value)


def test_the_refusal_helper_is_pure_over_a_capture_path(tmp_path):
    """Directly, so the branch table is testable without a brute-force run."""
    path = _write_pcap(tmp_path / "opaque.pcap", _tcp_exchange(_OPAQUE, _OPAQUE))
    error = tools_pipeline._pcap_protocol_refusal(
        path, DEFAULT_RESOURCE_TYPE, RuntimeError("original message")
    )
    assert isinstance(error, CapabilityError)
    assert error.category is ErrorCategory.INVALID_INPUT
    assert "original message" in str(error)
    assert "tcp" in str(error)


# ---------------------------------------------------------------------------
# (6) resource_type is reachable — an unactionable demand is not an error
# ---------------------------------------------------------------------------


def test_the_producers_accept_the_resource_type_the_refusal_demands():
    """The refusal says "name one with resource_type"; both producers take it."""
    import inspect as inspect_module

    for producer in (tools_pipeline.brute_force, tools_pipeline.n_sweep):
        params = inspect_module.signature(producer).parameters
        assert "resource_type" in params
        assert params["resource_type"].default == DEFAULT_RESOURCE_TYPE


def test_the_resource_type_reaches_the_oracle_config():
    """Check that the selected resource type reaches the shared oracle configuration."""
    config = tools_pipeline._pcap_oracle_config(
        "/c/session.pcap", None, None, None, "ssh-pcap"
    )
    assert config["resource_type"] == "ssh-pcap"
    # And the trusted-load exemption is NOT inherited by it.
    assert tools_pipeline._pcap_oracle_trusted(config) is False


def test_an_unknown_resource_type_is_refused_with_the_registry(tmp_path):
    """Reject an unknown resource type and list registered alternatives."""
    path = _write_pcap(tmp_path / "opaque.pcap", _tcp_exchange(_OPAQUE, _OPAQUE))
    with pytest.raises(CapabilityError) as excinfo:
        _run_brute_force(tmp_path, path, resource_type="tsl-pcap")

    message = str(excinfo.value)
    assert excinfo.value.category is ErrorCategory.INVALID_INPUT
    assert "unknown resource_type 'tsl-pcap'" in message
    assert "tls-pcap" in message


def test_the_up_front_check_gates_on_the_registry_not_a_name_list(
    extra_resource_type,
):
    """Accept a resource type registered by an external plugin.

    Check the selection guard directly. The in-process test registration
    is unavailable to the sandbox subprocess.
    """
    assert tools_pipeline._validate_resource_type(DEFAULT_RESOURCE_TYPE) is None
    with pytest.raises(CapabilityError):
        tools_pipeline._validate_resource_type("ssh-pcap")

    extra_resource_type("ssh-pcap")
    assert tools_pipeline._validate_resource_type("ssh-pcap") is None


def test_n_sweep_applies_the_same_up_front_check(tmp_path):
    """One helper, two producers — the sweep cannot accept what the run refuses."""
    dump = tmp_path / "dump.bin"
    dump.write_bytes(b"\x00" * 4096)
    with pytest.raises(CapabilityError) as excinfo:
        tools_pipeline.n_sweep(
            source_paths=[str(dump)],
            output_dir=str(tmp_path / "out"),
            n_values=[1],
            pcap_path=str(tmp_path / "any.pcap"),
            resource_type="nope",
        )
    assert excinfo.value.category is ErrorCategory.INVALID_INPUT
    assert "unknown resource_type 'nope'" in str(excinfo.value)


def test_mcp_tools_forward_both_new_parameters():
    """The generic signature-parity ratchet catches this too; asserted here so a
    C4a regression names C4a."""
    import inspect as inspect_module

    pytest.importorskip("mcp")
    from memdiver.mcp_server.server import create_server

    tools = {t.name: t for t in create_server()._tool_manager.list_tools()}
    assert "detect_protocols" in inspect_module.signature(
        tools["inspect_pcap"].fn).parameters
    for name in ("brute_force", "n_sweep"):
        params = inspect_module.signature(tools[name].fn).parameters
        assert "resource_type" in params
        assert params["resource_type"].default == DEFAULT_RESOURCE_TYPE


def test_mcp_inspect_pcap_returns_the_protocols_inline(fixture_pcap):
    """An agent handed a server-side path cannot read the capture, so the
    inventory has to come back in the response."""
    pytest.importorskip("mcp")
    from memdiver.mcp_server.server import create_server

    tools = {t.name: t for t in create_server()._tool_manager.list_tools()}
    payload = json.loads(
        tools["inspect_pcap"].fn(pcap_path=fixture_pcap, detect_protocols=True))
    assert payload["protocols"][0]["protocol"] == "tls"
    lean = json.loads(tools["inspect_pcap"].fn(pcap_path=fixture_pcap))
    assert "protocols" not in lean


def test_cli_exposes_all_three_spellings():
    from memdiver.cli import build_parser

    parser = build_parser()

    args = parser.parse_args(["inspect-pcap", "x.pcap"])
    assert args.protocols is False
    args = parser.parse_args(["inspect-pcap", "x.pcap", "--protocols"])
    assert args.protocols is True

    args = parser.parse_args(
        ["brute-force", "--candidates", "c.json", "--dump", "d", "-o", "o.json"])
    assert args.resource_type == DEFAULT_RESOURCE_TYPE
    args = parser.parse_args([
        "brute-force", "--candidates", "c.json", "--dump", "d", "-o", "o.json",
        "--resource-type", "dtls-pcap",
    ])
    assert args.resource_type == "dtls-pcap"

    args = parser.parse_args(
        ["n-sweep", "--runs-dir", "r", "--output-dir", "o",
         "--resource-type", "dtls-pcap"])
    assert args.resource_type == "dtls-pcap"


def test_cli_inspect_pcap_writes_the_protocols(tmp_path, fixture_pcap):
    import argparse

    from memdiver.cli.pipeline import _cmd_inspect_pcap

    out = tmp_path / "protocols.json"
    assert _cmd_inspect_pcap(argparse.Namespace(
        pcap=fixture_pcap, pcap_max_records=None, pcap_max_challenges=None,
        fields=False, protocols=True, output=str(out),
    )) == 0
    payload = json.loads(out.read_text())
    assert payload["protocols"][0]["protocol"] == "tls"


def test_cli_handlers_tolerate_a_namespace_without_the_new_flags(tmp_path,
                                                                fixture_pcap):
    """The handlers are also driven with hand-built Namespaces (the convention
    in ``tests/test_cli.py``), so every new flag is read with a defaulted
    ``getattr`` rather than an attribute access that would break them."""
    import argparse

    from memdiver.cli.pipeline import _cmd_inspect_pcap

    out = tmp_path / "lean.json"
    assert _cmd_inspect_pcap(argparse.Namespace(
        pcap=fixture_pcap, pcap_max_records=None, pcap_max_challenges=None,
        output=str(out),
    )) == 0
    assert "protocols" not in json.loads(out.read_text())


def test_web_route_defaults_to_no_detection_and_opts_in_on_request(fixture_pcap):
    """``ValidatePcapRequest.detect_protocols`` defaults False, so the arm
    request the UI has always sent keeps its exact response."""
    from fastapi.testclient import TestClient

    from memdiver.api.main import create_app
    from memdiver.api.routers.pcaps import ValidatePcapRequest

    assert ValidatePcapRequest(pcap_path="x.pcap").detect_protocols is False

    with TestClient(create_app()) as client:
        lean = client.post("/api/pcaps/validate", json={"pcap_path": fixture_pcap})
        assert lean.status_code == 200
        assert "protocols" not in lean.json()

        rich = client.post(
            "/api/pcaps/validate",
            json={"pcap_path": fixture_pcap, "detect_protocols": True},
        )
        assert rich.status_code == 200
        assert rich.json()["protocols"][0]["protocol"] == "tls"


def test_library_surface_carries_the_new_parameters():
    """``services.py`` re-exports the FUNCTION OBJECTS, so the library surface
    gets all three with no edit there — this pins that."""
    import inspect as inspect_module

    from memdiver import services

    assert "detect_protocols" in inspect_module.signature(
        services.inspect_pcap).parameters
    assert "resource_type" in inspect_module.signature(
        services.brute_force).parameters


# ---------------------------------------------------------------------------
# The extracted flow reader: the shim must not change what the TLS parser sees
# ---------------------------------------------------------------------------


def test_the_read_flows_shim_returns_exactly_what_the_method_did(fixture_pcap):
    """Check that protocol detection and the TLS parser group TCP flows identically."""
    from memdiver.engine.resources.tls_pcap import TlsPcapResource, read_flows

    resource = TlsPcapResource(fixture_pcap)
    assert resource._read_flows() == read_flows(fixture_pcap)


def test_read_flows_funnels_a_missing_capture_to_pcap_parse_error(tmp_path):
    """The message the extraction had to preserve, distinct from 'unreadable'."""
    from memdiver.engine.resources.tls_pcap import PcapParseError, read_flows

    missing = str(tmp_path / "nope.pcap")
    with pytest.raises(PcapParseError) as excinfo:
        read_flows(missing)
    assert "capture not found" in str(excinfo.value)


def test_read_flows_ignores_udp_exactly_as_before(tmp_path):
    """Check that the TLS flow reader excludes UDP payloads."""
    from memdiver.engine.resources.tls_pcap import read_flows

    path = _write_pcap(tmp_path / "udp.pcap", [
        _udp_frame(CLIENT_IP, SERVER_IP, CLIENT_PORT, 443, _QUIC_INITIAL),
    ])
    assert read_flows(path) == {}

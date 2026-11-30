"""End-to-end proof for TLS 1.3 over QUIC in the pcap resource.

Three layers, each against something MemDiver did not produce itself:

1. **Arithmetic** (``core.kdf_quic``) against the published test vectors of
   RFC 9001 Appendix A (QUIC v1 Initial keys, the ChaCha20 short-header packet)
   and RFC 9369 Appendix A (QUIC v2 Initial keys), plus RFC 9000 §A.3's
   packet-number example.
2. **Parse + verify** against ``tests/fixtures/pcap_quic/session_quic.pcap``:
   six real connections from aioquic (v1/v2, AES-128/256-GCM, ChaCha20, a
   Retry, a 0-RTT resumption) whose every logged secret must verify, pinned to
   its session, and whose session facts must match the keylog.
3. **A real browser** against ``chromium_quic.pcap``: Chromium's own QUIC stack
   on the client side, ground truth from the server's keylog.

Plus the resource-level contracts the TCP path already honours: the frozen
``describe_sessions`` keys, honest ``describe_capture`` accounting, the
per-direction cap, the ``quic`` switch, the mixed TCP+QUIC capture, and the
skip reasons for QUIC the parser cannot use.
"""

from __future__ import annotations

import json
import os
import socket
from pathlib import Path

import pytest

dpkt = pytest.importorskip("dpkt")

from memdiver.core.kdf_quic import (  # noqa: E402
    QUIC_V1,
    QUIC_V2,
    decode_packet_number,
    derive_quic_initial_keys,
    derive_quic_packet_keys,
    header_protector,
    open_packet,
    remove_header_protection,
)
from memdiver.engine.resources import quic_pcap  # noqa: E402
from memdiver.engine.resources.builtin_oracle import build_oracle  # noqa: E402
from memdiver.engine.resources.oracle import ResourceOracle  # noqa: E402
from memdiver.engine.resources.tls_pcap import (  # noqa: E402
    PcapParseError,
    TlsPcapResource,
    _open_reader,
)
from memdiver.engine.verification import HAS_CRYPTO  # noqa: E402

pytestmark = pytest.mark.skipif(not HAS_CRYPTO, reason="cryptography not installed")

_FIXTURES = Path(__file__).resolve().parent / "fixtures" / "pcap_quic"
_AIOQUIC_PCAP = _FIXTURES / "session_quic.pcap"
_AIOQUIC_MANIFEST = json.loads((_FIXTURES / "manifest.json").read_text())
_CHROMIUM_PCAP = _FIXTURES / "chromium_quic.pcap"
_CHROMIUM_MANIFEST = json.loads((_FIXTURES / "chromium_manifest.json").read_text())
_TLS13_TCP_PCAP = (
    Path(__file__).resolve().parent / "e2e" / "fixtures" / "pcap" / "session_tls13.pcap"
)
_TLS13_TCP_SECRET = bytes.fromhex(
    "34733aa526c1213555d78f7ca9da1b9c0e03b7d7ef203441ea5913a51521a43e"
)

_SECRET_LABELS = (
    "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
    "SERVER_HANDSHAKE_TRAFFIC_SECRET",
    "CLIENT_TRAFFIC_SECRET_0",
    "SERVER_TRAFFIC_SECRET_0",
    "CLIENT_EARLY_TRAFFIC_SECRET",
)


def _secrets(connection: dict):
    """``(label, secret)`` for every traffic secret a manifest entry logged."""
    for label in _SECRET_LABELS:
        if label in connection["secrets"]:
            yield label, bytes.fromhex(connection["secrets"][label])


# --------------------------------------------------------------------------- #
# (1) arithmetic against the RFC test vectors
# --------------------------------------------------------------------------- #

_RFC_DCID = bytes.fromhex("8394c8f03e515708")


def test_initial_keys_match_rfc9001_appendix_a():
    client, server = derive_quic_initial_keys(_RFC_DCID, QUIC_V1)
    assert client.key.hex() == "1f369613dd76d5467730efcbe3b1a22d"
    assert client.iv.hex() == "fa044b2f42a3fd3b46fb255c"
    assert client.hp.hex() == "9f50449e04a0e810283a1e9933adedd2"
    assert server.key.hex() == "cf3a5331653c364c88f0f379b6067e37"
    assert server.iv.hex() == "0ac1493ca1905853b0bba03e"
    assert server.hp.hex() == "c206b8d9b9f0f37644430b490eeaa314"


def test_initial_keys_match_rfc9369_appendix_a():
    client, server = derive_quic_initial_keys(_RFC_DCID, QUIC_V2)
    assert client.key.hex() == "8b1a0bc121284290a29e0971b5cd045d"
    assert client.iv.hex() == "91f73e2351d8fa91660e909f"
    assert client.hp.hex() == "45b95e15235d6f45a6b19cbcb0294ba9"
    assert server.key.hex() == "82db637861d55e1d011f19ea71d5d2a7"
    assert server.iv.hex() == "dd13c276499c0249d3310652"
    assert server.hp.hex() == "edf6d05c83121201b436e16877593c3a"


def test_chacha20_short_header_packet_matches_rfc9001_a5():
    """RFC 9001 §A.5: derive, unmask, recover pn 654360564, decrypt a PING."""
    secret = bytes.fromhex(
        "9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b"
    )
    keys = derive_quic_packet_keys(secret, 0x1303, QUIC_V1)
    assert keys.key.hex() == (
        "c6d98ff3441c3fe1b2182094f69caa2ed4b716b65488960a7a984979fb23e1c8"
    )
    assert keys.iv.hex() == "e0459b3474bdd0e44a41c144"
    assert keys.hp.hex() == (
        "25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4"
    )
    packet = bytes.fromhex("4cfe4189655e5cd55c41f69080575d7999c25a5bfb")
    mask = header_protector(keys)(packet[5:21])
    assert mask.hex() == "aefefe7d03"
    unprotected = remove_header_protection(packet[:1], packet[1:], mask)
    assert unprotected is not None
    assert unprotected.aad.hex() == "4200bff4"
    assert open_packet(keys, packet[:1], packet[1:], 654360564) == b"\x01"


def test_packet_number_decoding_matches_rfc9000_a3():
    assert decode_packet_number(0xA82F30EA, 0x9B32, 16) == 0xA82F9B32
    # Small numbers early in a connection: the position estimate is exact.
    assert decode_packet_number(-1, 0, 8) == 0
    assert decode_packet_number(4, 5, 8) == 5


# --------------------------------------------------------------------------- #
# (2) aioquic connections: parse + verify every logged secret
# --------------------------------------------------------------------------- #


def test_every_aioquic_secret_verifies_against_its_own_session():
    """25 secrets, six connections, every one confirmed -- and pinned.

    Pinning to the session's client_random proves the secret verifies against
    THAT connection's packets, which also proves the parser read the right
    ClientHello.random out of the Initial packets (a wrong random would leave
    the pinned resource with nothing to verify against).
    """
    for connection in _AIOQUIC_MANIFEST["connections"]:
        client_random = bytes.fromhex(connection["secrets"]["client_random"])
        oracle = ResourceOracle(
            TlsPcapResource(str(_AIOQUIC_PCAP), client_random=client_random)
        )
        for label, secret in _secrets(connection):
            assert oracle.verify(secret), (connection["client_port"], label)


def test_an_unpinned_hit_names_its_own_session():
    """Unpinned, the oracle still says WHICH session a secret opened.

    ``describe_match`` must return the keylog's client_random for every secret
    of every connection, so a brute-force hit can be paired with its keylog line
    without a per-session rerun.
    """
    oracle = build_oracle({"pcap": str(_AIOQUIC_PCAP)})
    for connection in _AIOQUIC_MANIFEST["connections"]:
        expected_version = "QUIC v2" if connection["quic_version"] == QUIC_V2 else "QUIC v1"
        for label, secret in _secrets(connection):
            assert oracle.verify(secret), (connection["client_port"], label)
            match = oracle.describe_match()
            assert match["client_random"] == connection["secrets"]["client_random"], label
            assert match["protocol"] == expected_version, label


def test_aioquic_session_facts_match_the_keylog():
    by_random = {
        c["secrets"]["client_random"]: c for c in _AIOQUIC_MANIFEST["connections"]
    }
    capture = TlsPcapResource(str(_AIOQUIC_PCAP)).describe_capture()
    assert capture["skipped"] == []
    assert capture["flow_count"] == 2 * len(by_random)
    assert len(capture["sessions"]) == len(by_random)
    for session in capture["sessions"]:
        connection = by_random[session["client_random"]]
        assert session["transport"] == "quic"
        assert session["version"] == "13"
        assert session["cipher_suite"] == connection["cipher_suite"]
        assert session["has_app_records"] is True


def test_quic_v2_and_zero_rtt_are_parsed_as_such():
    sessions = {
        s.client_random.hex(): s for s in TlsPcapResource(str(_AIOQUIC_PCAP))._parse_all()
    }
    for connection in _AIOQUIC_MANIFEST["connections"]:
        session = sessions[connection["secrets"]["client_random"]]
        expected = "2" if connection["quic_version"] == QUIC_V2 else "1"
        assert session.quic_version.name == expected
        kinds = {p.kind for p in session.client_packets}
        assert ("0rtt" in kinds) is connection["early_data"]


def test_wrong_secrets_never_verify():
    oracle = build_oracle({"pcap": str(_AIOQUIC_PCAP)})
    rng = __import__("random").Random(1234)
    for size in (32, 48):
        for _ in range(200):
            assert not oracle.verify(rng.randbytes(size))
    # A secret from one session must not verify against another session.
    first, second = _AIOQUIC_MANIFEST["connections"][:2]
    pinned = ResourceOracle(
        TlsPcapResource(
            str(_AIOQUIC_PCAP),
            client_random=bytes.fromhex(second["secrets"]["client_random"]),
        )
    )
    for _label, secret in _secrets(first):
        assert not pinned.verify(secret)


# --------------------------------------------------------------------------- #
# (3) Chromium's QUIC stack
# --------------------------------------------------------------------------- #


def test_every_chromium_secret_verifies():
    client_random = bytes.fromhex(_CHROMIUM_MANIFEST["secrets"]["client_random"])
    resource = TlsPcapResource(str(_CHROMIUM_PCAP), client_random=client_random)
    oracle = ResourceOracle(resource)
    labels = [label for label, _ in _secrets(_CHROMIUM_MANIFEST)]
    assert set(labels) >= {
        "CLIENT_HANDSHAKE_TRAFFIC_SECRET", "SERVER_HANDSHAKE_TRAFFIC_SECRET",
        "CLIENT_TRAFFIC_SECRET_0", "SERVER_TRAFFIC_SECRET_0",
    }
    for label, secret in _secrets(_CHROMIUM_MANIFEST):
        assert oracle.verify(secret), label


# --------------------------------------------------------------------------- #
# resource contracts
# --------------------------------------------------------------------------- #


def test_describe_sessions_keeps_its_frozen_shape_for_quic():
    sessions = TlsPcapResource(str(_AIOQUIC_PCAP)).describe_sessions()
    assert sessions
    for session in sessions:
        assert set(session) == {
            "client_random", "server_random", "version", "cipher_suite",
            "cipher_name", "client_app_records", "server_app_records",
            "has_app_records",
        }


def test_capture_accounting_matches_the_challenge_stream():
    resource = TlsPcapResource(str(_AIOQUIC_PCAP))
    capture = resource.describe_capture()
    emitted = list(TlsPcapResource(str(_AIOQUIC_PCAP)).challenges())
    assert capture["challenges_available"] == len(emitted)
    assert capture["challenges_returned"] == len(emitted)
    assert all(c.derivation.protocol == "QUIC" for c in emitted)
    for session in capture["sessions"]:
        # One challenge per protected packet: no sequence window for QUIC.
        assert session["challenges_available"] == session["app_records_seen"]


def test_the_record_cap_counts_quic_packets_per_direction():
    capped = TlsPcapResource(str(_AIOQUIC_PCAP), max_records_per_direction=1)
    capture = capped.describe_capture()
    assert capture["records_truncated"] is True
    for session in capture["sessions"]:
        assert session["challenges_available"] == 2      # one per direction
    # The first packet of each direction is its Handshake (or 0-RTT) packet, so
    # the handshake secrets still verify under the tightest cap.
    first = _AIOQUIC_MANIFEST["connections"][0]
    oracle = ResourceOracle(TlsPcapResource(
        str(_AIOQUIC_PCAP), max_records_per_direction=1,
        client_random=bytes.fromhex(first["secrets"]["client_random"]),
    ))
    assert oracle.verify(bytes.fromhex(first["secrets"]["SERVER_HANDSHAKE_TRAFFIC_SECRET"]))
    assert oracle.verify(bytes.fromhex(first["secrets"]["CLIENT_HANDSHAKE_TRAFFIC_SECRET"]))


def test_quic_can_be_switched_off():
    resource = TlsPcapResource(str(_AIOQUIC_PCAP), include_quic=False)
    assert resource.describe_sessions() == []
    with pytest.raises(PcapParseError, match="on one TCP connection\\)"):
        list(resource.challenges())
    with pytest.raises(PcapParseError):
        build_oracle({"pcap": str(_AIOQUIC_PCAP), "quic": False})
    assert len(build_oracle({"pcap": str(_AIOQUIC_PCAP), "quic": True})) > 0


def test_the_quic_switch_refuses_a_string():
    """``bool("false")`` is True; a quoted TOML value must not flip the switch."""
    with pytest.raises(ValueError, match="quic must be true or false"):
        build_oracle({"pcap": str(_AIOQUIC_PCAP), "quic": "false"})


def _merged_capture(tmp_path: Path) -> Path:
    """The committed TLS-over-TCP session and the aioquic capture in one file."""
    merged = tmp_path / "mixed.pcap"
    frames = []
    for source in (_TLS13_TCP_PCAP, _AIOQUIC_PCAP):
        with open(source, "rb") as handle:
            reader = _open_reader(handle)          # the TLS fixture is pcapng
            datalink = reader.datalink()
            for ts, buf in reader:
                frames.append((ts, buf, datalink))
    assert len({d for _ts, _buf, d in frames}) == 1, "fixtures share a link type"
    with open(merged, "wb") as handle:
        writer = dpkt.pcap.Writer(handle, linktype=frames[0][2])
        for ts, buf, _datalink in frames:
            writer.writepkt(buf, ts=ts)
    return merged


def test_a_mixed_capture_verifies_tcp_and_quic_in_one_resource(tmp_path):
    merged = _merged_capture(tmp_path)
    capture = TlsPcapResource(str(merged)).describe_capture()
    transports = [s["transport"] for s in capture["sessions"]]
    assert transports.count("tcp") == 1
    assert transports.count("quic") == len(_AIOQUIC_MANIFEST["connections"])
    oracle = build_oracle({"pcap": str(merged)})
    assert oracle.verify(_TLS13_TCP_SECRET)
    for connection in _AIOQUIC_MANIFEST["connections"]:
        for _label, secret in _secrets(connection):
            assert oracle.verify(secret)


# --------------------------------------------------------------------------- #
# what the parser reports instead of using
# --------------------------------------------------------------------------- #


def _udp_capture(path: Path, payloads) -> Path:
    with open(path, "wb") as handle:
        writer = dpkt.pcap.Writer(handle)
        for index, payload in enumerate(payloads):
            udp = dpkt.udp.UDP(sport=40001, dport=443, data=payload)
            udp.ulen = len(udp)
            ip = dpkt.ip.IP(
                src=socket.inet_aton("10.0.0.1"), dst=socket.inet_aton("10.0.0.2"),
                p=dpkt.ip.IP_PROTO_UDP, data=udp,
            )
            ip.len = len(ip)
            eth = dpkt.ethernet.Ethernet(type=dpkt.ethernet.ETH_TYPE_IP, data=ip)
            writer.writepkt(bytes(eth), ts=1.0 + index)
    return path


def test_an_undecryptable_initial_is_reported_not_dropped(tmp_path):
    """A QUIC v1 long header whose Initial does not open: ``no_client_hello``."""
    # v1 Initial: DCID(8), SCID(0), token(0), length 0x100, then 256 junk bytes.
    initial = (
        b"\xc0\x00\x00\x00\x01" + b"\x08" + os.urandom(8)
        + b"\x00\x00\x41\x00" + os.urandom(256)
    )
    pcap = _udp_capture(tmp_path / "bad.pcap", [initial])
    capture = TlsPcapResource(str(pcap)).describe_capture()
    assert capture["sessions"] == []
    assert capture["flow_count"] == 1
    assert [(e["reason"], e["transport"]) for e in capture["skipped"]] == [
        ("no_client_hello", "quic")
    ]


def test_an_unsupported_quic_version_is_reported(tmp_path):
    draft29 = b"\xc0\xff\x00\x00\x1d" + b"\x00\x00" + os.urandom(64)
    pcap = _udp_capture(tmp_path / "draft.pcap", [draft29])
    capture = TlsPcapResource(str(pcap)).describe_capture()
    assert capture["sessions"] == []
    (entry,) = capture["skipped"]
    assert entry["reason"] == quic_pcap.REASON_UNSUPPORTED_QUIC_VERSION
    assert entry["quic_versions"] == ["0xff00001d"]


def test_ordinary_udp_is_ignored_without_a_trace(tmp_path):
    dns = (
        b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        + b"\x07example\x03com\x00\x00\x01\x00\x01"
    )
    pcap = _udp_capture(tmp_path / "dns.pcap", [dns])
    capture = TlsPcapResource(str(pcap)).describe_capture()
    assert capture == {**capture, "sessions": [], "skipped": [], "flow_count": 0}


def test_a_client_random_pin_reports_the_other_quic_sessions(tmp_path):
    first = _AIOQUIC_MANIFEST["connections"][0]["secrets"]["client_random"]
    capture = TlsPcapResource(
        str(_AIOQUIC_PCAP), client_random=bytes.fromhex(first)
    ).describe_capture()
    mismatched = [e for e in capture["skipped"] if e["reason"] == "client_random_mismatch"]
    assert len(mismatched) == len(_AIOQUIC_MANIFEST["connections"]) - 1
    assert all(e["transport"] == "quic" for e in mismatched)


# --------------------------------------------------------------------------- #
# parser units
# --------------------------------------------------------------------------- #


def test_crypto_frames_are_reassembled_out_of_order():
    """Chromium shuffles CRYPTO fragments and interleaves PING/PADDING/ACK."""
    stream = bytes(range(200))
    frames = (
        b"\x01"                                            # PING
        + b"\x06" + b"\x40\x64" + b"\x40\x64" + stream[100:]  # CRYPTO off=100
        + b"\x02\x05\x00\x00\x00"                          # ACK
        + b"\x00\x00"                                      # PADDING
        + b"\x06\x00" + b"\x40\x64" + stream[:100]         # CRYPTO off=0
    )
    fragments = dict(quic_pcap._crypto_frames(frames))
    assert quic_pcap._joined(fragments) == stream
    # A gap ends the contiguous stream.
    assert quic_pcap._joined({0: b"ab", 5: b"cd"}) == b"ab"


def test_a_hello_retry_request_is_skipped():
    def server_hello(random: bytes, suite: int) -> bytes:
        body = b"\x03\x03" + random + b"\x00" + suite.to_bytes(2, "big") + b"\x00\x00\x00"
        return b"\x02" + len(body).to_bytes(3, "big") + body

    real = bytes(range(32))
    stream = server_hello(quic_pcap._HRR_RANDOM, 0x1302) + server_hello(real, 0x1301)
    assert quic_pcap._server_hello(stream) == (real, 0x1301)


def test_a_truncated_client_hello_still_yields_its_random():
    random = bytes(range(32, 64))
    stream = b"\x01\x00\x06\xdc\x03\x03" + random       # length says 1756 bytes
    assert quic_pcap._client_hello_random(stream) == random

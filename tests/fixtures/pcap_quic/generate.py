#!/usr/bin/env python3
"""Generate the committed QUIC pcap fixture: real QUIC connections + their keylog.

The QUIC half of the pcap oracle (``engine/resources/quic_pcap.py`` +
``ResourceOracle._check_quic``) is tested against connections produced by an
INDEPENDENT QUIC implementation, aioquic, so a derivation or header-protection
bug cannot cancel itself out the way it could in a capture built with
MemDiver's own ``core.kdf_quic``. aioquic is not a MemDiver dependency; this
script is run by hand and its outputs are committed:

    python -m venv /tmp/quicvenv && /tmp/quicvenv/bin/pip install aioquic dpkt
    /tmp/quicvenv/bin/python tests/fixtures/pcap_quic/generate.py

Outputs (next to this script):

* ``session_quic.pcap`` -- Ethernet/IPv4/UDP frames, one client port per
  connection, datagrams exactly as aioquic produced them.
* ``manifest.json`` -- per connection: version, suite, client port, and every
  TLS secret aioquic logged (NSS keylog labels), keyed by label.

The connections cover what the parser has to handle:

==========  =======  ======================  ====================================
port        version  suite                   what it exercises
==========  =======  ======================  ====================================
50001       v1       TLS_AES_128_GCM_SHA256  baseline, request/response on a stream
50002       v1       TLS_AES_256_GCM_SHA384  48-byte secrets, AES-256 header protection
50003       v1       TLS_CHACHA20_POLY1305   ChaCha20 header protection
50004       v2       TLS_AES_128_GCM_SHA256  QUIC v2 labels, salt and packet types
50005       v1       TLS_AES_128_GCM_SHA256  Retry (new Initial keys from the Retry SCID)
50006       v1       TLS_AES_128_GCM_SHA256  resumption with 0-RTT (early traffic secret)
==========  =======  ======================  ====================================

Everything is deterministic except the randomness inside aioquic (connection
IDs, randoms, key shares), so re-running produces a different but equivalent
capture -- re-commit both files together.
"""

from __future__ import annotations

import datetime
import ipaddress
import json
import os
import ssl
import tempfile
from pathlib import Path

import dpkt
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection
from aioquic.quic.events import StreamDataReceived
from aioquic.quic.packet import QuicProtocolVersion, encode_quic_retry, pull_quic_header
from aioquic.buffer import Buffer
from aioquic.tls import CipherSuite
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

HERE = Path(__file__).resolve().parent
CLIENT_IP, SERVER_IP = "10.0.0.1", "10.0.0.2"
SERVER_PORT = 443


def _certificate(directory: Path):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "quic.memdiver.test")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=3650))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("quic.memdiver.test")]), critical=False
        )
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = directory / "cert.pem", directory / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


class Capture:
    """Collects datagrams as Ethernet frames with a monotonic clock."""

    def __init__(self) -> None:
        self.frames: list = []
        self.clock = 1_700_000_000.0

    def add(self, src: tuple, dst: tuple, payload: bytes) -> None:
        udp = dpkt.udp.UDP(sport=src[1], dport=dst[1], data=payload)
        udp.ulen = len(udp)
        ip = dpkt.ip.IP(
            src=ipaddress.ip_address(src[0]).packed,
            dst=ipaddress.ip_address(dst[0]).packed,
            p=dpkt.ip.IP_PROTO_UDP,
            data=udp,
        )
        ip.len = len(ip)
        eth = dpkt.ethernet.Ethernet(
            src=b"\x02\x00\x00\x00\x00\x01", dst=b"\x02\x00\x00\x00\x00\x02",
            type=dpkt.ethernet.ETH_TYPE_IP, data=ip,
        )
        self.clock += 0.001
        self.frames.append((self.clock, bytes(eth)))

    def write(self, path: Path) -> None:
        with open(path, "wb") as handle:
            writer = dpkt.pcap.Writer(handle)
            for ts, frame in self.frames:
                writer.writepkt(frame, ts=ts)


def _read_keylog(path: Path) -> dict:
    secrets: dict = {}
    for line in path.read_text().splitlines():
        parts = line.split()
        if len(parts) == 3:
            secrets[parts[0]] = parts[2]
            secrets.setdefault("client_random", parts[1])
    return secrets


def _pump(client, server, caddr, saddr, capture, now, *, respond=True):
    """Move datagrams until both sides are quiet; echo stream data back."""
    for _ in range(200):
        moved = False
        for data, _addr in client.datagrams_to_send(now=now):
            capture.add(caddr, saddr, data)
            server.receive_datagram(data, caddr, now=now)
            moved = True
        for data, _addr in server.datagrams_to_send(now=now):
            capture.add(saddr, caddr, data)
            client.receive_datagram(data, saddr, now=now)
            moved = True
        event = server.next_event()
        while event is not None:
            if respond and isinstance(event, StreamDataReceived) and event.end_stream:
                server.send_stream_data(event.stream_id, b"pong " + event.data * 4, end_stream=True)
                moved = True
            event = server.next_event()
        while client.next_event() is not None:
            pass
        if not moved:
            return
    raise RuntimeError("connections did not settle")


def _connection(capture, cert, key, port, *, version, suite, keylog_dir,
                retry=False, ticket=None, ticket_store=None, early_data=False):
    keylog = keylog_dir / f"keylog_{port}.txt"
    client_cfg = QuicConfiguration(
        is_client=True,
        alpn_protocols=["memdiver-test"],
        cipher_suites=[suite],
        supported_versions=[version],
        server_name="quic.memdiver.test",
        verify_mode=ssl.CERT_NONE,
        secrets_log_file=open(keylog, "w"),
    )
    if ticket is not None:
        client_cfg.session_ticket = ticket
    server_cfg = QuicConfiguration(
        is_client=False,
        alpn_protocols=["memdiver-test"],
        cipher_suites=[suite],
        supported_versions=[version],
    )
    server_cfg.load_cert_chain(cert, key)

    caddr, saddr = (CLIENT_IP, port), (SERVER_IP, SERVER_PORT)
    now = capture.clock
    tickets: list = []
    client = QuicConnection(configuration=client_cfg, session_ticket_handler=tickets.append)
    client.connect(saddr, now=now)
    if early_data:
        client.send_stream_data(0, b"early ping", end_stream=True)

    server_kwargs = {}
    if ticket_store is not None:
        server_kwargs["session_ticket_fetcher"] = ticket_store.get
        server_kwargs["session_ticket_handler"] = lambda t: ticket_store.__setitem__(t.ticket, t)

    # The client's first flight decides how the server is built (as aioquic's
    # asyncio server does it): its Initial names the original DCID.
    first = [data for data, _a in client.datagrams_to_send(now=now)]
    for data in first:
        capture.add(caddr, saddr, data)
    header = pull_quic_header(Buffer(data=first[0]), host_cid_length=8)
    if retry:
        # Answer the first Initial with a Retry, then build the connection from
        # the client's second Initial (new DCID = the Retry's SCID).
        retry_scid = os.urandom(8)
        retry_packet = encode_quic_retry(
            version=header.version,
            source_cid=retry_scid,
            destination_cid=header.source_cid,
            original_destination_cid=header.destination_cid,
            retry_token=b"memdiver-retry-token",
        )
        capture.add(saddr, caddr, retry_packet)
        client.receive_datagram(retry_packet, saddr, now=now)
        server = QuicConnection(
            configuration=server_cfg,
            original_destination_connection_id=header.destination_cid,
            retry_source_connection_id=retry_scid,
            **server_kwargs,
        )
    else:
        server = QuicConnection(
            configuration=server_cfg,
            original_destination_connection_id=header.destination_cid,
            **server_kwargs,
        )
        for data in first:
            server.receive_datagram(data, caddr, now=now)

    _pump(client, server, caddr, saddr, capture, now)
    if not early_data:
        client.send_stream_data(0, b"ping " * 20, end_stream=True)
        _pump(client, server, caddr, saddr, capture, now)
    stream = client.get_next_available_stream_id()
    client.send_stream_data(stream, b"second request", end_stream=True)
    _pump(client, server, caddr, saddr, capture, now)
    client.close()
    _pump(client, server, caddr, saddr, capture, now, respond=False)
    client_cfg.secrets_log_file.close()
    return _read_keylog(keylog), tickets


def main() -> None:
    capture = Capture()
    manifest: dict = {"server": f"{SERVER_IP}:{SERVER_PORT}", "connections": []}
    v1, v2 = QuicProtocolVersion.VERSION_1, QuicProtocolVersion.VERSION_2
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        cert, key = _certificate(tmp_path)
        ticket_store: dict = {}
        plan = [
            (50001, v1, CipherSuite.AES_128_GCM_SHA256, {"ticket_store": ticket_store}),
            (50002, v1, CipherSuite.AES_256_GCM_SHA384, {}),
            (50003, v1, CipherSuite.CHACHA20_POLY1305_SHA256, {}),
            (50004, v2, CipherSuite.AES_128_GCM_SHA256, {}),
            (50005, v1, CipherSuite.AES_128_GCM_SHA256, {"retry": True}),
        ]
        tickets: list = []
        for port, version, suite, extra in plan:
            secrets, got = _connection(
                capture, cert, key, port, version=version, suite=suite,
                keylog_dir=tmp_path, **extra,
            )
            if port == 50001:
                tickets = got
            manifest["connections"].append({
                "client_port": port, "quic_version": int(version),
                "cipher_suite": int(suite), "retry": bool(extra.get("retry")),
                "early_data": False, "secrets": secrets,
            })
        if not tickets:
            raise RuntimeError("no session ticket for the 0-RTT connection")
        secrets, _ = _connection(
            capture, cert, key, 50006, version=v1, suite=CipherSuite.AES_128_GCM_SHA256,
            keylog_dir=tmp_path, ticket=tickets[-1], ticket_store=ticket_store,
            early_data=True,
        )
        manifest["connections"].append({
            "client_port": 50006, "quic_version": int(v1),
            "cipher_suite": int(CipherSuite.AES_128_GCM_SHA256), "retry": False,
            "early_data": True, "secrets": secrets,
        })
    capture.write(HERE / "session_quic.pcap")
    (HERE / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(f"{len(capture.frames)} datagrams, {len(manifest['connections'])} connections")


if __name__ == "__main__":
    main()

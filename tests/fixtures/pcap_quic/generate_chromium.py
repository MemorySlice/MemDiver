#!/usr/bin/env python3
"""Generate ``chromium_quic.pcap``: a real Chromium HTTP/3 connection + its secrets.

``generate.py`` covers the protocol matrix with aioquic on both ends. This
fixture adds the client that matters most in practice: Chromium's QUIC stack
(the one Chrome and every Cronet-based Android app ship), with its own packet
layout -- a ClientHello split over several Initials with shuffled CRYPTO
fragments, PING/PADDING interleaved, a zero-length client connection ID.

Setup: headless Chromium -> a UDP proxy that records every datagram -> an
aioquic HTTP/3 server. The server's keylog is the ground truth (an observer
outside the client), and Chromium is forced onto QUIC for the origin and told to
accept the throw-away certificate by its SPKI hash.

Needs aioquic + dpkt (not MemDiver dependencies) and a Chromium binary:

    python -m venv /tmp/quicvenv && /tmp/quicvenv/bin/pip install aioquic dpkt
    /tmp/quicvenv/bin/python tests/fixtures/pcap_quic/generate_chromium.py \\
        --workdir ~/quic-work [--chromium /snap/bin/chromium]

``--workdir`` must be writable by Chromium (a snap Chromium cannot see the
host's /tmp). Outputs, next to this script: ``chromium_quic.pcap`` and
``chromium_manifest.json`` (suite, Chromium version, and the server-side
secrets keyed by NSS label). Chromium's own keylog stays in the workdir: it
also holds the browser's background connections, which are not in the capture.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import datetime
import hashlib
import ipaddress
import json
import subprocess
from pathlib import Path

import dpkt
from aioquic.asyncio import serve
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ProtocolNegotiated
from aioquic.tls import CipherSuite
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

HERE = Path(__file__).resolve().parent
PROXY = ("127.0.0.1", 4433)
SERVER = ("127.0.0.1", 4434)


def _certificate(workdir: Path) -> str:
    """Write a throw-away cert/key; return the base64 SHA-256 of its SPKI."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=10))
        .add_extension(
            x509.SubjectAlternativeName([
                x509.DNSName("localhost"),
                x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
            ]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    (workdir / "cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (workdir / "key.pem").write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    spki = cert.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return base64.b64encode(hashlib.sha256(spki).digest()).decode()


class Recorder:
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


class _H3Server(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._h3 = None

    def quic_event_received(self, event) -> None:
        if isinstance(event, ProtocolNegotiated):
            self._h3 = H3Connection(self._quic)
        if self._h3 is None:
            return
        for h3_event in self._h3.handle_event(event):
            if isinstance(h3_event, HeadersReceived):
                body = b"<html><body>" + b"memdiver quic fixture " * 200 + b"</body></html>"
                self._h3.send_headers(h3_event.stream_id, [
                    (b":status", b"200"),
                    (b"content-type", b"text/html"),
                    (b"content-length", str(len(body)).encode()),
                ])
                self._h3.send_data(h3_event.stream_id, body, end_stream=True)
                self.transmit()


class _Proxy(asyncio.DatagramProtocol):
    """client <-> PROXY <-> SERVER, one upstream socket per client address."""

    def __init__(self, recorder: Recorder) -> None:
        self.recorder = recorder
        self.upstream: dict = {}

    def connection_made(self, transport) -> None:
        self.transport = transport

    def datagram_received(self, data: bytes, addr) -> None:
        self.recorder.add(addr, PROXY, data)
        pending = self.upstream.get(addr)
        if pending is None:
            loop = asyncio.get_event_loop()
            pending = self.upstream[addr] = asyncio.ensure_future(
                loop.create_datagram_endpoint(lambda: _Upstream(self, addr), remote_addr=SERVER)
            )

        async def _send() -> None:
            transport, _protocol = await pending
            transport.sendto(data)

        asyncio.ensure_future(_send())


class _Upstream(asyncio.DatagramProtocol):
    def __init__(self, proxy: _Proxy, client) -> None:
        self.proxy, self.client = proxy, client

    def datagram_received(self, data: bytes, addr) -> None:
        self.proxy.recorder.add(PROXY, self.client, data)
        self.proxy.transport.sendto(data, self.client)


async def _run(workdir: Path, chromium: str, suite: CipherSuite) -> dict:
    spki = _certificate(workdir)
    recorder = Recorder()
    server_keylog = workdir / "server.keylog"
    config = QuicConfiguration(
        is_client=False,
        alpn_protocols=H3_ALPN,
        cipher_suites=[suite],
        secrets_log_file=open(server_keylog, "w"),
    )
    config.load_cert_chain(workdir / "cert.pem", workdir / "key.pem")
    server = await serve(*SERVER, configuration=config, create_protocol=_H3Server)
    loop = asyncio.get_event_loop()
    await loop.create_datagram_endpoint(lambda: _Proxy(recorder), local_addr=PROXY)
    proc = await asyncio.create_subprocess_exec(
        chromium, "--headless=new", "--no-sandbox", "--disable-gpu",
        f"--user-data-dir={workdir / 'profile'}",
        "--enable-quic", "--origin-to-force-quic-on=localhost:4433",
        f"--ignore-certificate-errors-spki-list={spki}",
        "--host-resolver-rules=MAP localhost 127.0.0.1",
        f"--ssl-key-log-file={workdir / 'chromium.keylog'}",
        "--dump-dom", "https://localhost:4433/",
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
    )
    dom, _ = await asyncio.wait_for(proc.communicate(), 90)
    await asyncio.sleep(1)
    server.close()
    config.secrets_log_file.close()
    if b"memdiver quic fixture" not in dom:
        raise RuntimeError("Chromium did not load the page over QUIC")
    recorder.write(HERE / "chromium_quic.pcap")
    secrets: dict = {}
    for line in server_keylog.read_text().splitlines():
        label, client_random, secret = line.split()
        secrets[label] = secret
        secrets["client_random"] = client_random
    version = subprocess.run([chromium, "--version"], capture_output=True, text=True).stdout
    return {
        "client": version.strip().splitlines()[-1] if version else chromium,
        "cipher_suite": int(suite),
        "quic_version": 1,
        "datagrams": len(recorder.frames),
        "secrets": secrets,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--workdir", required=True, type=Path)
    parser.add_argument("--chromium", default="/snap/bin/chromium")
    args = parser.parse_args()
    args.workdir.mkdir(parents=True, exist_ok=True)
    manifest = asyncio.run(_run(args.workdir, args.chromium, CipherSuite.AES_128_GCM_SHA256))
    (HERE / "chromium_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(f"{manifest['datagrams']} datagrams from {manifest['client']}")


if __name__ == "__main__":
    main()

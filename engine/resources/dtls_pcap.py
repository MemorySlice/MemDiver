"""Read evidence from a DTLS 1.2 packet capture for master secret validation."""

from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
import struct
import re

import dpkt

from memdiver.core.kdf_tls import TLS12_CIPHER_SUITES, Tls12SuiteParams
from memdiver.engine.resources.challenge import DecryptionChallenge, DerivationContext
from memdiver.engine.resources.protocol_detect import _extract_udp
from memdiver.engine.resources.tls_pcap import _open_reader

_VERSION = b"\xfe\xfd"
_SUITES = {code: suite for code, suite in TLS12_CIPHER_SUITES.items() if suite.verifier.endswith("-GCM")}
for code, key_bytes in {
    0xC0A0: 16, 0xC0A1: 32, 0xC0A2: 16, 0xC0A3: 32,
    0xC0A8: 16, 0xC0A9: 32, 0xC0AA: 16, 0xC0AB: 32, 0xC0AE: 16, 0xC0AF: 32,
}.items():
    cipher = f"AES-{key_bytes * 8}-CCM-8"
    _SUITES[code] = Tls12SuiteParams(cipher, key_bytes, 4, 0, 8, "sha256", cipher, True)


@dataclass
class _Hello:
    data: bytearray
    present: bytearray
    valid: bool = True

    def insert(self, offset: int, fragment: bytes) -> None:
        for index, byte in enumerate(fragment, offset):
            if self.present[index] and self.data[index] != byte:
                self.valid = False
            self.data[index] = byte
            self.present[index] = 1


def _records(payload: bytes):
    while len(payload) >= 13:
        header = payload[:13]
        end = 13 + int.from_bytes(header[11:], "big")
        if end > len(payload):
            return
        yield header, payload[13:end]
        payload = payload[end:]


def _hello_fragments(payload: bytes):
    while len(payload) >= 12:
        kind = payload[0]
        length = int.from_bytes(payload[1:4], "big")
        sequence = int.from_bytes(payload[4:6], "big")
        offset = int.from_bytes(payload[6:9], "big")
        size = int.from_bytes(payload[9:12], "big")
        end = 12 + size
        if end > len(payload) or offset + size > length:
            return
        if kind in (1, 2) and 34 <= length <= 65535:
            yield kind, sequence, length, offset, payload[12:end]
        payload = payload[end:]


class DtlsPcapResource:
    protocol = "DTLS"

    def __init__(self, path: Path, client_random: bytes | None = None, frames: set[int] | None = None, decode_as: str = ""):
        self.path = path
        self.client_random = client_random
        self.frames = frames
        port = re.fullmatch(r"udp\.port==([0-9]{1,5})", decode_as)
        if decode_as and (port is None or not 1 <= int(port[1]) <= 65535):
            raise ValueError("DTLS Decode As expects udp.port==PORT")
        self.port = int(port[1]) if port else None

    def challenges(self):
        fragments = {}
        protected = defaultdict(list)
        try:
            with self.path.open("rb") as handle:
                reader = _open_reader(handle)
                for frame, (_, raw) in enumerate(reader, 1):
                    entry = _extract_udp(reader.datalink(), raw, require_complete=True)
                    if entry is None:
                        continue
                    flow, payload = entry
                    if self.port is not None and self.port not in (flow[1], flow[3]):
                        continue
                    for header, body in _records(payload):
                        if header[0] == 22 and header[1:3] in (_VERSION, b"\xfe\xff") and header[3:5] == b"\0\0":
                            for kind, sequence, length, offset, piece in _hello_fragments(body):
                                key = flow, kind, sequence
                                if key not in fragments:
                                    if len(fragments) >= 512:
                                        continue
                                    fragments[key] = _Hello(bytearray(length), bytearray(length))
                                hello = fragments[key]
                                if len(hello.data) != length:
                                    hello.valid = False
                                else:
                                    hello.insert(offset, piece)
                        if (header[1:5] == _VERSION + b"\0\x01"
                                and header[0] in (21, 22, 23)
                                and (not self.frames or frame in self.frames)
                                and len(protected[flow]) < 32):
                            protected[flow].append((frame, header, body))
        except (OSError, ValueError, dpkt.Error, struct.error) as exc:
            raise ValueError("could not read DTLS capture") from exc

        clients = defaultdict(set)
        servers = defaultdict(set)
        for (flow, kind, _), hello in fragments.items():
            data = hello.data
            if not hello.valid or not all(hello.present):
                continue
            random = bytes(data[2:34])
            if kind == 1 and (self.client_random is None or self.client_random == random):
                clients[flow].add(random)
            elif kind == 2 and len(data) >= 38 and data[:2] == _VERSION:
                suite_offset = 35 + data[34]
                if suite_offset + 3 <= len(data) and data[suite_offset + 2] == 0:
                    suites = _SUITES.get(int.from_bytes(data[suite_offset:suite_offset + 2], "big"))
                    servers[flow].add((random, suites))

        for flow, randoms in clients.items():
            src, sport, dst, dport = flow
            reverse = dst, dport, src, sport
            if len(randoms) != 1 or len(servers[reverse]) != 1:
                continue
            client_random = next(iter(randoms))
            server_random, suite = next(iter(servers[reverse]))
            if suite is None:
                continue
            tag_length = 8 if suite.verifier.endswith("-CCM-8") else 16
            for frame, header, body in (*protected[flow], *protected[reverse]):
                if len(body) < 8 + tag_length:
                    continue
                length = len(body) - 8 - tag_length
                yield DecryptionChallenge(
                    cipher=suite.verifier,
                    ciphertext=body[8:],
                    aad=header[3:11] + header[:3] + length.to_bytes(2, "big"),
                    derivation=DerivationContext(
                        protocol="DTLS", version="12", client_random=client_random,
                        server_random=server_random, cipher_suite=suite, record_iv=body[:8],
                    ),
                    frame=frame,
                )

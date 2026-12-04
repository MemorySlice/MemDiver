"""SSH transport: identification, cleartext packets, KEXINIT negotiation."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from .pcap import ReassembledStream
from .wire import CHACHA, DIRECTIONS, MAX_PACKET_LENGTH, MSG_KEXINIT, MSG_NEWKEYS, Reader, STRICT_KEX_CLIENT, STRICT_KEX_SERVER, read_u32


KEXINIT_FIELDS = ("kex", "hostkey", "enc_c2s", "enc_s2c", "mac_c2s", "mac_s2c",
                  "comp_c2s", "comp_s2c", "lang_c2s", "lang_s2c")


@dataclass
class SshHalf:
    """One direction of an SSH connection up to and after the first NEWKEYS."""
    stream: ReassembledStream
    version: str = ""
    kexinit: Optional[Dict[str, List[str]]] = None
    cookie: Optional[bytes] = None  # of the first KEXINIT: the connection identity
    clear_packets: int = 0
    encrypted_start: Optional[int] = None
    problem: str = ""  # why the cleartext part could not be read


def read_version_line(data: bytes) -> Tuple[str, Optional[int]]:
    """Return the SSH identification string and the offset after it (RFC 4253 4.2)."""
    position = 0
    while True:
        end = data.find(b"\n", position)
        if end < 0:
            return "", None
        line, position = data[position:end].rstrip(b"\r"), end + 1
        if line.startswith(b"SSH-"):
            return line.decode("ascii", "replace"), position


def parse_kexinit(payload: bytes) -> Dict[str, List[str]]:
    reader = Reader(payload, 1 + 16)  # message number, cookie
    return {name: reader.name_list() for name in KEXINIT_FIELDS}


def parse_half(stream: ReassembledStream) -> SshHalf:
    """Read the identification line and the cleartext packets through NEWKEYS."""
    half = SshHalf(stream)
    data = stream.data
    half.version, position = read_version_line(data)
    while position is not None and position + 5 <= len(data):
        length = read_u32(data, position)
        if not 5 <= length <= MAX_PACKET_LENGTH or position + 4 + length > len(data):
            break
        payload = data[position + 5:position + 4 + length - data[position + 4]]
        position += 4 + length
        half.clear_packets += 1
        if payload[:1] == bytes([MSG_KEXINIT]) and half.kexinit is None:
            if not read_kexinit(half, payload):
                break
        elif payload[:1] == bytes([MSG_NEWKEYS]):
            half.encrypted_start = position
            break
    return half


def read_kexinit(half: SshHalf, payload: bytes) -> bool:
    """Store the KEXINIT lists and cookie; on a malformed one record the problem instead."""
    try:
        half.kexinit = parse_kexinit(payload)
    except (ValueError, struct.error) as error:
        half.problem = "malformed KEXINIT (%s)" % error
        return False
    half.cookie = payload[1:17]
    return True


@dataclass
class Negotiated:
    kex: Optional[str]
    hostkey: Optional[str]
    strict_kex: bool
    cipher: Dict[str, Optional[str]]
    mac: Dict[str, Optional[str]]
    compression: Dict[str, Optional[str]]


def negotiate(client: Dict[str, List[str]], server: Dict[str, List[str]]) -> Negotiated:
    """RFC 4253 7.1: the first client algorithm that the server also supports."""
    def first_common(name: str) -> Optional[str]:
        return next((algorithm for algorithm in client[name] if algorithm in server[name]), None)

    cipher = {direction: first_common("enc_" + direction) for direction in DIRECTIONS}
    mac = {direction: None if cipher[direction] == CHACHA or "gcm" in (cipher[direction] or "")
           else first_common("mac_" + direction) for direction in DIRECTIONS}
    strict = STRICT_KEX_CLIENT in client["kex"] and STRICT_KEX_SERVER in server["kex"]
    compression = {direction: first_common("comp_" + direction) for direction in DIRECTIONS}
    return Negotiated(first_common("kex"), first_common("hostkey"), strict, cipher, mac, compression)

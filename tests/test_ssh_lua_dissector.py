"""End-to-end tests of the Wireshark Lua dissector ``ssh_session_keys.lua`` under tshark.

Each test synthesizes a small SSH session (chacha20-poly1305 or aes128-ctr), writes a
pcap, derives the key file with :func:`memdiver.core.decryption_helper.ssh_decrypt.keyfile.build_keyfile`
and runs tshark with the dissector. The session builder is a small local copy (the
packet sealing itself comes from ``tests/_ssh_chacha_fixtures``) so these tests do not
depend on private helpers of ``tests/test_ssh_session_key_tools.py``.
"""

from __future__ import annotations

import hmac
import json
import re
import shutil
import struct
import subprocess
from pathlib import Path
from typing import Dict, List, Sequence, Tuple

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from memdiver.core.decryption_helper.ssh_decrypt import keyfile, lua_path
from memdiver.core.decryption_helper.ssh_decrypt import wire as ssh_wire
from tests import _ssh_chacha_fixtures as F

TSHARK = shutil.which("tshark")
pytestmark = pytest.mark.skipif(TSHARK is None, reason="tshark is not on PATH")

CLIENT, SERVER = ("10.0.0.1", 40000), ("10.0.0.2", 22)
ISN = {"c2s": 1000, "s2c": 50000}
COOKIES = {"c2s": bytes(range(16)), "s2c": bytes(range(16, 32))}
CHACHA = ssh_wire.CHACHA
CHACHA_KEYS = {"c2s": (bytes(range(64)), b"", b""), "s2c": (bytes(range(64, 128)), b"", b"")}
AES_KEYS = {"c2s": (b"\x11" * 16, b"\x21" * 16, b"\x31" * 32),
            "s2c": (b"\x12" * 16, b"\x22" * 16, b"\x32" * 32)}
AES_MAC = "hmac-sha2-256"
CLEAR_PACKETS = 3  # KEXINIT, KEX_ECDH_*, NEWKEYS: the first encrypted seq without strict KEX

EXPECTED = {"c2s": ["SERVICE_REQUEST", "USERAUTH_REQUEST", "CHANNEL_DATA"],
            "s2c": ["SERVICE_ACCEPT", "USERAUTH_SUCCESS", "CHANNEL_DATA"]}


# --------------------------------------------------------------------------- session builder

def _ssh_string(value: bytes) -> bytes:
    return struct.pack(">I", len(value)) + value


def _packet_body(payload: bytes, block: int, length_counts: bool) -> bytes:
    padding = 4
    while (1 + len(payload) + padding + (4 if length_counts else 0)) % block:
        padding += 1
    return bytes([padding]) + payload + bytes(range(1, padding + 1))


def _kexinit(cookie: bytes, cipher: str, mac: str) -> bytes:
    lists = ["curve25519-sha256", "ssh-ed25519", cipher, cipher, mac, mac, "none", "none", "", ""]
    return (bytes([20]) + cookie + b"".join(_ssh_string(name.encode()) for name in lists)
            + b"\x00" + bytes(4))


def _clear_packet(payload: bytes) -> bytes:
    body = _packet_body(payload, 8, True)
    return struct.pack(">I", len(body)) + body


def _seal(cipher: str, keys: Tuple[bytes, bytes, bytes], payloads: Sequence[bytes]) -> bytes:
    key, iv, mac_key = keys
    if cipher == CHACHA:
        return b"".join(b"".join(F.seal(key, CLEAR_PACKETS + index, _packet_body(p, 8, False)))
                        for index, p in enumerate(payloads))
    encryptor = Cipher(algorithms.AES(key), modes.CTR(iv)).encryptor()
    sealed = b""
    for index, payload in enumerate(payloads):
        body = _packet_body(payload, 16, True)
        plain = struct.pack(">I", len(body)) + body
        tag = hmac.new(mac_key, struct.pack(">I", CLEAR_PACKETS + index) + plain, "sha256").digest()
        sealed += encryptor.update(plain) + tag
    return sealed


def _payloads(direction: str) -> List[bytes]:
    if direction == "c2s":
        return [bytes([5]) + _ssh_string(b"ssh-userauth"),
                bytes([50]) + _ssh_string(b"alice") + _ssh_string(b"ssh-connection")
                + _ssh_string(b"password") + b"\x00" + _ssh_string(b"hunter2"),
                bytes([94]) + struct.pack(">I", 0) + _ssh_string(b"uname -a\n")]
    return [bytes([6]) + _ssh_string(b"ssh-userauth"), bytes([52]),
            bytes([94]) + struct.pack(">I", 0) + _ssh_string(b"Linux memdiver\n")]


def _session(cipher: str, mac: str, keys: Dict[str, tuple]) -> Dict[str, Tuple[bytes, int, int]]:
    """direction -> (stream bytes, end of its KEXINIT, offset where the encrypted packets start)."""
    streams = {}
    for direction in ("c2s", "s2c"):
        hello = b"SSH-2.0-OpenSSH_9.6\r\n" + _clear_packet(_kexinit(COOKIES[direction], cipher, mac))
        rest = [bytes([30 if direction == "c2s" else 31]) + _ssh_string(b"\x09" * 32), bytes([21])]
        head = hello + b"".join(_clear_packet(p) for p in rest)
        sealed = _seal(cipher, keys[direction], _payloads(direction))
        streams[direction] = (head + sealed, len(hello), len(head))
    return streams


# --------------------------------------------------------------------------- pcap / key file

def _tcp_frame(source, destination, seq: int, flags: int, payload: bytes = b"") -> bytes:
    tcp = struct.pack(">HHIIBBHHH", source[1], destination[1], seq, 0, 5 << 4, flags, 65535, 0, 0)
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp) + len(payload), 0, 0x4000, 64, 6, 0,
                     bytes(map(int, source[0].split("."))), bytes(map(int, destination[0].split("."))))
    return bytes(12) + struct.pack(">H", 0x0800) + ip + tcp + payload


def _chunks(start: int, end: int, size: int = 200) -> List[Tuple[int, int]]:
    return [(offset, min(offset + size, end)) for offset in range(start, end, size)]


def _plain_segments(stream) -> List[Tuple[int, int]]:
    return _chunks(stream[2], len(stream[0]))


def _write_pcap(path: Path, streams, encrypted: Dict[str, List[Tuple[int, int]]]) -> None:
    """SYN/SYN-ACK, both KEXINITs, the rest of the handshakes, then the encrypted (start, end) ranges.

    The two KEXINITs come before either NEWKEYS, as on a real connection.
    """
    frames = [_tcp_frame(CLIENT, SERVER, ISN["c2s"], 0x02), _tcp_frame(SERVER, CLIENT, ISN["s2c"], 0x12)]
    phases = [{d: [(0, streams[d][1])] for d in streams},
              {d: [(streams[d][1], streams[d][2])] for d in streams}, encrypted]
    for phase in phases:
        for direction in ("c2s", "s2c"):
            data = streams[direction][0]
            source, destination = (CLIENT, SERVER) if direction == "c2s" else (SERVER, CLIENT)
            for start, end in phase[direction]:
                frames.append(_tcp_frame(source, destination, ISN[direction] + 1 + start, 0x18,
                                         data[start:end]))
    records = b"".join(struct.pack("<IIII", 1700000000 + index, 0, len(frame), len(frame)) + frame
                       for index, frame in enumerate(frames))
    path.write_bytes(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + records)


def _key_rows(cipher: str, keys) -> List[dict]:
    def row(direction, kind, row_cipher, value):
        return {"implementation": "openssh", "tier": "B", "direction": direction, "kind": kind,
                "letter": "", "cipher": row_cipher, "key_hex": value.hex(), "length": len(value),
                "addresses": ["0x1000"], "proven": "unverified", "detail": "", "locator": "",
                "context": "newkeys[] 0x1000"}
    rows = []
    for direction, (key, iv, mac_key) in keys.items():
        rows.append(row(direction, "key", cipher, key))
        if cipher != CHACHA:
            rows += [row(direction, "iv", cipher, iv), row(direction, "mac", AES_MAC, mac_key)]
    return rows


def _write_keyfile(tmp_path: Path, pcap: Path, cipher: str, keys) -> Path:
    keys_json = tmp_path / "ssh_keys.json"
    keys_json.write_text(json.dumps([{"pid": 4242, "process": "sshd-session", "scope": "process:4242",
                                      "stats": {}, "rows": _key_rows(cipher, keys)}]))
    out = tmp_path / "ssh_session_keys.txt"
    out.write_text("\n".join(keyfile.build_keyfile(str(keys_json), str(pcap))) + "\n")
    return out


# --------------------------------------------------------------------------- tshark

def _tshark(tmp_path: Path, pcap: Path, keys: Path, *fields: str) -> List[List[str]]:
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    command = [TSHARK, "-X", "lua_script:%s" % lua_path(), "-o", "sshdec.keyfile:%s" % keys,
               "-r", str(pcap), "-Y", "sshdec", "-T", "fields", "-E", "occurrence=a",
               "-E", "aggregator=|"]
    for field in fields:
        command += ["-e", field]
    result = subprocess.run(command, capture_output=True, text=True, timeout=120,
                            env={"HOME": str(home), "PATH": "/usr/bin:/bin"})
    output = result.stdout + result.stderr
    assert result.returncode == 0, output
    assert not re.search(r"lua.*error|attempt to", output, re.IGNORECASE), output
    return [line.split("\t") for line in result.stdout.splitlines()]


def _decoded(tmp_path: Path, pcap: Path, keys: Path) -> Dict[str, List[Tuple[int, str]]]:
    """direction -> [(ssh seq, message name)] in frame order."""
    packets: Dict[str, List[Tuple[int, str]]] = {"c2s": [], "s2c": []}
    for directions, seqs, names in _tshark(tmp_path, pcap, keys, "sshdec.direction", "sshdec.seq",
                                           "sshdec.msg_name"):
        if not names:
            continue
        for direction, seq, name in zip(directions.split("|"), seqs.split("|"), names.split("|")):
            packets[direction].append((int(seq), name))
    return packets


def _notes(tmp_path: Path, pcap: Path, keys: Path) -> str:
    return "\n".join(row[0] for row in _tshark(tmp_path, pcap, keys, "sshdec.note"))


def _expected(direction: str) -> List[Tuple[int, str]]:
    return [(CLEAR_PACKETS + index, name) for index, name in enumerate(EXPECTED[direction])]


def _normal_capture(tmp_path: Path, cipher: str, mac: str, keys):
    streams = _session(cipher, mac, keys)
    pcap = tmp_path / "ssh.pcap"
    _write_pcap(pcap, streams, {d: _plain_segments(streams[d]) for d in streams})
    return streams, pcap


# --------------------------------------------------------------------------- tests

@pytest.mark.parametrize("cipher, mac, keys", [(CHACHA, AES_MAC, CHACHA_KEYS),
                                               ("aes128-ctr", AES_MAC, AES_KEYS)])
def test_lua_decodes_a_normal_session(tmp_path, cipher, mac, keys):
    _, pcap = _normal_capture(tmp_path, cipher, mac, keys)
    decoded = _decoded(tmp_path, pcap, _write_keyfile(tmp_path, pcap, cipher, keys))
    assert decoded == {"c2s": _expected("c2s"), "s2c": _expected("s2c")}


def test_lua_drains_a_queued_segment_that_an_overlapping_retransmission_covers(tmp_path):
    """A queued segment starting before next_seq must be trimmed and drained, not stall the stream.

    Inside the encrypted c2s bytes: [x+40, x+120) arrives first (queued), then a retransmission
    [x, x+80) overlaps its head, then the rest. The old reassembler only looked up a queued
    segment starting exactly at next_seq (x+80) and stopped the direction for good.
    """
    streams = _session(CHACHA, AES_MAC, CHACHA_KEYS)
    data, _, x = streams["c2s"]
    segments = {"c2s": [(x + 40, x + 120), (x, x + 80), (x + 120, len(data))],
                "s2c": _plain_segments(streams["s2c"])}
    pcap = tmp_path / "ssh.pcap"
    _write_pcap(pcap, streams, segments)
    decoded = _decoded(tmp_path, pcap, _write_keyfile(tmp_path, pcap, CHACHA, CHACHA_KEYS))
    assert decoded == {"c2s": _expected("c2s"), "s2c": _expected("s2c")}


def test_lua_wrong_key_stops_the_direction_with_a_note(tmp_path):
    _, pcap = _normal_capture(tmp_path, CHACHA, AES_MAC, CHACHA_KEYS)
    keys = _write_keyfile(tmp_path, pcap, CHACHA, CHACHA_KEYS)
    good = CHACHA_KEYS["c2s"][0]
    text = keys.read_text()
    assert good[:32].hex() in text  # the key file carries the c2s key we are about to break
    keys.write_text(text.replace(good[:32].hex(), "ee" * 32).replace(good[32:].hex(), "dd" * 32))
    decoded = _decoded(tmp_path, pcap, keys)
    assert decoded["c2s"] == [] and decoded["s2c"] == _expected("s2c")
    assert re.search(r"c2s: seq 3 does not decrypt to a sane packet length; stopped",
                     _notes(tmp_path, pcap, keys))

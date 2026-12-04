"""memdiver.core.decryption_helper.ssh_decrypt: SSH session decryption with the session keys memdiver.ssh.SSHKeys exports.

Known-answer tests anchor the primitives to published vectors: the tool's OpenSSH ChaCha20
nonce layout against RFC 8439 2.4.2, and the AES-CTR opener against NIST SP 800-38A F.5.1.
A ``chacha20-poly1305@openssh.com`` packet is sealed with the independent pure-Python
ChaCha20/Poly1305 of ``vol3plugins/linux/secrets/chacha.py`` (RFC 8439, tested there), so the
K_1/K_2 split, the counters and the tag are not checked against the tool's own code. Synthetic
captures (SSH sessions sealed with ``cryptography`` via tests/_ssh_chacha_fixtures.py) run the
decrypter end to end. The ``memdiver ssh`` subcommands and the converter run in process; the
tools/ssh/ wrapper scripts run as the README says (``python -I``) from a foreign cwd.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import stat
import struct
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from memdiver.cli import build_parser
from memdiver.cli import _ssh_decrypt_pcap as decrypt
from memdiver.cli import _ssh_keyfile as keyfile_cli
from memdiver.cli.ssh import _cmd_ssh
from memdiver.core.decryption_helper.ssh_decrypt import iv_recovery, keyfile, lua_path, matching, openers, session
from memdiver.core.decryption_helper.ssh_decrypt import keys as key_sets
from memdiver.core.decryption_helper.ssh_decrypt import pcap as pcap_reader
from memdiver.core.decryption_helper.ssh_decrypt import transport
from memdiver.core.decryption_helper.ssh_decrypt import wire as ssh_wire
from memdiver.core.service_errors import UnsupportedFormatError
from memdiver.vol3plugins.linux.secrets import chacha
from tests import _ssh_chacha_fixtures as F

TOOLS = Path(__file__).resolve().parents[1] / "tools" / "ssh"
DECRYPTER_PATH = TOOLS / "decrypt_ssh_session_keys.py"
CONVERTER_PATH = TOOLS / "ssh_keyfile_from_memdiver.py"

# --------------------------------------------------------------------------- reference crypto


def ref_openssh_chacha(key: bytes, counter: int, seq: int, data: bytes) -> bytes:
    """OpenSSH ChaCha20 (LE64 counter || BE64 seq) as RFC 8439 ChaCha20 (LE32 counter ||
    96-bit nonce): for a counter below 2**32 the nonce is 4 zero bytes || BE64 seq."""
    return chacha.chacha20_xor(key, counter, bytes(4) + struct.pack(">Q", seq), data)


def ref_seal_chacha(key64: bytes, seq: int, length_field: bytes, body: bytes) -> bytes:
    """PROTOCOL.chacha20poly1305: K_2 = key[:32] (payload), K_1 = key[32:] (length)."""
    k2, k1 = key64[:32], key64[32:]
    encrypted = ref_openssh_chacha(k1, 0, seq, length_field) + ref_openssh_chacha(k2, 1, seq, body)
    return encrypted + chacha.poly1305_mac(ref_openssh_chacha(k2, 0, seq, bytes(32)), encrypted)


# RFC 8439 2.4.2
RFC_CHACHA_KEY = bytes(range(32))
RFC_CHACHA_PLAINTEXT = (b"Ladies and Gentlemen of the class of '99: If I could offer you only one "
                        b"tip for the future, sunscreen would be it.")
RFC_CHACHA_CIPHERTEXT = bytes.fromhex(
    "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b"
    "f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8"
    "07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736"
    "5af90bbf74a35be6b40b8eedf2785e42874d")
# The RFC block is LE32 counter=1 || nonce 00000000 0000004a 00000000. In OpenSSH's layout
# (LE64 counter || BE64 seq) that is counter 1 and sequence number 0x0000004a00000000.
RFC_AS_OPENSSH_SEQ = 0x4A00000000

# NIST SP 800-38A F.5.1 (CTR-AES128.Encrypt)
NIST_KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
NIST_COUNTER = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
NIST_PLAINTEXT = bytes.fromhex(
    "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
    "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710")
NIST_CIPHERTEXT = bytes.fromhex(
    "874d6191b620e3261bef6864990db6ce9806f66b7970fdff8617187bb9fffdff"
    "5ae4df3edbd5d35e5b4f09020db03eab1e031dda2fbe03d1792170a0f3009cee")
NIST_KEYSTREAM = bytes(x ^ y for x, y in zip(NIST_PLAINTEXT, NIST_CIPHERTEXT))


def _xor(left: bytes, right: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(left, right))


def _ssh_string(value: bytes) -> bytes:
    return struct.pack(">I", len(value)) + value


def _packet_body(payload: bytes, block: int, length_counts: bool, padding: int = 0) -> bytes:
    """``padding_length || payload || padding``, aligned like an SSH sender aligns it."""
    if not padding:
        padding = 4
        while (1 + len(payload) + padding + (4 if length_counts else 0)) % block:
            padding += 1
    return bytes([padding]) + payload + bytes(range(1, padding + 1))


# --------------------------------------------------------------------------- reference KATs


def test_tool_chacha20_nonce_layout_matches_rfc8439():
    """The tool's LE64 counter || BE64 sequence number layout reproduces the RFC vector."""
    assert openers.chacha20(RFC_CHACHA_KEY, 1, RFC_AS_OPENSSH_SEQ,
                         RFC_CHACHA_PLAINTEXT) == RFC_CHACHA_CIPHERTEXT


# --------------------------------------------------------------------------- chacha20-poly1305


KEY64 = bytes(range(0x40, 0x80))               # K_2 = 0x40..0x5f, K_1 = 0x60..0x7f


def _chacha_packet(seq: int, payload: bytes) -> bytes:
    body = _packet_body(payload, 8, False)
    return ref_seal_chacha(KEY64, seq, struct.pack(">I", len(body)), body)


def test_chacha_opener_known_answer():
    payload = bytes([94]) + struct.pack(">I", 0) + _ssh_string(b"memdiver chacha known answer")
    sealed = _chacha_packet(7, payload)
    packet = openers.ChaChaPolyOpener(KEY64).open(b"junk" + sealed, 4, 7)
    assert packet.verified is True
    assert packet.payload == payload
    assert packet.end == 4 + len(sealed)


def test_chacha_opener_uses_k1_for_the_length_and_k2_for_the_payload():
    payload = bytes([2]) + _ssh_string(b"x" * 20)
    sealed = _chacha_packet(3, payload)
    packet = openers.ChaChaPolyOpener(KEY64[32:] + KEY64[:32]).open(sealed, 0, 3)
    assert packet is None or packet.verified is False


@pytest.mark.parametrize("change", ["tag", "seq"])
def test_chacha_opener_rejects_a_bad_tag_or_sequence_number(change):
    payload = bytes([2]) + _ssh_string(b"ignore me")
    sealed = bytearray(_chacha_packet(5, payload))
    seq = 5
    if change == "tag":
        sealed[-1] ^= 1
    else:
        seq = 6
    packet = openers.ChaChaPolyOpener(KEY64).open(bytes(sealed), 0, seq)
    assert packet is None or packet.verified is False


# --------------------------------------------------------------------------- aes-ctr + hmac


def test_aes_ctr_opener_known_answer_mac_then_encrypt():
    """A packet encrypted with the NIST F.5.1 keystream, HMAC-SHA2-256 over seq||packet."""
    payload = bytes([94]) + struct.pack(">I", 1) + _ssh_string(b"NIST F.5.1 keystream!")
    body = _packet_body(payload, 16, True)
    plain = struct.pack(">I", len(body)) + body
    assert len(plain) % 16 == 0 and len(plain) <= len(NIST_KEYSTREAM)
    mac_key = bytes(range(32))
    tag = hmac.new(mac_key, struct.pack(">I", 9) + plain, hashlib.sha256).digest()
    wire = _xor(plain, NIST_KEYSTREAM) + tag
    opener = openers.AesCtrOpener(NIST_KEY, NIST_COUNTER, "hmac-sha2-256", mac_key)
    packet = opener.open(wire, 0, 9)
    assert packet.verified is True
    assert packet.payload == payload
    assert packet.end == len(wire)


def test_aes_ctr_opener_known_answer_encrypt_then_mac():
    """-etm: length in the clear, body under the NIST keystream, HMAC-SHA1 over seq||len||ciphertext."""
    payload = bytes([94]) + struct.pack(">I", 0) + _ssh_string(b"etm body")
    body = _packet_body(payload, 16, False)
    assert len(body) <= 64 and len(body) % 16 == 0
    clear_length = struct.pack(">I", len(body))
    mac_key = b"\x0b" * 20
    ciphertext = _xor(body, NIST_KEYSTREAM)
    tag = hmac.new(mac_key, struct.pack(">I", 4) + clear_length + ciphertext, hashlib.sha1).digest()
    opener = openers.AesCtrOpener(NIST_KEY, NIST_COUNTER, "hmac-sha1-etm@openssh.com", mac_key)
    packet = opener.open(clear_length + ciphertext + tag, 0, 4)
    assert packet.verified is True
    assert packet.payload == payload


def test_aes_ctr_opener_flags_a_wrong_mac():
    payload = bytes([2]) + _ssh_string(b"y" * 30)
    body = _packet_body(payload, 16, True)
    plain = struct.pack(">I", len(body)) + body
    wire = _xor(plain, NIST_KEYSTREAM) + bytes(32)
    packet = openers.AesCtrOpener(NIST_KEY, NIST_COUNTER, "hmac-sha2-256", b"k" * 32).open(wire, 0, 0)
    assert packet.verified is False


def test_aes_ctr_opener_without_mac_key_reports_unchecked():
    payload = bytes([2]) + _ssh_string(b"z" * 30)
    body = _packet_body(payload, 16, True)
    wire = _xor(struct.pack(">I", len(body)) + body, NIST_KEYSTREAM) + bytes(32)
    packet = openers.AesCtrOpener(NIST_KEY, NIST_COUNTER, "hmac-sha2-256", None).open(wire, 0, 0)
    assert packet.verified is None
    assert matching.structurally_sound(packet)


def test_recover_ctr_iv_from_a_known_service_request():
    iv = bytes.fromhex("00112233445566778899aabbccddeeff")
    payload = bytes([5]) + _ssh_string(b"ssh-userauth")
    body = _packet_body(payload, 16, True)
    plain = struct.pack(">I", len(body)) + body
    ciphertext = Cipher(algorithms.AES(NIST_KEY), modes.CTR(iv)).encryptor().update(plain)
    prefixes = iv_recovery.service_message_prefixes(5, False)
    assert iv_recovery.recover_ctr_iv(NIST_KEY, ciphertext, prefixes) == iv


# --------------------------------------------------------------------------- synthetic sessions

CLIENT, SERVER = ("10.0.0.1", 40000), ("10.0.0.2", 22)
COOKIE_C, COOKIE_S = bytes(range(16)), bytes(range(16, 32))
PASSWORD = b"hunter2-secret"


def _kexinit(cookie: bytes, cipher: str, mac: str, strict: str = "") -> bytes:
    kex = "curve25519-sha256" + ("," + strict if strict else "")
    lists = [kex, "ssh-ed25519", cipher, cipher, mac, mac, "none", "none", "", ""]
    return (bytes([20]) + cookie + b"".join(_ssh_string(name.encode()) for name in lists)
            + b"\x00" + bytes(4))


def _clear_packet(payload: bytes) -> bytes:
    body = _packet_body(payload, 8, True)
    return struct.pack(">I", len(body)) + body


class Sealer:
    """Seals packets of one direction after NEWKEYS, keeping the sequence number."""

    def __init__(self, cipher: str, mac: str, key: bytes, iv: bytes, mac_key: bytes, seq: int):
        self.cipher, self.mac, self.key, self.mac_key, self.seq = cipher, mac, key, mac_key, seq
        if cipher != ssh_wire.CHACHA:
            self.encryptor = Cipher(algorithms.AES(key), modes.CTR(iv)).encryptor()
            self.digest, self.mac_length, self.etm = ssh_wire.MAC_ALGORITHMS[mac]

    def seal(self, payload: bytes) -> bytes:
        seq, self.seq = self.seq, self.seq + 1
        if self.cipher == ssh_wire.CHACHA:
            return b"".join(F.seal(self.key, seq, _packet_body(payload, 8, False)))
        body = _packet_body(payload, 16, not self.etm)
        length = struct.pack(">I", len(body))
        if self.etm:
            wire = length + self.encryptor.update(body)
            return wire + hmac.new(self.mac_key, struct.pack(">I", seq) + wire, self.digest).digest()
        tag = hmac.new(self.mac_key, struct.pack(">I", seq) + length + body, self.digest).digest()
        return self.encryptor.update(length + body) + tag


def _client_payloads():
    return [bytes([5]) + _ssh_string(b"ssh-userauth"),
            bytes([50]) + _ssh_string(b"alice") + _ssh_string(b"ssh-connection")
            + _ssh_string(b"password") + b"\x00" + _ssh_string(PASSWORD),
            bytes([94]) + struct.pack(">I", 0) + _ssh_string(b"uname -a\n")]


def _server_payloads():
    return [bytes([6]) + _ssh_string(b"ssh-userauth"), bytes([52]),
            bytes([94]) + struct.pack(">I", 0) + _ssh_string(b"Linux memdiver\n")]


def _session_streams(cipher, mac, keys, strict=False):
    """(c2s bytes, s2c bytes) of a whole SSH session; keys[direction] = (key, iv, mac_key)."""
    streams = {}
    for direction, version, cookie, extra, payloads in (
            ("c2s", b"SSH-2.0-OpenSSH_9.6\r\n", COOKIE_C, "kex-strict-c-v00@openssh.com",
             _client_payloads()),
            ("s2c", b"SSH-2.0-OpenSSH_9.6\r\n", COOKIE_S, "kex-strict-s-v00@openssh.com",
             _server_payloads())):
        clear = [_kexinit(cookie, cipher, mac, extra if strict else ""),
                 bytes([30 if direction == "c2s" else 31]) + _ssh_string(b"\x09" * 32), bytes([21])]
        data = version + b"".join(_clear_packet(p) for p in clear)
        key, iv, mac_key = keys[direction]
        sealer = Sealer(cipher, mac, key, iv, mac_key, 0 if strict else len(clear))
        streams[direction] = data + b"".join(sealer.seal(p) for p in payloads)
    return streams["c2s"], streams["s2c"]


def _tcp_frame(source, destination, seq, flags, payload=b""):
    tcp = struct.pack(">HHIIBBHHH", source[1], destination[1], seq, 0, 5 << 4, flags, 65535, 0, 0)
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp) + len(payload), 0, 0x4000, 64, 6, 0,
                     bytes(map(int, source[0].split("."))),
                     bytes(map(int, destination[0].split("."))))
    return bytes(12) + struct.pack(">H", 0x0800) + ip + tcp + payload


def _connection_frames(c2s: bytes, s2c: bytes, chunk: int = 200, client=CLIENT) -> list:
    isn = {"c2s": 1000, "s2c": 50000}
    frames = [_tcp_frame(client, SERVER, isn["c2s"], 0x02),
              _tcp_frame(SERVER, client, isn["s2c"], 0x12)]
    for direction, data in (("c2s", c2s), ("s2c", s2c)):
        source, destination = (client, SERVER) if direction == "c2s" else (SERVER, client)
        for offset in range(0, len(data), chunk):
            frames.append(_tcp_frame(source, destination, isn[direction] + 1 + offset, 0x18,
                                     data[offset:offset + chunk]))
    return frames


def _write_pcap(path: Path, c2s: bytes, s2c: bytes, chunk: int = 200) -> None:
    _write_frames(path, _connection_frames(c2s, s2c, chunk))


def _write_frames(path: Path, frames: list) -> None:
    records = b"".join(struct.pack("<IIII", 1700000000 + index, 0, len(frame), len(frame)) + frame
                       for index, frame in enumerate(frames))
    path.write_bytes(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + records)


def _row(direction, kind, cipher, key):
    return {"implementation": "openssh", "tier": "B", "direction": direction, "kind": kind,
            "letter": "", "cipher": cipher, "key_hex": key.hex(), "length": len(key),
            "addresses": ["0x1000"], "proven": "unverified", "detail": "", "locator": "",
            "context": "newkeys[] 0x1000"}


def _write_keys(path: Path, rows, pid=4242, name="sshd-session"):
    document = [{"pid": pid, "process": name, "scope": "process:%d" % pid, "stats": {}, "rows": rows}]
    path.write_text(json.dumps(document))


CHACHA_KEYS = {"c2s": (bytes(range(64)), None, None), "s2c": (bytes(range(64, 128)), None, None)}
AES_KEYS = {"c2s": (b"\x11" * 16, b"\x21" * 16, b"\x31" * 32),
            "s2c": (b"\x12" * 16, b"\x22" * 16, b"\x32" * 32)}


def _chacha_rows():
    return [_row(d, "key", ssh_wire.CHACHA, CHACHA_KEYS[d][0]) for d in ("c2s", "s2c")]


def _aes_rows(ivs=None):
    rows = []
    for direction, (key, iv, mac_key) in AES_KEYS.items():
        rows += [_row(direction, "key", "aes128-ctr", key),
                 _row(direction, "iv", "aes128-ctr", (ivs or {}).get(direction, iv)),
                 _row(direction, "mac", "hmac-sha2-256", mac_key)]
    return rows


def _run(tmp_path, cipher, mac, keys, rows, strict=False):
    c2s, s2c = _session_streams(cipher, mac, keys, strict)
    _write_pcap(tmp_path / "ssh.pcap", c2s, s2c)
    _write_keys(tmp_path / "ssh_keys.json", rows)
    out = tmp_path / "listing.txt"
    assert decrypt.main([str(tmp_path / "ssh_keys.json"), str(tmp_path / "ssh.pcap"),
                      "--out", str(out)]) == 0
    return out.read_text()


@pytest.mark.parametrize("strict", [False, True])
def test_chacha_session_round_trip(tmp_path, strict):
    listing = _run(tmp_path, ssh_wire.CHACHA, "hmac-sha2-256", CHACHA_KEYS, _chacha_rows(), strict)
    assert "strict-kex: %s" % ("yes" if strict else "no") in listing
    assert listing.count("3 packets decrypted, 3 verified; complete") == 2
    first_seq = 0 if strict else 3
    assert "c2s seq=%-5d   5 SERVICE_REQUEST" % first_seq in listing
    assert "uname -a" in listing and "Linux memdiver" in listing
    assert "<password redacted, %d bytes>" % len(PASSWORD) in listing
    assert PASSWORD.decode() not in listing
    assert CHACHA_KEYS["c2s"][0].hex() not in listing


@pytest.mark.parametrize("mac", ["hmac-sha2-256", "hmac-sha2-512-etm@openssh.com"])
def test_aes_ctr_session_round_trip(tmp_path, mac):
    rows = [dict(row, cipher=mac) if row["kind"] == "mac" else row for row in _aes_rows()]
    listing = _run(tmp_path, "aes128-ctr", mac, AES_KEYS, rows)
    assert listing.count("3 packets decrypted, 3 verified; complete") == 2
    assert "exported IV; %s checked on every packet" % mac in listing


def test_aes_ctr_live_counter_is_rewound(tmp_path):
    """An sshd IV field that holds the counter after the first packet is rewound to the start."""
    blocks = (4 + len(_packet_body(_client_payloads()[0], 16, True))) // 16
    live = (int.from_bytes(AES_KEYS["c2s"][1], "big") + blocks).to_bytes(16, "big")
    listing = _run(tmp_path, "aes128-ctr", "hmac-sha2-256", AES_KEYS, _aes_rows({"c2s": live}))
    assert "rewound %d blocks" % blocks in listing
    assert "exported IV = the CTR counter right after seq 3 (SERVICE_REQUEST)" in listing
    assert listing.count("3 packets decrypted, 3 verified; complete") == 2


ETM = "hmac-sha2-256-etm@openssh.com"


def _etm_rows(ivs=None):
    return [dict(row, cipher=ETM) if row["kind"] == "mac" else row for row in _aes_rows(ivs)]


def test_aes_ctr_etm_live_counter_is_rewound_to_the_right_packet(tmp_path):
    """The -etm tag does not depend on the IV: a wrong counter must not pass as verified."""
    blocks = len(_packet_body(_client_payloads()[0], 16, False)) // 16
    live = (int.from_bytes(AES_KEYS["c2s"][1], "big") + blocks).to_bytes(16, "big")
    listing = _run(tmp_path, "aes128-ctr", ETM, AES_KEYS, _etm_rows({"c2s": live}))
    assert "rewound %d blocks" % blocks in listing
    assert "exported IV = the CTR counter right after seq 3 (SERVICE_REQUEST)" in listing
    assert listing.count("3 packets decrypted, 3 verified; complete") == 2
    assert "uname -a" in listing


def _etm_plan(tmp_path, iv):
    c2s, _ = _session_streams("aes128-ctr", ETM, AES_KEYS)
    half = transport.parse_half(pcap_reader.ReassembledStream(c2s, [(0, 0.0)], False))
    plan = matching.DirectionPlan("c2s", half.stream, half.encrypted_start, 3, "aes128-ctr", ETM)
    key, _, mac_key = AES_KEYS["c2s"]
    return plan, plan.make_opener(key, iv, mac_key)


def test_etm_packet_with_a_wrong_counter_is_not_accepted_on_its_mac_alone(tmp_path):
    rejected = 0
    for blocks in range(1, 8):
        wrong = (int.from_bytes(AES_KEYS["c2s"][1], "big") + blocks).to_bytes(16, "big")
        plan, opener = _etm_plan(tmp_path, wrong)
        packet = opener.open(plan.stream.data, plan.start, plan.first_seq)
        assert packet.verified is True  # the tag covers the ciphertext only
        assert matching.packet_accepted(packet, etm=True) == matching.structurally_sound(packet)
        rejected += not matching.packet_accepted(packet, etm=True)
    assert rejected >= 6
    plan, opener = _etm_plan(tmp_path, AES_KEYS["c2s"][1])
    assert matching.packet_accepted(opener.open(plan.stream.data, plan.start, plan.first_seq), etm=True)


def test_etm_rewinds_stop_at_packet_boundaries(tmp_path):
    plan, _ = _etm_plan(tmp_path, AES_KEYS["c2s"][1])
    sizes = [len(_packet_body(payload, 16, False)) // 16 for payload in _client_payloads()]
    assert matching.candidate_rewinds(plan) == [sum(sizes[:n]) for n in range(1, len(sizes) + 1)]


def test_rewound_counters_keep_only_plausible_packet_starts_and_are_capped(monkeypatch):
    """One batch over every candidate; garbage first blocks are filtered before any MAC check."""
    key, iv = NIST_KEY, bytes(16)
    payload = bytes([5]) + _ssh_string(b"ssh-userauth")
    body = _packet_body(payload, 16, True)
    first_block = Cipher(algorithms.AES(key), modes.CTR(iv)).encryptor().update(
        struct.pack(">I", len(body)) + body)[:16]
    live = (int.from_bytes(iv, "big") + 37).to_bytes(16, "big")
    found = list(iv_recovery.rewound_counters(key, live, first_block, range(1, 4097), False, None, 4096))
    assert (37, iv) in found and len(found) < 64
    plan = matching.DirectionPlan("c2s", pcap_reader.ReassembledStream(bytes(10 ** 6), [], False),
                                  0, 0, "aes128-ctr", "hmac-sha2-256")
    assert matching.candidate_rewinds(plan)[-1] == iv_recovery.MAX_REWIND_BLOCKS == 4096


def test_server_guesses_try_service_accept_before_ext_info():
    labels = [label for label, _ in iv_recovery.first_message_guesses("s2c", False, 512)]
    assert labels == ['SERVICE_ACCEPT "ssh-userauth"', "EXT_INFO server-sig-algs"]


def test_parse_half_keeps_the_kexinit_cookie():
    c2s, _ = _session_streams(ssh_wire.CHACHA, "hmac-sha2-256", CHACHA_KEYS)
    half = transport.parse_half(pcap_reader.ReassembledStream(c2s, [(0, 0.0)], False))
    assert half.cookie == COOKIE_C and half.clear_packets == 3


def test_unsupported_cipher_is_reported_as_not_supported(tmp_path):
    listing = _run(tmp_path, "aes128-gcm@openssh.com", "hmac-sha2-256", AES_KEYS, _aes_rows())
    assert listing.count("not decrypted: cipher aes128-gcm@openssh.com is not supported") == 2
    assert "demo" not in listing


def test_dropbear_bare_aes_key_iv_is_recovered_from_known_plaintext(tmp_path):
    rows = [dict(_row("?", "key", "aes128-ctr", AES_KEYS[d][0]), implementation="dropbear", tier="C")
            for d in ("c2s", "s2c")]
    listing = _run(tmp_path, "aes128-ctr", "hmac-sha2-256", AES_KEYS, rows)
    assert 'IV recovered from a known first message (SERVICE_REQUEST "ssh-userauth")' in listing
    assert 'IV recovered from a known first message (SERVICE_ACCEPT "ssh-userauth")' in listing
    assert listing.count("3 packets decrypted, 0 verified; complete") == 2
    assert "mac:unchecked" in listing


def test_known_plaintext_iv_with_a_mac_key_is_labelled_as_mac_checked(tmp_path, capsys):
    """A bare key plus an exported MAC key: the IV comes from known plaintext, the MAC is checked."""
    rows = []
    for direction in ("c2s", "s2c"):
        key, _iv, mac_key = AES_KEYS[direction]
        rows += [_row(direction, "key", "aes128-ctr", key),
                 _row(direction, "mac", "hmac-sha2-256", mac_key)]
    listing = _run(tmp_path, "aes128-ctr", "hmac-sha2-256", AES_KEYS, rows)
    assert listing.count("3 packets decrypted, 3 verified; complete") == 2
    assert "hmac-sha2-256 checked on every packet" in listing
    assert "mac:unchecked" not in listing
    assert "known-plaintext IV, HMAC" in capsys.readouterr().out


PLAN = matching.DirectionPlan("c2s", None, 0, 0, "aes128-ctr", "hmac-sha2-256")


@pytest.mark.parametrize("trial, verified, expected", [
    (matching.KeyTrial(None), True, ("Poly1305", "Poly1305 tag checked on every packet")),
    (matching.KeyTrial(b"i" * 16, "exported IV"), True,
     ("HMAC", "exported IV; hmac-sha2-256 checked on every packet")),
    (matching.KeyTrial(b"i" * 16, "exported IV"), None,
     ("structure only", "exported IV; MAC not checked (no MAC key exported)")),
    (matching.KeyTrial(b"i" * 16, "IV recovered (x)", "known-plaintext IV"), None,
     ("known-plaintext IV, structure only", "IV recovered (x); MAC not checked (no MAC key exported)")),
    (matching.KeyTrial(b"i" * 16, "rewound 2 blocks", "rewound live counter", 2), True,
     ("rewound live counter, HMAC", "rewound 2 blocks; hmac-sha2-256 checked on every packet")),
])
def test_labels_come_from_the_first_packet_check_and_the_iv_source(trial, verified, expected):
    plan = PLAN if trial.iv else matching.DirectionPlan("c2s", None, 0, 0, ssh_wire.CHACHA, None)
    assert matching.trial_labels(plan, trial, verified) == expected


def test_endpoint_copies_merge_into_one_key_set_with_every_iv(tmp_path, capsys):
    """The peer holds the same key and MAC key with its live counter as IV: one merged key set,
    so neither copy is reported as unmatched; a key that fits nothing still is."""
    blocks = (4 + len(_packet_body(_client_payloads()[0], 16, True))) // 16
    live = (int.from_bytes(AES_KEYS["c2s"][1], "big") + blocks).to_bytes(16, "big")
    stray = _row("c2s", "key", "aes128-ctr|cbc", b"\x77" * 16)
    peer_rows = [dict(row, cipher="aes128-ctr|cbc") for row in _aes_rows({"c2s": live})]
    c2s, s2c = _session_streams("aes128-ctr", "hmac-sha2-256", AES_KEYS)
    _write_pcap(tmp_path / "ssh.pcap", c2s, s2c)
    document = [{"pid": 11, "process": "sshd-session", "rows": peer_rows + [stray]},
                {"pid": 10, "process": "ssh", "rows": _aes_rows()}]
    (tmp_path / "ssh_keys.json").write_text(json.dumps(document))
    materials = key_sets.load_key_material(str(tmp_path / "ssh_keys.json"))
    assert len(materials) == 3
    c2s_set = next(m for m in materials if m.direction == "c2s" and m.enc_key == AES_KEYS["c2s"][0])
    assert c2s_set.ivs == [live, AES_KEYS["c2s"][1]] and c2s_set.pids == {10, 11}
    assert decrypt.main([str(tmp_path / "ssh_keys.json"), str(tmp_path / "ssh.pcap"),
                         "--out", str(tmp_path / "listing.txt")]) == 0
    output = capsys.readouterr().out
    assert "Key sets that matched no connection: 1\n  pid 11 sshd-session [c2s," in output
    assert "Redundant" not in output
    listing = (tmp_path / "listing.txt").read_text()
    assert "exported IV; hmac-sha2-256" in listing and "rewound" not in listing


def test_a_key_set_of_a_known_direction_is_not_tried_on_the_other(tmp_path):
    swapped = [dict(row, direction={"c2s": "s2c", "s2c": "c2s"}[row["direction"]])
               for row in _chacha_rows()]
    listing = _run(tmp_path, ssh_wire.CHACHA, "hmac-sha2-256", CHACHA_KEYS, swapped)
    assert listing.count("no exported key set fits the first encrypted packet") == 2


def test_listing_is_private_and_wrong_keys_decrypt_nothing(tmp_path):
    wrong = [_row(d, "key", ssh_wire.CHACHA, bytes(64)) for d in ("c2s", "s2c")]
    listing = _run(tmp_path, ssh_wire.CHACHA, "hmac-sha2-256", CHACHA_KEYS, wrong)
    assert listing.count("no exported key set fits the first encrypted packet") == 2
    assert stat.S_IMODE(os.stat(tmp_path / "listing.txt").st_mode) == 0o600


def test_pcapng_is_refused(tmp_path):
    capture = tmp_path / "capture.pcapng"
    capture.write_bytes(b"\x0a\x0d\x0d\x0a" + bytes(28))
    with pytest.raises(UnsupportedFormatError, match="pcapng"):
        list(pcap_reader.read_pcap(str(capture)))


def test_load_key_material_merges_identical_keys_of_two_processes(tmp_path):
    document = [{"pid": pid, "process": "sshd", "rows": _chacha_rows()} for pid in (10, 11)]
    (tmp_path / "keys.json").write_text(json.dumps(document))
    materials = key_sets.load_key_material(str(tmp_path / "keys.json"))
    assert len(materials) == 2
    assert all(material.pids == {10, 11} and material.ivs == [] for material in materials)
    assert not any(material.matched for material in materials)


def test_load_key_material_keeps_sets_with_another_mac_key_or_direction_apart(tmp_path):
    rows = _aes_rows()
    other_mac = [dict(row, key_hex="ee" * 32) if row["kind"] == "mac" else row for row in rows]
    other_direction = [dict(row, direction="?") for row in rows if row["kind"] == "key"]
    document = [{"pid": 10, "rows": rows}, {"pid": 11, "rows": other_mac},
                {"pid": 12, "rows": other_direction}]
    (tmp_path / "keys.json").write_text(json.dumps(document))
    materials = key_sets.load_key_material(str(tmp_path / "keys.json"))
    assert sorted(sorted(m.pids)[0] for m in materials) == [10, 10, 11, 11, 12, 12]
    assert "2 IVs" not in "".join(m.describe() for m in materials)


# --------------------------------------------------------------------------- key-file converter


def _convert(tmp_path, capsys, rows, cipher, mac, keys):
    c2s, s2c = _session_streams(cipher, mac, keys)
    _write_pcap(tmp_path / "ssh.pcap", c2s, s2c)
    _write_keys(tmp_path / "ssh_keys.json", rows)
    assert keyfile_cli.main([str(tmp_path / "ssh_keys.json"), str(tmp_path / "ssh.pcap"),
                         "--out", str(tmp_path / "keys.txt")]) == 0
    assert "wrote 2 key lines" in capsys.readouterr().out
    assert stat.S_IMODE(os.stat(tmp_path / "keys.txt").st_mode) == 0o600
    return (tmp_path / "keys.txt").read_text().splitlines()


def test_converter_writes_chacha_k2_and_k1(tmp_path, capsys):
    lines = _convert(tmp_path, capsys, _chacha_rows(), ssh_wire.CHACHA, "hmac-sha2-256", CHACHA_KEYS)
    assert lines[0] == "# memdiver-ssh-session-keys v1"
    entries = [line.split() for line in lines if not line.startswith("#")]
    for direction, fields in zip(("c2s", "s2c"), entries):
        key = CHACHA_KEYS[direction][0]
        assert fields[:5] == ["10.0.0.1:40000", "10.0.0.2:22", direction, ssh_wire.CHACHA,
                              "cookie=" + COOKIE_C.hex()]
        assert fields[5:] == ["mac=-", "key=" + key[:32].hex(), "header_key=" + key[32:].hex(),
                              "pids=4242"]


def test_converter_writes_the_rewound_aes_iv(tmp_path, capsys):
    blocks = (4 + len(_packet_body(_client_payloads()[0], 16, True))) // 16
    live = (int.from_bytes(AES_KEYS["c2s"][1], "big") + blocks).to_bytes(16, "big")
    lines = _convert(tmp_path, capsys, _aes_rows({"c2s": live}), "aes128-ctr", "hmac-sha2-256", AES_KEYS)
    entries = {line.split()[2]: line.split() for line in lines if not line.startswith("#")}
    for direction, (key, iv, _) in AES_KEYS.items():
        assert entries[direction][3:] == ["aes128-ctr", "cookie=" + COOKIE_C.hex(),
                                          "mac=hmac-sha2-256", "key=" + key.hex(),
                                          "iv=" + iv.hex(), "pids=4242"]


def test_converter_matches_keys_without_decrypting_the_packets(tmp_path, capsys, monkeypatch):
    def no_decryption(*_args):
        raise AssertionError("the key file needs the first packet only")
    monkeypatch.setattr(session, "decrypt_direction", no_decryption)
    lines = _convert(tmp_path, capsys, _aes_rows(), "aes128-ctr", "hmac-sha2-256", AES_KEYS)
    assert sum(1 for line in lines if "iv=" + AES_KEYS["s2c"][1].hex() in line) == 1


def test_converter_pids_list_every_merged_owner(tmp_path, capsys):
    c2s, s2c = _session_streams(ssh_wire.CHACHA, "hmac-sha2-256", CHACHA_KEYS)
    _write_pcap(tmp_path / "ssh.pcap", c2s, s2c)
    document = [{"pid": pid, "process": "sshd", "rows": _chacha_rows()} for pid in (11, 10)]
    (tmp_path / "ssh_keys.json").write_text(json.dumps(document))
    lines = keyfile.build_keyfile(str(tmp_path / "ssh_keys.json"), str(tmp_path / "ssh.pcap"))
    assert [line.split()[-1] for line in lines[3:]] == ["pids=10,11", "pids=10,11"]


def test_converter_wrapper_runs_isolated_from_a_foreign_cwd(tmp_path):
    keys_json, capture = _session_files(tmp_path)
    result = subprocess.run(
        [sys.executable, "-I", "-B", str(CONVERTER_PATH), keys_json, capture,
         "--out", str(tmp_path / "keys.txt")],
        cwd=tmp_path, capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr
    assert "wrote 2 key lines" in result.stdout


def test_decrypter_runs_isolated_from_a_foreign_cwd(tmp_path):
    c2s, s2c = _session_streams(ssh_wire.CHACHA, "hmac-sha2-256", CHACHA_KEYS)
    _write_pcap(tmp_path / "ssh.pcap", c2s, s2c)
    _write_keys(tmp_path / "ssh_keys.json", _chacha_rows())
    result = subprocess.run(
        [sys.executable, "-I", "-B", str(DECRYPTER_PATH), str(tmp_path / "ssh_keys.json"),
         str(tmp_path / "ssh.pcap"), "--out", str(tmp_path / "listing.txt")],
        cwd=tmp_path, capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr
    assert "Total: 1 connections, 6 decrypted packets, 6 with a verified tag/MAC" in result.stdout
    assert CHACHA_KEYS["c2s"][0].hex() not in result.stdout


def _without_installed_memdiver(script: Path, *args: str) -> list:
    """argv that runs ``script`` with the editable memdiver finder removed (a bare checkout)."""
    code = ("import runpy, sys\n"
            "sys.meta_path[:] = [f for f in sys.meta_path if 'memdiver' not in repr(f)]\n"
            "sys.argv = [sys.argv[1]] + sys.argv[2:]\n"
            "runpy.run_path(sys.argv[0], run_name='__main__')\n")
    return [sys.executable, "-I", "-B", "-c", code, str(script), *args]


def test_decrypter_wrapper_loads_the_package_from_a_bare_checkout(tmp_path):
    c2s, s2c = _session_streams(ssh_wire.CHACHA, "hmac-sha2-256", CHACHA_KEYS)
    _write_pcap(tmp_path / "ssh.pcap", c2s, s2c)
    _write_keys(tmp_path / "ssh_keys.json", _chacha_rows())
    result = subprocess.run(
        _without_installed_memdiver(DECRYPTER_PATH, str(tmp_path / "ssh_keys.json"),
                                    str(tmp_path / "ssh.pcap"), "--out", str(tmp_path / "listing.txt")),
        cwd=tmp_path, capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr
    assert "Total: 1 connections, 6 decrypted packets, 6 with a verified tag/MAC" in result.stdout


# --------------------------------------------------------------------------- memdiver ssh CLI


def _cli(argv) -> int:
    return _cmd_ssh(build_parser().parse_args(["ssh", *argv]))


def _session_files(tmp_path):
    c2s, s2c = _session_streams(ssh_wire.CHACHA, "hmac-sha2-256", CHACHA_KEYS)
    _write_pcap(tmp_path / "ssh.pcap", c2s, s2c)
    _write_keys(tmp_path / "ssh_keys.json", _chacha_rows())
    return str(tmp_path / "ssh_keys.json"), str(tmp_path / "ssh.pcap")


def test_cli_decrypt_pcap_matches_the_script_entry_point(tmp_path, capsys):
    keys_json, capture = _session_files(tmp_path)
    tool_out, cli_out = tmp_path / "tool.txt", tmp_path / "cli.txt"
    assert decrypt.main([keys_json, capture, "--out", str(tool_out)]) == 0
    tool_stdout = capsys.readouterr().out
    assert _cli(["decrypt-pcap", keys_json, capture, "--out", str(cli_out)]) == 0
    cli_stdout = capsys.readouterr().out
    assert cli_out.read_text() == tool_out.read_text()
    assert cli_stdout == tool_stdout.replace(str(tool_out), str(cli_out))
    assert stat.S_IMODE(os.stat(cli_out).st_mode) == 0o600


def test_cli_keyfile_writes_the_converter_key_file(tmp_path, capsys):
    keys_json, capture = _session_files(tmp_path)
    out = tmp_path / "keys.txt"
    assert _cli(["keyfile", keys_json, capture, "--out", str(out)]) == 0
    assert capsys.readouterr().out == (
        "wrote 2 key lines (one per direction per connection) to %s (mode 0600)\n" % out)
    lines = out.read_text().splitlines()
    assert lines[0] == "# memdiver-ssh-session-keys v1"
    (tmp_path / "script").mkdir()
    assert lines == _convert(tmp_path / "script", capsys, _chacha_rows(), ssh_wire.CHACHA, "hmac-sha2-256",
                             CHACHA_KEYS)
    assert stat.S_IMODE(os.stat(out).st_mode) == 0o600


def test_cli_lua_path_prints_the_packaged_dissector(tmp_path, capsys):
    assert _cli(["lua-path"]) == 0
    printed = capsys.readouterr().out.strip()
    assert printed == str(lua_path())
    assert Path(printed).is_file() and printed.endswith("core/decryption_helper/ssh_decrypt/ssh_session_keys.lua")
    assert "sshdec" in Path(printed).read_text(encoding="utf-8")
    assert _cli(["lua-path", "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == {"path": printed}


def test_cli_ssh_without_an_action_names_the_actions(capsys):
    assert _cli([]) == 1
    assert "pick an action: decrypt-pcap, keyfile, lua-path" in capsys.readouterr().err


def test_building_the_cli_parser_does_not_import_the_decrypter(tmp_path):
    """Every ``memdiver`` command builds the parser: the ssh group must stay stdlib-only."""
    code = ("import sys\n"
            "from memdiver.cli import build_parser\n"
            "build_parser()\n"
            "loaded = [m for m in sys.modules if m == 'cryptography' or m.startswith('cryptography.')\n"
            "          or m.startswith('memdiver.core.decryption_helper')\n"
            "          or m in ('memdiver.cli._ssh_decrypt_pcap', 'memdiver.cli._ssh_keyfile')]\n"
            "assert 'memdiver.cli._ssh_decrypt_args' in sys.modules  # the ssh group was built\n"
            "print(','.join(sorted(loaded)))\n")
    result = subprocess.run([sys.executable, "-B", "-c", code], cwd=tmp_path,
                            capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == ""


def test_script_main_and_cli_share_the_io_arguments():
    for action, script in (("decrypt-pcap", decrypt), ("keyfile", keyfile_cli)):
        args = build_parser().parse_args(["ssh", action, "k.json", "c.pcap", "--out", "o.txt"])
        assert (args.keys, args.pcap, args.out) == ("k.json", "c.pcap", "o.txt")
        with pytest.raises(SystemExit):
            script.main(["k.json", "c.pcap"])  # --out is required for the script too


def test_open_private_creates_a_0600_file(tmp_path):
    from memdiver.core.decryption_helper.ssh_decrypt.io import open_private
    target = tmp_path / "private.txt"
    target.write_text("old")
    os.chmod(target, 0o644)
    with open_private(str(target)) as handle:
        handle.write("new")
    assert target.read_text() == "new"
    assert stat.S_IMODE(os.stat(target).st_mode) == 0o600


def test_wire_tables_agree_with_ssh_kdf():
    from memdiver.vol3plugins.linux.secrets import ssh_kdf
    for cipher, length in ssh_wire.AES_CTR_KEY_LENGTHS.items():
        assert ssh_kdf.CIPHERS[cipher][0] == length
    for mac, (digest, tag_length, etm) in ssh_wire.MAC_ALGORITHMS.items():
        assert hashlib.new(digest).digest_size == tag_length == ssh_kdf.mac_key_length(mac)
        assert etm == mac.endswith("-etm@openssh.com")
    assert ssh_wire.ssh_string(b"ab") == b"\x00\x00\x00\x02ab"


def test_cli_decrypt_pcap_refuses_pcapng_like_the_script(tmp_path):
    capture = tmp_path / "capture.pcapng"
    capture.write_bytes(b"\x0a\x0d\x0d\x0a" + bytes(28))
    keys_json, _ = _session_files(tmp_path)
    with pytest.raises(SystemExit, match="pcapng"):
        _cli(["decrypt-pcap", keys_json, str(capture), "--out", str(tmp_path / "out.txt")])


def test_cli_keyfile_turns_the_domain_format_error_into_the_script_exit(tmp_path):
    capture = tmp_path / "capture.bin"
    capture.write_bytes(bytes(32))
    keys_json, _ = _session_files(tmp_path)
    out = tmp_path / "keys.txt"
    with pytest.raises(SystemExit, match="is not a libpcap capture"):
        _cli(["keyfile", keys_json, str(capture), "--out", str(out)])
    assert not out.exists()


def test_console_entry_point_runs_decrypt_pcap(tmp_path):
    keys_json, capture = _session_files(tmp_path)
    result = subprocess.run(
        [sys.executable, "-m", "memdiver.cli", "ssh", "decrypt-pcap", keys_json, capture,
         "--out", str(tmp_path / "listing.txt")],
        cwd=tmp_path, capture_output=True, text=True, timeout=180)
    assert result.returncode == 0, result.stderr
    assert "Total: 1 connections, 6 decrypted packets, 6 with a verified tag/MAC" in result.stdout


# --------------------------------------------------------------------------- review fixes


def _bare_key_rows():
    return [dict(_row("?", "key", "aes128-ctr", AES_KEYS[d][0]), implementation="dropbear", tier="C")
            for d in ("c2s", "s2c")]


def test_bare_aes_key_iv_is_recovered_with_an_etm_mac(tmp_path):
    """With -etm the length field is in the clear: the known plaintext starts at the padding byte."""
    listing = _run(tmp_path, "aes128-ctr", ETM, AES_KEYS, _bare_key_rows())
    assert 'IV recovered from a known first message (SERVICE_REQUEST "ssh-userauth")' in listing
    assert 'IV recovered from a known first message (SERVICE_ACCEPT "ssh-userauth")' in listing
    assert listing.count("3 packets decrypted, 0 verified; complete") == 2


def test_etm_known_plaintext_needs_only_the_bytes_past_the_length_field():
    assert iv_recovery.known_continuation(etm=False) == ssh_wire.MIN_KNOWN_CONTINUATION
    assert 16 + iv_recovery.known_continuation(etm=True) <= len(
        next(iv_recovery.service_message_prefixes(5, True))) - 4


def _live_counter(direction: str) -> bytes:
    blocks = (4 + len(_packet_body((_client_payloads() if direction == "c2s" else _server_payloads())[0],
                                   16, True))) // 16
    return (int.from_bytes(AES_KEYS[direction][1], "big") + blocks).to_bytes(16, "big")


def _two_tier_iv_rows():
    """Per direction: a tier A key, a tier B live-counter IV listed first, the tier A initial IV."""
    rows = []
    for direction, (key, iv, _mac_key) in AES_KEYS.items():
        rows += [dict(_row(direction, "key", "aes128-ctr", key), tier="A", context="ctx A"),
                 dict(_row(direction, "iv", "aes128-ctr", _live_counter(direction)), context="ctx B"),
                 dict(_row(direction, "iv", "aes128-ctr", iv), tier="A", context="ctx A")]
    return rows


def test_every_iv_row_is_a_candidate_and_the_key_rows_own_iv_comes_first():
    materials = list(key_sets.process_key_material({"pid": 1, "rows": _two_tier_iv_rows()}))
    c2s = next(material for material in materials if material.direction == "c2s")
    assert c2s.ivs == [AES_KEYS["c2s"][1], _live_counter("c2s")]


def test_a_tier_b_live_counter_listed_first_does_not_hide_the_tier_a_iv(tmp_path):
    listing = _run(tmp_path, "aes128-ctr", "hmac-sha2-256", AES_KEYS, _two_tier_iv_rows())
    assert listing.count("exported IV; MAC not checked") == 2
    assert listing.count("3 packets decrypted, 0 verified; complete") == 2


def test_mac_rows_pair_with_the_key_row_of_their_tier_and_context():
    rows = [dict(_row("c2s", "key", "aes128-ctr", b"\x01" * 16), tier="A", context="ctx A"),
            dict(_row("c2s", "key", "aes128-ctr", b"\x02" * 16), tier="B", context="ctx B"),
            dict(_row("c2s", "mac", "hmac-sha2-256", b"\xbb" * 32), tier="B", context="ctx B"),
            dict(_row("c2s", "mac", "hmac-sha2-256", b"\xaa" * 32), tier="A", context="ctx A")]
    materials = {m.enc_key: m for m in key_sets.process_key_material({"pid": 1, "rows": rows})}
    assert materials[b"\x01" * 16].mac_key == b"\xaa" * 32
    assert materials[b"\x02" * 16].mac_key == b"\xbb" * 32


def test_known_plaintext_iv_is_tried_when_every_exported_iv_fails(tmp_path):
    listing = _run(tmp_path, "aes128-ctr", "hmac-sha2-256", AES_KEYS,
                   _aes_rows({"c2s": b"\x99" * 16, "s2c": b"\x98" * 16}))
    assert 'IV recovered from a known first message (SERVICE_REQUEST "ssh-userauth")' in listing
    assert 'IV recovered from a known first message (SERVICE_ACCEPT "ssh-userauth")' in listing
    assert listing.count("3 packets decrypted, 3 verified; complete") == 2


def test_a_malformed_kexinit_is_reported_and_other_connections_still_decrypt(tmp_path, capsys):
    good_c2s, good_s2c = _session_streams(ssh_wire.CHACHA, "hmac-sha2-256", CHACHA_KEYS)
    truncated = bytes([20]) + COOKIE_C + _ssh_string(b"curve25519-sha256")  # 9 name-lists missing
    bad_c2s = b"SSH-2.0-OpenSSH_9.6\r\n" + _clear_packet(truncated)
    _write_frames(tmp_path / "ssh.pcap", _connection_frames(bad_c2s, good_s2c, client=("10.0.0.3", 40001))
                  + _connection_frames(good_c2s, good_s2c))
    _write_keys(tmp_path / "ssh_keys.json", _chacha_rows())
    out = tmp_path / "listing.txt"
    assert decrypt.main([str(tmp_path / "ssh_keys.json"), str(tmp_path / "ssh.pcap"),
                         "--out", str(out)]) == 0
    listing = out.read_text()
    assert "c2s: malformed KEXINIT (short read)" in listing
    assert listing.count("3 packets decrypted, 3 verified; complete") == 2
    assert "malformed KEXINIT" in capsys.readouterr().out


def test_a_keep_alive_probe_before_the_first_byte_is_not_a_hole():
    """A keep-alive re-sends the last acked byte: seq = ISN before any data, offset 0xFFFFFFFF."""
    stream = pcap_reader.reassemble([(1001, 1.0, b"SSH-"), (1000, 2.0, b"\x00"), (1005, 3.0, b"2.0")],
                                    1000)
    assert (stream.data, stream.hole) == (b"SSH-2.0", False)


def test_a_segment_reaching_back_before_the_first_byte_keeps_its_new_bytes():
    stream = pcap_reader.reassemble([(998, 1.0, b"xxSSH-2.0")], 999)
    assert (stream.data, stream.hole, stream.marks) == (b"SSH-2.0", False, [(0, 1.0)])


def test_a_real_hole_is_still_reported():
    stream = pcap_reader.reassemble([(1001, 1.0, b"SSH-"), (1010, 2.0, b"x")], 1000)
    assert (stream.data, stream.hole) == (b"SSH-", True)


def test_wrapper_prefers_its_checkout_over_another_installed_memdiver(tmp_path):
    foreign = tmp_path / "site" / "memdiver"
    foreign.mkdir(parents=True)
    (foreign / "__init__.py").write_text("raise RuntimeError('foreign memdiver imported')\n")
    _write_keys(tmp_path / "ssh_keys.json", _chacha_rows())
    _write_pcap(tmp_path / "ssh.pcap", *_session_streams(ssh_wire.CHACHA, "hmac-sha2-256", CHACHA_KEYS))
    code = ("import runpy, sys\n"
            "sys.meta_path[:] = [f for f in sys.meta_path if 'memdiver' not in repr(f)]\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "sys.argv = sys.argv[2:]\n"
            "runpy.run_path(sys.argv[0], run_name='__main__')\n")
    result = subprocess.run(
        [sys.executable, "-I", "-B", "-c", code, str(foreign.parent), str(DECRYPTER_PATH),
         str(tmp_path / "ssh_keys.json"), str(tmp_path / "ssh.pcap"), "--out", str(tmp_path / "out.txt")],
        cwd=tmp_path, capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr
    assert "Total: 1 connections, 6 decrypted packets, 6 with a verified tag/MAC" in result.stdout

"""Native and pinned TShark capture verification regression tests."""

from __future__ import annotations

import base64
import re
import shutil
import subprocess
from collections import defaultdict
from pathlib import Path

import dpkt
import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

from memdiver.engine.resources import builtin_oracle, pcap_adapters
from memdiver.engine.resources.challenge import DecryptionChallenge
from memdiver.engine.resources.pcap_adapters import NO_MATCH, UNAVAILABLE, inspect_capture, verify_capture

FIXTURES = Path(__file__).parent / "fixtures" / "pcap_adapters"
KEY = bytes(range(32))
IV = bytes(range(8))
PACKET_ID = b"\x00\x00\x00\x07"


def udp(payload: bytes, port: int) -> bytes:
    packet = dpkt.udp.UDP(sport=5555, dport=port, data=payload)
    packet.ulen = len(packet)
    ip = dpkt.ip.IP(src=b"\xc0\x00\x02\x01", dst=b"\xc0\x00\x02\x02", p=17, data=packet)
    ip.len = len(ip)
    return bytes(dpkt.ethernet.Ethernet(type=0x0800, data=ip))


def capture(path: Path, *packets: bytes) -> Path:
    with path.open("wb") as handle:
        writer = dpkt.pcap.Writer(handle)
        for index, packet in enumerate(packets, 1):
            writer.writepkt(packet, ts=index)
    return path


def openvpn_payload(opcode: int = 9) -> bytes:
    header = bytes([opcode << 3]) + (b"\0\0\x01" if opcode == 9 else b"")
    aad = (header if opcode == 9 else b"") + PACKET_ID
    encrypted = AESGCM(KEY).encrypt(PACKET_ID + IV, b"fixture", aad)
    return header + PACKET_ID + encrypted[-16:] + encrypted[:-16]


@pytest.mark.parametrize("opcode", [6, 9])
def test_native_openvpn(tmp_path, opcode):
    path = capture(tmp_path / "vpn.pcap", udp(openvpn_payload(opcode), 1194))
    metadata = {"cipher": "AES-256-GCM", "framing": f"udp-data-v{1 if opcode == 6 else 2}", "implicit_iv": IV.hex()}

    def verify(candidate, frames=(1,), options=metadata):
        return verify_capture(path, "openvpn", "data_key", candidate, frames=set(frames), metadata=options)

    result = verify(KEY)
    assert (result.status, result.frame, result.evidence) == ("key_verified", 1, "aead_tag")
    assert verify(bytes(32)).status == NO_MATCH
    assert verify(KEY, frames=()).status == UNAVAILABLE
    assert verify(KEY, options={**metadata, "framing": "tcp"}).status == UNAVAILABLE
    assert verify(KEY, options={**metadata, "cipher": "AES-256-CBC"}).status == UNAVAILABLE
    assert verify(KEY, options={**metadata, "implicit_iv": ""}).status == UNAVAILABLE

    config = {"resource_type": "openvpn-pcap", "pcap": str(path), "frames": [1], "metadata": metadata}
    assert builtin_oracle.build_oracle(config).verify(KEY)
    path.write_bytes(path.read_bytes()[:-3])
    assert verify(KEY).status == UNAVAILABLE


def test_native_wireguard_keepalive(tmp_path):
    nonce = bytes(4) + (9).to_bytes(8, "little")
    header = b"\x04\x00\x00\x00" + b"\x01\x00\x00\x00" + nonce[4:]
    payload = header + ChaCha20Poly1305(KEY).encrypt(nonce, b"", b"")
    path = capture(tmp_path / "wg.pcap", udp(payload, 51820))

    result = verify_capture(path, "wireguard", "transport_key", KEY, frames={1})
    assert (result.status, result.frame, result.evidence) == ("key_verified", 1, "aead_tag")
    assert verify_capture(path, "wireguard", "transport_key", bytes(32), frames={1}).status == NO_MATCH
    assert verify_capture(path, "wireguard", "transport_key", KEY, frames={2}).status == UNAVAILABLE


def test_custom_resource_uses_selected_frames(tmp_path, monkeypatch):
    class UnknownProtocol:
        def challenges(self):
            nonce = bytes(12)
            aad = b"custom"
            encrypted = AESGCM(KEY).encrypt(nonce, b"fixture", aad)
            yield DecryptionChallenge("AES-256-GCM", encrypted[:-16], aad=aad, nonce=nonce, tag=encrypted[-16:])

    def factory(config):
        assert config["frames"] == [1]
        return UnknownProtocol()

    monkeypatch.setitem(builtin_oracle.RESOURCE_FACTORIES, "fixture-pcap", factory)
    path = capture(tmp_path / "custom.pcap", udp(b"opaque", 5556))
    result = verify_capture(path, "custom", "", KEY, frames={1}, resource_type="fixture-pcap")
    assert result.status == "key_verified"
    assert not hasattr(result, "plaintext")


def test_unavailable_tool_capability(tmp_path, monkeypatch):
    path = capture(tmp_path / "capture.pcap", udp(b"opaque", 5556))
    monkeypatch.setattr(pcap_adapters.Tshark, "supports", lambda self, pref: False)
    monkeypatch.setattr(pcap_adapters.shutil, "which", lambda name: "/unused/tshark")
    result = verify_capture(path, "ssh", "SHARED_SECRET", KEY, metadata={"cookie": bytes(16).hex()})
    assert result.status == UNAVAILABLE
    assert "required key input" in result.reason


@pytest.fixture
def tshark():
    executable = shutil.which("tshark")
    if not executable or not shutil.which("editcap"):
        pytest.skip("TShark integration requires tshark and editcap")
    version = subprocess.run([executable, "--version"], capture_output=True, check=True, text=True)
    if not re.search(r"\b4\.6\.7\b", version.stdout.splitlines()[0]):
        pytest.skip("TShark integration fixtures target 4.6.7")
    return executable


def editcap(*args):
    subprocess.run(["editcap", *map(str, args)], check=True, capture_output=True)


def separate_secrets(protocol, directory):
    source = FIXTURES / f"{protocol}.pcapng"
    path = directory / "clean.pcapng"
    secrets = directory / "fixture.keys"
    editcap("--extract-secrets", source, secrets)
    editcap("--discard-all-secrets", source, path)
    return path, secrets.read_text().splitlines()


@pytest.mark.parametrize("protocol,label", [("dtls", "CLIENT_RANDOM"), ("quic", "CLIENT_TRAFFIC_SECRET_0")])
def test_tshark_dtls_and_quic(tshark, tmp_path, protocol, label):
    path, lines = separate_secrets(protocol, tmp_path)
    # The QUIC fixture includes a TLS-over-TCP connection before the QUIC one.
    _, random, encoded = [line.split() for line in lines if line.startswith(label + " ")][-1]
    candidate = bytes.fromhex(encoded)
    metadata = {"client_random": random}

    result = verify_capture(path, protocol, label, candidate, metadata=metadata, use_tshark=True)
    assert result.status == "decryption_observed"
    assert result.frame
    assert verify_capture(path, protocol, label, bytes(len(candidate)), metadata=metadata, use_tshark=True).status == NO_MATCH
    assert verify_capture(path, protocol, label, candidate, use_tshark=True).status == UNAVAILABLE

    embedded = FIXTURES / f"{protocol}.pcapng"
    assert verify_capture(embedded, protocol, label, candidate, frames={result.frame}, metadata=metadata, use_tshark=True).status == UNAVAILABLE
    if protocol == "quic":
        initial = tmp_path / "initial.pcapng"
        editcap("-r", path, initial, 47)
        assert verify_capture(initial, protocol, label, candidate, metadata=metadata, use_tshark=True).status == UNAVAILABLE
    else:
        native = verify_capture(path, protocol, label, candidate, metadata=metadata)
        assert native.status == "key_verified"
        assert native.frame == result.frame
        truncated = tmp_path / "truncated.pcapng"
        truncated.write_bytes(path.read_bytes()[:-5])
        assert verify_capture(truncated, protocol, label, candidate, metadata=metadata, use_tshark=True).status == UNAVAILABLE


def test_tshark_ssh(tshark):
    candidate = bytes.fromhex((FIXTURES / "ssh-shared.hex").read_text())
    metadata = {"cookie": "2b7c08b0fd668241312b9bd2c8e731f5"}
    path = FIXTURES / "ssh.pcap"
    result = verify_capture(path, "ssh", "SHARED_SECRET", candidate, metadata=metadata)
    assert (result.status, result.evidence) == ("decryption_observed", "ssh_valid_mac")
    assert verify_capture(path, "ssh", "SHARED_SECRET", bytes(len(candidate)), metadata=metadata).status == NO_MATCH


def test_tshark_wireguard_keylog(tshark, tmp_path):
    path, lines = separate_secrets("wireguard", tmp_path)
    keys = defaultdict(list)
    for line in lines:
        if "=" in line:
            label, encoded = line.split("=", 1)
            keys[label.strip()].append(base64.b64decode(encoded).hex())
    label = "LOCAL_STATIC_PRIVATE_KEY"
    candidate = bytes.fromhex(keys.pop(label)[0])
    metadata = {"auxiliary_keys": dict(keys)}
    assert verify_capture(path, "wireguard", label, candidate, metadata=metadata).status == "decryption_observed"
    assert verify_capture(path, "wireguard", label, bytes(32), metadata=metadata).status == NO_MATCH


def test_tshark_manual_decode_as_and_mixed_protocols(tshark, tmp_path):
    nonce = bytes(12)
    wg = b"\x04\0\0\0" + bytes(12) + ChaCha20Poly1305(KEY).encrypt(nonce, b"", b"")
    path = capture(tmp_path / "mixed.pcap", udp(wg, 51820), udp(openvpn_payload(), 11194))
    original = inspect_capture(path)
    assert "wg" in original["protocols"]
    assert "openvpn" not in original["protocols"]
    forced = inspect_capture(path, "openvpn", "udp.port==11194")
    assert {"wg", "openvpn"} <= set(forced["protocols"])
    assert [session["protocol"] for session in forced["sessions"]] == ["openvpn"]
    assert forced["sessions"][0]["protected_frames"] == [2]


def test_native_dtls_fragmented_hellos_and_reordered_records(tmp_path, monkeypatch):
    from memdiver.core.kdf_tls import derive_tls12_keys

    monkeypatch.setattr(pcap_adapters, "Tshark", lambda *args: pytest.fail("native DTLS used TShark"))
    client, server = bytes(range(32)), bytes(range(32, 64))
    master = bytes(range(48))
    suite = 0xC02F
    keys = derive_tls12_keys(master, client, server, suite)

    def record(kind, epoch, sequence, body):
        return bytes([kind]) + b"\xfe\xfd" + epoch.to_bytes(2, "big") + sequence.to_bytes(6, "big") + len(body).to_bytes(2, "big") + body

    def fragment(kind, total, offset, piece):
        return bytes([kind]) + total.to_bytes(3, "big") + bytes(2) + offset.to_bytes(3, "big") + len(piece).to_bytes(3, "big") + piece

    def server_packet(payload):
        packet = dpkt.ethernet.Ethernet(udp(payload, 5555))
        packet.data.src, packet.data.dst = packet.data.dst, packet.data.src
        packet.data.data.sport = 4433
        return bytes(packet)

    hello = b"\xfe\xfd" + client
    server_hello = b"\xfe\xfd" + server + b"\0" + suite.to_bytes(2, "big") + b"\0"
    seq = b"\x00\x01" + (7).to_bytes(6, "big")
    plaintext = b"DTLS test record"
    aad = seq + b"\x17\xfe\xfd" + len(plaintext).to_bytes(2, "big")
    encrypted = AESGCM(keys.client_write_key).encrypt(keys.client_write_iv + seq, plaintext, aad)
    app = udp(record(23, 1, 7, seq + encrypted), 4433)
    first = udp(record(22, 0, 0, fragment(1, len(hello), 0, hello[:15])), 4433)
    last = udp(record(22, 0, 1, fragment(1, len(hello), 15, hello[15:])), 4433)
    reply = server_packet(record(22, 0, 0, fragment(2, len(server_hello), 0, server_hello)))
    path = capture(tmp_path / "dtls.pcap", app, last, reply, first)
    assert verify_capture(path, "dtls", "CLIENT_RANDOM", master).frame == 1
    assert verify_capture(path, "dtls", "CLIENT_RANDOM", bytes(48)).status == NO_MATCH
    incomplete = capture(tmp_path / "incomplete.pcap", app, reply, first)
    from memdiver.engine.resources.dtls_pcap import DtlsPcapResource
    assert list(DtlsPcapResource(incomplete).challenges()) == []
    truncated = capture(tmp_path / "truncated.pcap", first, reply, last, app[:-8])
    assert list(DtlsPcapResource(truncated).challenges()) == []

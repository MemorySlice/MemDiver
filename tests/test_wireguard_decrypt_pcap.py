"""memdiver.core.decryption_helper.wireguard: WireGuard transport decryption with exported keys.

Synthetic captures (packets sealed with known keys) cover every link type, pcap and pcapng input,
the padding trim, keepalives, unknown receivers, the output format, both key export formats and
the error paths (through ``memdiver.cli._wireguard_decrypt_pcap``, the command line surface of
``memdiver wireguard decrypt-pcap`` and ``tools/wireguard/decrypt_pcap.py``); one test runs the
decrypter on the committed initiator sample with the ground-truth keys of ``samples/samples.json``. The gate helper ``tests/_wg_pcap_decrypt.py`` must return the
same counts as the decrypter, since it delegates to it.
"""
from __future__ import annotations

import base64
import json
import struct
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from memdiver.cli import _wireguard_decrypt_pcap as cli_tool
from memdiver.core.decryption_helper import wireguard as tool
from tests import _wg_pcap_decrypt

SAMPLES = Path(__file__).resolve().parents[1] / "samples"

KEY_A = bytes(range(32))                 # recv key of the local side, opens receiver LOCAL
KEY_B = bytes(range(32, 64))             # send key of the local side, opens receiver REMOTE
LOCAL, REMOTE, UNKNOWN = 0x11111111, 0x22222222, 0x33333333
BASE_NS = 1700000000 * 10**9


def _transport_doc():
    return {"note": "synthetic", "keypairs": [{"local_index": LOCAL, "remote_index": REMOTE,
                                               "recv_key": base64.b64encode(KEY_A).decode(),
                                               "send_key": base64.b64encode(KEY_B).decode()}]}


def _wireguard_go_json():
    """The shape of ``memdiver.wireguard_go --export json``: one entry per process, key rows."""
    rows = [{"kind": "static-private", "key_b64": base64.b64encode(bytes(32)).decode(),
             "local_index": 0, "remote_index": 0},
            {"kind": "receive", "key_b64": base64.b64encode(KEY_A).decode(),
             "local_index": LOCAL, "remote_index": REMOTE},
            {"kind": "send", "key_b64": base64.b64encode(KEY_B).decode(),
             "local_index": LOCAL, "remote_index": REMOTE}]
    return [{"pid": 42, "rows": rows}]


def _inner_ipv4(protocol: int = 1, payload: bytes = b"ping-data") -> bytes:
    return struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 0, 0, 64, protocol, 0,
                       bytes([10, 9, 0, 1]), bytes([10, 9, 0, 2])) + payload


def _padded(packet: bytes) -> bytes:
    return packet + bytes(-len(packet) % 16)


def _transport_message(receiver: int, counter: int, key: bytes, plaintext: bytes) -> bytes:
    nonce = bytes(4) + struct.pack("<Q", counter)
    sealed = ChaCha20Poly1305(key).encrypt(nonce, plaintext, None)
    return struct.pack("<B3xIQ", 4, receiver, counter) + sealed


def _udp_ipv4(payload: bytes) -> bytes:
    udp = struct.pack(">HHHH", 51820, 51820, 8 + len(payload), 0) + payload
    return struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0,
                       bytes([172, 28, 9, 10]), bytes([172, 28, 9, 11])) + udp


def _udp_ipv6(payload: bytes) -> bytes:
    udp = struct.pack(">HHHH", 51820, 51820, 8 + len(payload), 0) + payload
    return struct.pack(">IHBB16s16s", 0x60000000, len(udp), 17, 64, bytes(15) + b"\x01",
                       bytes(15) + b"\x02") + udp


def _link(ip_packet: bytes, linktype: int) -> bytes:
    ethertype = 0x86DD if ip_packet[0] >> 4 == 6 else 0x0800
    if linktype == tool.LINKTYPE_ETHERNET:
        return bytes(12) + struct.pack(">H", ethertype) + ip_packet
    if linktype == tool.LINKTYPE_LINUX_SLL:
        return bytes(14) + struct.pack(">H", ethertype) + ip_packet
    if linktype == tool.LINKTYPE_LINUX_SLL2:
        return struct.pack(">H", ethertype) + bytes(18) + ip_packet
    return ip_packet


def _frames(linktype=1, underlay=_udp_ipv4):
    payloads = [
        struct.pack("<B3xI", 1, LOCAL) + bytes(140),                               # initiation
        _transport_message(LOCAL, 0, KEY_A, _padded(_inner_ipv4(1))),                # ICMP, opened
        _transport_message(REMOTE, 7, KEY_B, _padded(_inner_ipv4(6, b"x" * 20))),    # TCP, opened
        _transport_message(REMOTE, 8, KEY_B, b""),                                   # keepalive
        _transport_message(UNKNOWN, 0, KEY_A, _padded(_inner_ipv4(1))),              # no key
        _transport_message(LOCAL, 1, KEY_B, _padded(_inner_ipv4(1))),                # wrong key
    ]
    return [_link(underlay(payload), linktype) for payload in payloads]


def _write_pcap(path: Path, frames, linktype: int, nanoseconds: bool = False) -> Path:
    magic = b"\x4d\x3c\xb2\xa1" if nanoseconds else b"\xd4\xc3\xb2\xa1"
    with open(path, "wb") as handle:
        handle.write(magic + struct.pack("<HHiIII", 2, 4, 0, 0, 65535, linktype))
        for index, frame in enumerate(frames):
            handle.write(struct.pack("<IIII", 1700000000 + index, 123 + index, len(frame), len(frame)))
            handle.write(frame)
    return path


def _pcapng_block(block_type: int, body: bytes) -> bytes:
    body += bytes(-len(body) % 4)
    length = len(body) + 12
    return struct.pack("<II", block_type, length) + body + struct.pack("<I", length)


def _write_pcapng(path: Path, frames, linktype: int) -> Path:
    """Microsecond timestamps by default resolution (no if_tsresol option)."""
    blocks = [_pcapng_block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)),
              _pcapng_block(1, struct.pack("<HHI", linktype, 0, 262144))]
    for index, frame in enumerate(frames):
        ticks = (1700000000 + index) * 10**6 + 123 + index
        blocks.append(_pcapng_block(6, struct.pack("<IIIII", 0, ticks >> 32, ticks & 0xFFFFFFFF,
                                                   len(frame), len(frame)) + frame))
    path.write_bytes(b"".join(blocks))
    return path


def _capture(tmp_path: Path, linktype=1, underlay=_udp_ipv4) -> Path:
    return _write_pcap(tmp_path / "wire.pcap", _frames(linktype, underlay), linktype)


def _decrypt(path: Path, doc=None):
    keys = tool.keys_by_receiver(doc or _transport_doc())
    return tool.decrypt_frames(tool.read_capture(path), keys)


def _assert_synthetic_counts(result):
    assert dict(result.message_types) == {1: 1, 4: 5}
    assert (result.transport, result.decrypted, result.keepalives) == (5, 3, 1)
    assert dict(result.by_receiver) == {LOCAL: [2, 1], REMOTE: [2, 2], UNKNOWN: [1, 0]}
    assert dict(result.inner_protocols) == {"ICMP": 1, "TCP": 1}


@pytest.mark.parametrize("linktype", [1, 113, 276, 101])
def test_every_supported_link_type_is_decrypted(tmp_path, linktype):
    _assert_synthetic_counts(_decrypt(_capture(tmp_path, linktype)))


def test_ipv6_underlay_is_decrypted(tmp_path):
    assert _decrypt(_capture(tmp_path, underlay=_udp_ipv6)).decrypted == 3


def test_pcapng_input_gives_the_same_result_and_timestamps(tmp_path):
    path = _write_pcapng(tmp_path / "wire.pcapng", _frames(), tool.LINKTYPE_ETHERNET)
    result = _decrypt(path)
    _assert_synthetic_counts(result)
    assert [frame.timestamp_ns for frame, _ in result.packets] == [
        BASE_NS + 1 * 10**9 + 124 * 1000, BASE_NS + 2 * 10**9 + 125 * 1000]


def test_wireguard_go_json_export_gives_the_same_keys():
    assert tool.keys_by_receiver(_wireguard_go_json()) == tool.keys_by_receiver(_transport_doc())
    assert tool.keys_by_receiver(_transport_doc()) == {LOCAL: [KEY_A], REMOTE: [KEY_B]}


def test_keys_by_receiver_skips_directions_without_a_key():
    doc = {"keypairs": [{"local_index": LOCAL, "remote_index": REMOTE, "recv_key": None}]}
    assert tool.keys_by_receiver(doc) == {}


def test_inner_packets_lose_the_wireguard_padding():
    packet = _inner_ipv4(1, b"abc")
    assert tool.inner_packet(_padded(packet)) == packet
    assert tool.inner_packet(b"") is None


def test_round_trip_output_is_raw_ip_with_the_wire_timestamps(tmp_path):
    """Seal known inner packets, decrypt them, read the output back: same bytes, same times."""
    result = _decrypt(_write_pcap(tmp_path / "wire.pcap", _frames(), 1, nanoseconds=True))
    out = tmp_path / "decrypted.pcap"
    tool.write_raw_pcap(out, result.packets)
    assert out.read_bytes()[:4] == b"\x4d\x3c\xb2\xa1"
    frames = tool.read_capture(out)
    assert {frame.linktype for frame in frames} == {tool.LINKTYPE_RAW}
    assert [frame.data for frame in frames] == [_inner_ipv4(1), _inner_ipv4(6, b"x" * 20)]
    assert [frame.timestamp_ns for frame in frames] == [BASE_NS + 10**9 + 124,
                                                        BASE_NS + 2 * 10**9 + 125]


def test_microsecond_captures_give_a_microsecond_output(tmp_path):
    result = _decrypt(_capture(tmp_path))
    out = tmp_path / "decrypted.pcap"
    tool.write_raw_pcap(out, result.packets)
    assert out.read_bytes()[:4] == b"\xd4\xc3\xb2\xa1"
    assert [frame.timestamp_ns for frame in tool.read_capture(out)] == [
        BASE_NS + 10**9 + 124_000, BASE_NS + 2 * 10**9 + 125_000]


def test_gate_helper_returns_the_tools_counts(tmp_path):
    report = _wg_pcap_decrypt.decrypt_transport(_capture(tmp_path), _transport_doc())
    assert report == {"types": {1: 1, 4: 5}, "transport": 5, "decrypted": 3,
                      "by_receiver": {LOCAL: (2, 1), REMOTE: (2, 2), UNKNOWN: (1, 0)}}


def _run(tmp_path, capsys, capture, export_doc=None, export_text=None):
    export = tmp_path / "export.json"
    export.write_text(export_text if export_text is not None else json.dumps(export_doc))
    code = cli_tool.main([str(capture), str(export), "-o", str(tmp_path / "out.pcap")])
    streams = capsys.readouterr()
    return code, streams.out, streams.err


def test_main_prints_counts_and_never_key_bytes(tmp_path, capsys):
    code, out, err = _run(tmp_path, capsys, _capture(tmp_path), _transport_doc())
    assert (code, err) == (0, "")
    assert "transport packets decrypted: 3 of 5 (1 keepalive(s))" in out
    assert "inner packets: ICMP 1, TCP 1" in out
    assert "receiver 0x22222222: 2 of 2" in out
    for key in (KEY_A, KEY_B):
        assert key.hex() not in out and base64.b64encode(key).decode() not in out


def test_main_rejects_a_wireshark_key_log(tmp_path, capsys):
    keylog = "# memdiver.wireguard_go keylog\nLOCAL_STATIC_PRIVATE_KEY = AAAA\n"
    code, _, err = _run(tmp_path, capsys, _capture(tmp_path), export_text=keylog)
    assert code == 2 and "Wireshark key log" in err and "wg-transport.json" in err


def test_main_rejects_an_unknown_export(tmp_path, capsys):
    code, _, err = _run(tmp_path, capsys, _capture(tmp_path), {"interfaces": []})
    assert code == 2 and "not a MemDiver WireGuard key export" in err


def test_main_rejects_a_file_that_is_no_capture(tmp_path, capsys):
    bogus = tmp_path / "bogus.pcap"
    bogus.write_bytes(b"not a capture")
    code, _, err = _run(tmp_path, capsys, bogus, _transport_doc())
    assert code == 2 and "not a pcap or pcapng file" in err


def test_main_reports_receiver_indices_absent_from_the_capture(tmp_path, capsys):
    doc = {"keypairs": [{"local_index": 0x44444444, "recv_key": base64.b64encode(KEY_A).decode()}]}
    code, out, err = _run(tmp_path, capsys, _capture(tmp_path), doc)
    assert code == 1 and "transport packets decrypted: 0 of 5" in out
    assert "no receiver index of the key export occurs in the capture" in err and "0x44444444" in err


def test_main_reports_an_export_without_transport_keys(tmp_path, capsys):
    code, _, err = _run(tmp_path, capsys, _capture(tmp_path), {"keypairs": []})
    assert code == 1 and "holds no transport key" in err


def test_committed_initiator_sample_opens_with_its_ground_truth_keys():
    """The initiator slice's current keypair (indices from the plugin's LocalIndex/RemoteIndex
    columns) opens every packet of the first session of the paired wire capture."""
    keys = json.loads((SAMPLES / "samples.json").read_text())["wireguard_go"]["keys"]
    doc = {"keypairs": [{"local_index": 0x3D116496, "remote_index": 0x36AA5C6F,
                         "recv_key": base64.b64encode(bytes.fromhex(keys["receive"])).decode(),
                         "send_key": base64.b64encode(bytes.fromhex(keys["send"])).decode()}]}
    result = _decrypt(SAMPLES / "wg_initiator_20260808_125548.pcap", doc)
    assert (result.transport, result.decrypted) == (327, 279)
    assert dict(result.inner_protocols) == {"ICMP": 271, "UDP": 8}


def test_gate_helper_keeps_the_gate_self_test_scenario(tmp_path):
    """The scenario of the corpus gate's own self-test: a non-IP plaintext, one forged tag."""
    def frame(counter: int, forge: bool = False) -> bytes:
        sealed = bytearray(ChaCha20Poly1305(KEY_A).encrypt(bytes(4) + struct.pack("<Q", counter),
                                                           b"ping", None))
        sealed[-1] ^= forge
        return _link(_udp_ipv4(struct.pack("<B3xIQ", 4, LOCAL, counter) + bytes(sealed)), 1)

    pcap = _write_pcap(tmp_path / "one.pcap", [frame(7), frame(8, forge=True)], 1)
    doc = {"keypairs": [{"local_index": LOCAL, "recv_key": base64.b64encode(KEY_A).decode(),
                         "remote_index": 1, "send_key": None}]}
    result = _wg_pcap_decrypt.decrypt_transport(pcap, doc)
    assert (result["types"], result["transport"], result["decrypted"]) == ({4: 2}, 2, 1)
    assert result["by_receiver"] == {LOCAL: (2, 1)}
    assert _wg_pcap_decrypt.decrypt_transport(pcap, {"keypairs": []})["decrypted"] == 0
    assert _wg_pcap_decrypt.fingerprint(KEY_A) == _wg_pcap_decrypt.sha256_prefix(KEY_A)

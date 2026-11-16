"""Packet records (``residue_proof``) and their export (``packet_export``).

Packets are built with ``cryptography`` (AES-CTR, HMAC via ``hmac``, ChaCha20, Poly1305,
ChaCha20Poly1305) -- independent of the pure-Python primitives the code under test is
handed -- for SSH modes A (plaintext || HMAC), C (AES-CTR ciphertext || HMAC), P
(chacha20-poly1305@openssh.com, wire and in-place) and WireGuard mode W (plaintext,
ciphertext, keepalive). The pcapng is parsed by a stdlib reader here and, when ``tshark``
is on PATH, by tshark.
"""
import base64
import hashlib
import json
import os
import shutil
import struct
import subprocess

import pytest

from memdiver.vol3plugins.linux import packet_records as prec
from memdiver.vol3plugins.linux.secrets import aes, chacha
from memdiver.vol3plugins.linux.secrets import packet_export as pe
from memdiver.vol3plugins.linux.secrets import residue_proof as rp
from tests import _ssh_chacha_fixtures as F
from tests import test_oracles_packet_residue as R
from tests import test_vol3plugins_residue_proof_wireguard as W

ciphers = pytest.importorskip("cryptography.hazmat.primitives.ciphers")
poly1305 = pytest.importorskip("cryptography.hazmat.primitives.poly1305")
aead = pytest.importorskip("cryptography.hazmat.primitives.ciphers.aead")

BASE = 0x7F3400000000
SIZE = 1 << 16
MAC_KEY = hashlib.sha256(b"export mac key").digest()
ENC_KEY = hashlib.sha256(b"export enc key").digest()
CP_KEY = hashlib.sha512(b"export chacha20-poly1305 key").digest()
WG_KEY = hashlib.sha256(b"export wireguard key").digest()
WG_INDEX = 0x5A17C3E9
ALL_KEYS = (MAC_KEY, ENC_KEY, CP_KEY, WG_KEY)


def filler(seed=3, size=SIZE):
    return R._filler(size, seed)


place = R._place


# --------------------------------------------------------------------------- ssh aes/hmac


def ssh_packet(msg_type=94, body=b"channel data for export", padding=8, block=16, aligned=4):
    """An RFC 4253 binary packet; *aligned* length bytes count towards the block (AES-CTR:
    4, chacha20-poly1305: 0 -- its length is not encrypted with the payload)."""
    payload = bytes([msg_type]) + body
    padding += -(aligned + 1 + len(payload) + padding) % block
    return struct.pack(">IB", 1 + len(payload) + padding, padding) + payload + bytes(
        range(1, padding + 1))


hmac_tag = R._tag


def aes_ctr(key, counter, data):
    cipher = ciphers.Cipher(ciphers.algorithms.AES(key), ciphers.modes.CTR(
        (counter % (1 << 128)).to_bytes(16, "big")))
    return cipher.encryptor().update(data)


def mode_a_memory():
    data = filler()
    first, second = ssh_packet(body=b"first packet"), ssh_packet(msg_type=50, body=b"second one")
    place(data, 0x2000, first + hmac_tag(MAC_KEY, 3, first))
    place(data, 0x5000, second + hmac_tag(MAC_KEY, 4, second))
    return [(BASE, bytes(data))], (first, second)


SCHEDULE_SITE, CIPHER_SITE = 0x6000, 0xA000
LIVE = int.from_bytes(hashlib.sha256(b"export iv").digest()[:16], "big") + 20


def mode_c_memory(seq=7, backoff=8):
    data, packet = filler(), ssh_packet(msg_type=4, body=b"debug message from the server")
    place(data, SCHEDULE_SITE - 512, bytes(1024 + 240))
    place(data, SCHEDULE_SITE, aes.expand_key(ENC_KEY))
    place(data, SCHEDULE_SITE - 44, LIVE.to_bytes(16, "big"))
    ciphertext = aes_ctr(ENC_KEY, LIVE - backoff, packet)
    tag = hmac_tag(MAC_KEY, seq, packet)
    place(data, CIPHER_SITE, ciphertext + tag)
    return [(BASE, bytes(data))], packet, ciphertext + tag


def test_mode_a_records_every_match_with_tag_and_full_packet():
    runs, (first, second) = mode_a_memory()
    search = rp.ResidueSearch(aes).bind(runs)
    before = search.mode_a(MAC_KEY)
    records = prec.residue_records_a(search, MAC_KEY)
    assert search.mode_a(MAC_KEY) == before  # the proof's return is untouched
    assert sorted((r["seq"], r["va"]) for r in records) == [(3, BASE + 0x2000), (4, BASE + 0x5000)]
    record = next(r for r in records if r["seq"] == 3)
    assert record["plaintext"] == first and record["tag"] == hmac_tag(MAC_KEY, 3, first)
    assert record["tag_offset"] == len(first) and record["wire"] is None
    assert (record["mode"], record["form"], record["plaintext_status"]) == ("A", "plaintext", "in-memory")
    assert record["padding_length"] == first[4] and record["msg_type"] == 94
    assert record["payload_length"] == len(first) - 4 - first[4] - 1
    assert record["key_fingerprint"] == hashlib.sha256(MAC_KEY).hexdigest()[:8]
    assert prec.residue_records_a(search, MAC_KEY, limit=1) == records[:1]
    assert prec.residue_records_a(search, ENC_KEY) == []


def test_mode_c_records_keep_the_decrypted_packet_and_the_wire_form():
    runs, packet, wire = mode_c_memory()
    search = rp.ResidueSearch(aes).bind(runs)
    before = search.mode_c_as_enc(ENC_KEY, [MAC_KEY])
    records = prec.residue_records_c(search, ENC_KEY, [MAC_KEY])
    assert search.mode_c_as_enc(ENC_KEY, [MAC_KEY]) == before
    assert len(records) == 1
    record = records[0]
    assert (record["mode"], record["form"], record["plaintext_status"]) == ("C", "ciphertext", "decrypted")
    assert record["plaintext"] == packet and record["wire"] == wire and record["seq"] == 7
    assert record["va"] == BASE + CIPHER_SITE and record["tag"] == wire[-32:]
    assert record["key_fingerprint"] == prec.key_fingerprint(MAC_KEY)
    assert record["enc_key_fingerprint"] == prec.key_fingerprint(ENC_KEY)
    assert record["extra"]["backoff"] == 8 and "partner" not in record["extra"]


# --------------------------------------------------------------------------- ssh chacha20-poly1305


def cp_seal(seq, body):
    packet = ssh_packet(body=body, block=8, aligned=0)
    enc_len, ciphertext, tag = F.seal(CP_KEY, seq, packet[4:])
    assert enc_len == F.stream(CP_KEY[32:], 0, seq, packet[:4])  # the length is sealed apart
    return packet, enc_len + ciphertext + tag, tag


def test_mode_p_records_decrypt_wire_packets_fully_and_rebuild_in_place_wire_forms():
    long_body = bytes(range(200)) + b"wire form, longer than two bytes"
    plain_w, wire_w, _tag = cp_seal(11, long_body)
    plain_i, wire_i, tag_i = cp_seal(12, b"in-place form")
    data = filler()
    place(data, 0x3000, wire_w)
    place(data, 0x8000, plain_i + tag_i)
    memory = rp.Memory([(BASE, bytes(data))])
    hits = rp.ssh_chacha_search(chacha, memory, CP_KEY)
    records = prec.ssh_chacha_records(chacha, memory, CP_KEY)
    assert [(h["form"], h["seq"], h["va"]) for h in hits] == \
        [(r["form"], r["seq"], r["va"]) for r in records]
    by_form = {r["form"]: r for r in records}
    assert by_form["wire"]["plaintext"] == plain_w and by_form["wire"]["wire"] == wire_w
    assert by_form["wire"]["plaintext_status"] == "decrypted"
    assert by_form["in-place"]["plaintext"] == plain_i and by_form["in-place"]["wire"] == wire_i
    assert by_form["in-place"]["plaintext_status"] == "in-memory"
    assert all(r["mode"] == "P" and r["tag"] == r["wire"][-16:] for r in records)
    assert prec.ssh_chacha_records(chacha, memory, MAC_KEY + MAC_KEY) == []


# --------------------------------------------------------------------------- wireguard


def ipv4(total, protocol=1):
    return W.ipv4(total, protocol)


def wg_seal(counter, plaintext):
    return W.seal(WG_KEY, counter, plaintext)


def wg_header(counter):
    return W.header(WG_INDEX, counter)


def wireguard_memory():
    inner_rx, inner_tx = ipv4(84), ipv4(60, protocol=17)
    padded_rx, padded_tx = inner_rx + bytes(-84 % 16), inner_tx + bytes(-60 % 16)
    ct_rx, tag_rx = wg_seal(5, padded_rx)
    ct_tx, tag_tx = wg_seal(6, padded_tx)
    _empty, tag_ka = wg_seal(7, b"")
    data = filler(seed=4)
    place(data, 0x1000, wg_header(5) + padded_rx + tag_rx)
    place(data, 0x4000, wg_header(6) + ct_tx + tag_tx)
    place(data, 0x7000, wg_header(7) + tag_ka)
    wires = {5: wg_header(5) + ct_rx + tag_rx, 6: wg_header(6) + ct_tx + tag_tx,
             7: wg_header(7) + tag_ka}
    return rp.Memory([(BASE, bytes(data))]), {5: inner_rx, 6: inner_tx, 7: b""}, wires


def test_mode_w_records_every_message_with_full_plaintext_and_wire_form():
    memory, inner, wires = wireguard_memory()
    first = rp.wireguard_search(chacha, memory, WG_KEY)
    records = prec.wireguard_records(chacha, memory, WG_KEY)
    assert rp.wireguard_search(chacha, memory, WG_KEY) == first
    assert [(r["seq"], r["form"]) for r in records] == \
        [(5, "plaintext"), (6, "ciphertext"), (7, "keepalive")]
    for record in records:
        assert record["plaintext"] == inner[record["seq"]]
        assert record["wire"] == wires[record["seq"]]
        assert record["tag"] == wires[record["seq"]][-16:]
        assert record["receiver_index"] == WG_INDEX
    assert records[0]["plaintext_status"] == "in-memory" and records[1]["plaintext_status"] == "decrypted"
    assert records[1]["padding_length"] == -60 % 16
    assert prec.wireguard_records(chacha, memory, WG_KEY, limit=2) == records[:2]
    window = memory.blob[0x4000:0x4000 + 200]
    assert prec.wireguard_packet_record(chacha, WG_KEY, window, va=7)["va"] == 7
    assert prec.wireguard_packet_record(chacha, MAC_KEY, window) is None


# --------------------------------------------------------------------------- export


def all_records():
    runs, _packets = mode_a_memory()
    search = rp.ResidueSearch(aes).bind(runs)
    records = prec.residue_records_a(search, MAC_KEY)
    runs_c, _packet, _wire = mode_c_memory()
    records += prec.residue_records_c(rp.ResidueSearch(aes).bind(runs_c), ENC_KEY, [MAC_KEY])
    data = filler()
    _plain, wire, _tag = cp_seal(11, b"chacha export packet")
    place(data, 0x3000, wire)
    records += prec.ssh_chacha_records(chacha, rp.Memory([(BASE, bytes(data))]), CP_KEY)
    memory, _inner, _wires = wireguard_memory()
    for record in prec.wireguard_records(chacha, memory, WG_KEY):  # the caller sets key_birth
        records.append(dict(record, key_birth=WG_BIRTH))
    return records


WG_BIRTH = {"value": 1920973000000, "unit": "ns", "clock": "boottime",
            "source": "noise_keypair.sending.birthdate@0x0", "wall_epoch": 1794486659.75,
            "conversion": "boottime+tk_core.offs_real"}
META = {"capture": "synthetic", "tool": "test", "implementation": "unit",
        "session_start": {"wall_epoch": 1794486474.0, "clock": "boottime",   # 12:27:54Z
                          "source": "session_state.rekey_time"}}


def read_tree(out_dir):
    return {name: open(os.path.join(out_dir, name), "rb").read()
            for name in sorted(os.listdir(out_dir))}


def assert_no_key_bytes(blobs):
    F.assert_no_key_bytes(blobs, ALL_KEYS)


def test_raw_and_index_schema_and_files(tmp_path):
    records = all_records()
    out = str(tmp_path / "export")
    result = pe.write_raw_and_index(records, out, META)
    assert result["status"] == "written" and result["packets"] == len(records) == 7
    files = read_tree(out)
    index = json.loads(files["packets.json"])
    assert index["format"] == pe.INDEX_FORMAT and "No pcap" in index["note"]
    assert [p["n"] for p in index["packets"]] == list(range(1, 8))
    for packet in index["packets"]:
        for field in ("protocol", "implementation", "capture", "pid", "process", "key", "keys",
                      "location", "copies", "form", "lengths", "tag", "plaintext", "order",
                      "time", "files"):
            assert field in packet, field
        assert set(packet["key"]) == {"fingerprint", "label", "direction", "proof_mode"}
        assert set(packet["location"]) == {"va", "phys", "layer"}
        assert packet["time"]["packet_time"] is None
        assert packet["time"]["timestamp_source"] == "synthetic"
        assert ("msg_type" in packet) == (packet["protocol"] == "ssh")
        assert ("ip_protocol" in packet) == (packet["protocol"] == "wireguard")
        raw = files[packet["files"]["plaintext"]]
        assert base64.b64decode(packet["plaintext"]["b64"]) == raw
        if packet["files"]["wire"]:
            assert files[packet["files"]["wire"]].endswith(bytes.fromhex(packet["tag"]["hex"]))
    wg = [p for p in index["packets"] if p["protocol"] == "wireguard"]
    birth = wg[0]["time"]["key_birth"]
    assert set(birth) == set(pe._PE_KEY_TIME_FIELDS) and birth["clock"] == "boottime"
    assert birth["wall_utc"].startswith("2026-11-12T12:30:59.75")
    assert [p["time"]["synthetic_timestamp_us"] for p in wg] == \
        [1794486659750000 + i for i in range(3)]
    ssh = [p for p in index["packets"] if p["protocol"] == "ssh"]
    assert {p["time"]["synthetic_basis"] for p in ssh} == {"session_start"}
    assert_no_key_bytes(files.values())


def test_epoch_zero_basis_without_any_time(tmp_path):
    entries = pe.export_entries(all_records()[:2])
    assert [e["time"]["synthetic_timestamp_us"] for e in entries] == [0, 1]
    assert {e["time"]["synthetic_basis"] for e in entries} == {"epoch-0"}


def test_dedupe_by_identity_keeps_every_label_and_copy():
    memory, _inner, _wires = wireguard_memory()
    record = prec.wireguard_records(chacha, memory, WG_KEY, limit=1)[0]
    sender = dict(record, phys=0x1000, layer="memory_layer", key_label="peer A send",
                  direction="send")
    receiver = dict(record, phys=0x1000, layer="memory_layer", key_label="peer B recv",
                    direction="recv")
    copy = dict(record, phys=0x9000, layer="memory_layer", key_label="peer A send",
                direction="send")
    entries = pe.export_entries([sender, receiver, copy])
    assert len(entries) == 1
    entry = entries[0]
    assert [k["label"] for k in entry["keys"]] == ["peer A send", "peer B recv"]
    assert entry["location"]["phys"] == "0x1000"
    assert [c["phys"] for c in entry["copies"]] == ["0x9000"]


def test_never_overwrites_and_refuses_without_raising(tmp_path):
    records = all_records()
    out = str(tmp_path / "export")
    assert pe.write_raw_and_index(records, out, META)["status"] == "written"
    before = read_tree(out)
    again = pe.write_raw_and_index(records[:1], out, META)
    assert again["status"] == "refused" and "refusing to overwrite" in again["reason"]
    assert read_tree(out) == before
    a_file = tmp_path / "plain_file"
    a_file.write_bytes(b"keep")
    assert pe.write_raw_and_index(records, str(a_file))["status"] == "refused"
    other = tmp_path / "other"
    other.mkdir()
    (other / "unrelated.txt").write_text("fine")
    assert pe.write_raw_and_index(records, str(other))["status"] == "written"
    pcap = str(tmp_path / "x.pcapng")
    assert pe.write_pcapng(records, pcap, META)["status"] == "written"
    pcap_bytes = open(pcap, "rb").read()
    refused = pe.write_pcapng(records, pcap, META)
    assert refused["status"] == "refused" and open(pcap, "rb").read() == pcap_bytes
    assert pe.write_pcapng(records, str(tmp_path / "missing" / "x.pcapng"))["status"] == "refused"


# --------------------------------------------------------------------------- pcapng


def read_pcapng(blob):
    """Stdlib pcapng reader: ``(shb_comment, interfaces, packets)``; packets are
    ``(interface, ts_us, data, comment)``."""
    offset, interfaces, packets, shb_comment = 0, [], [], None
    while offset < len(blob):
        block_type, length = struct.unpack_from("<II", blob, offset)
        assert struct.unpack_from("<I", blob, offset + length - 4)[0] == length
        body = blob[offset + 8:offset + length - 4]
        if block_type == 0x0A0D0D0A:
            assert struct.unpack_from("<I", body)[0] == 0x1A2B3C4D
            shb_comment = options(body[16:]).get(1)
        elif block_type == 1:
            linktype = struct.unpack_from("<H", body)[0]
            interfaces.append((linktype, options(body[8:]).get(2)))
        elif block_type == 6:
            iface, high, low, captured, original = struct.unpack_from("<IIIII", body)
            data = body[20:20 + captured]
            assert captured == original
            comment = options(body[20 + captured + (-captured % 4):]).get(1)
            packets.append((iface, (high << 32) | low, data, comment))
        offset += length
    return shb_comment, interfaces, packets


def options(raw):
    found, offset = {}, 0
    while offset + 4 <= len(raw):
        code, length = struct.unpack_from("<HH", raw, offset)
        if code == 0:
            break
        found[code] = raw[offset + 4:offset + 4 + length].decode()
        offset += 4 + length + (-length % 4)
    return found


def test_pcapng_framing_comments_and_payloads(tmp_path):
    records = all_records()
    path = str(tmp_path / "packets.pcapng")
    result = pe.write_pcapng(records, path, META)
    blob = open(path, "rb").read()
    shb, interfaces, packets = read_pcapng(blob)
    assert "synthetic headers and timestamps" in shb
    assert [name for _lt, name in interfaces] == \
        ["ssh-synthetic-tcp", "wireguard-inner", "wireguard-synthetic-udp"]
    assert all(lt == 101 for lt, _name in interfaces)
    # 4 synthetic banners (direction unknown: one pseudo-connection per key, MAC_KEY and
    # CP_KEY) + 4 SSH (A x2, C, P), 2 WG inner (the keepalive has none), 3 WG transport
    assert result["blocks"] == len(packets) == 13 and result["skipped"] == 0
    assert result["synthetic_banners"] == 4 and result["entries"] == 7
    for _iface, _ts, data, comment in packets:
        assert "synthetic timestamp" in comment
        assert "key " in comment or "NOT from memory" in comment
        assert struct.unpack(">H", data[2:4])[0] == len(data)  # IPv4 total length
        assert pe._pe_checksum(data[:20]) == 0
    ssh_payloads = {p[2][40:] for p in packets if p[0] == 0} - {pe.SSH_SYNTHETIC_BANNER}
    assert {bytes(r["plaintext"]) for r in records if r["protocol"] == "ssh"} == ssh_payloads
    udp = [p[2][28:] for p in packets if p[0] == 2]
    assert sorted(udp) == sorted(bytes(r["wire"]) for r in records if r["protocol"] == "wireguard")
    assert_no_key_bytes([blob])


@pytest.mark.skipif(shutil.which("tshark") is None, reason="tshark is not on PATH")
def test_tshark_reads_every_packet(tmp_path):
    path = str(tmp_path / "packets.pcapng")
    result = pe.write_pcapng(all_records(), path, META)
    proc = subprocess.run(["tshark", "-n", "-r", path, "-T", "fields", "-e", "frame.number",
                           "-e", "frame.protocols", "-e", "ssh.message_code"],
                          capture_output=True, text=True, timeout=120)
    assert proc.returncode == 0, proc.stderr[-2000:]
    rows = [(line.split("\t") + ["", ""])[:3] for line in proc.stdout.splitlines() if line]
    assert len(rows) == result["blocks"]
    assert sum(":ssh" in row[1] for row in rows) == 8  # 4 synthetic banners + 4 packets
    assert sum(":wg" in row[1] for row in rows) == 3
    # every SSH packet (A x2, C, P) dissects with its message code behind the banners
    assert sorted(row[2] for row in rows if row[2]) == ["4", "50", "94", "94"]

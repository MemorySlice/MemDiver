"""WireGuard section of ``vol3plugins/linux/secrets/residue_proof.py`` (packet-residue mode W).

Known-answer packets are sealed with ``cryptography``'s ChaCha20Poly1305 -- an implementation
independent of the pure-Python ``chacha`` primitive the code under test is handed -- in the
three forms a WireGuard data message stays in memory: plaintext (decrypted in place:
header || padded plaintext || tag), ciphertext (as on the wire: header || ciphertext || tag)
and keepalive.
"""
import os
import random
import struct
import time

import pytest

from memdiver.vol3plugins.linux.secrets import chacha
from memdiver.vol3plugins.linux.secrets import residue_proof as rp

aead = pytest.importorskip("cryptography.hazmat.primitives.ciphers.aead")

KEY = bytes(range(1, 33))
OTHER_KEY = bytes(range(101, 133))
INDEX = 0x4F97C0D0
COUNTER = 24


_RNG = random.Random(20261113)


def rand(n):
    """Deterministic filler bytes (memory around a packet, payloads)."""
    return bytes(_RNG.getrandbits(8) for _ in range(n))


def ipv4(total, protocol=1):
    """An IPv4 packet of *total* bytes with a valid header checksum."""
    header = bytearray(struct.pack(">BBHHHBBH4s4s", 0x45, 0, total, 0x1234, 0x4000, 64,
                                   protocol, 0, bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2])))
    words = sum(struct.unpack(">10H", bytes(header)))
    while words >> 16:
        words = (words & 0xFFFF) + (words >> 16)
    header[10:12] = struct.pack(">H", ~words & 0xFFFF)
    return bytes(header) + rand(total - 20)


def ipv6(total, next_header=58):
    header = struct.pack(">IHBB16s16s", 0x60000000, total - 40, next_header, 64,
                         b"\xfd" + bytes(14) + b"\x01", b"\xfd" + bytes(14) + b"\x02")
    return header + rand(total - 40)


def padded(packet, mtu=None):
    """Zero padding to a multiple of 16, capped at *mtu* (kernel calculate_skb_padding)."""
    size = -(-len(packet) // 16) * 16
    if mtu is not None:
        size = min(size, mtu)
    return packet + bytes(size - len(packet))


def header(index=INDEX, counter=COUNTER):
    return rp.WG_DATA_PREFIX + struct.pack("<IQ", index, counter)


def seal(key, counter, plaintext):
    """``(ciphertext, tag)`` per RFC 8439 with WireGuard's nonce and an empty AD."""
    sealed = aead.ChaCha20Poly1305(key).encrypt(bytes(4) + struct.pack("<Q", counter),
                                                plaintext, b"")
    return sealed[:-16], sealed[-16:]


def rx_form(packet, key=KEY, index=INDEX, counter=COUNTER, mtu=None, trailer=64):
    """header || padded plaintext || tag (decrypted in place), then unrelated bytes."""
    plaintext = padded(packet, mtu)
    _ct, tag = seal(key, counter, plaintext)
    return header(index, counter) + plaintext + tag + rand(trailer)


def tx_form(packet, key=KEY, index=INDEX, counter=COUNTER, mtu=None, trailer=64):
    ciphertext, tag = seal(key, counter, padded(packet, mtu))
    return header(index, counter) + ciphertext + tag + rand(trailer)


def keepalive(key=KEY, index=INDEX, counter=COUNTER):
    _ct, tag = seal(key, counter, b"")
    return header(index, counter) + tag + rand(48)


def prove(window, key=KEY, index=INDEX):
    return rp.wireguard_prove_at(chacha, key, window, index)


# --------------------------------------------------------------------------- constants


def test_needle_is_type_reserved_and_little_endian_index():
    assert rp.wireguard_needle(INDEX) == b"\x04\x00\x00\x00\xd0\xc0\x97\x4f"
    assert header()[:8] == rp.wireguard_needle(INDEX)


def test_window_covers_the_longest_padded_ip_packet():
    assert rp.WG_WINDOW_BYTES == 16 + 65536 + 16
    assert rp.WG_HEADER_BYTES == rp.WG_TAG_BYTES == 16
    assert set(rp.WG_DEFAULTS) == {"counter_max", "max_sites"}


# --------------------------------------------------------------------------- prove_at


def test_keepalive_is_proven_without_a_receiver_index():
    found = rp.wireguard_prove_at(chacha, KEY, keepalive(), None)
    assert found == {"form": "keepalive", "receiver_index": INDEX, "counter": COUNTER,
                     "encrypted_length": 0, "ip_version": None, "ip_length": 0,
                     "ip_protocol": None}


@pytest.mark.parametrize("build, form", [(rx_form, "plaintext"), (tx_form, "ciphertext")])
@pytest.mark.parametrize("packet, length, version, protocol", [
    (ipv4(84), 96, 4, 1),            # the captured ICMP ping
    (ipv4(64, 6), 64, 4, 6),         # already a multiple of 16: no padding
    (ipv4(1420, 17), 1424, 4, 17),
    (ipv6(104), 112, 6, 58),
    (ipv6(1280, 6), 1280, 6, 6),
])
def test_data_message_forms_are_proven(build, form, packet, length, version, protocol):
    found = prove(build(packet))
    assert found["form"] == form and form in rp.WG_FORMS
    assert (found["encrypted_length"], found["ip_version"], found["ip_protocol"]) == (
        length, version, protocol)
    assert (found["ip_length"], found["receiver_index"], found["counter"]) == (
        len(packet), INDEX, COUNTER)


@pytest.mark.parametrize("build", [rx_form, tx_form])
def test_padding_capped_at_the_mtu(build):
    packet = ipv4(1418)  # align16 = 1424, but the MTU 1420 caps the padding at 2 bytes
    found = prove(build(packet, mtu=1420))
    assert found["encrypted_length"] == 1420 and found["ip_length"] == 1418


@pytest.mark.parametrize("build", [rx_form, tx_form])
def test_window_types_bytes_bytearray_memoryview(build):
    window = build(ipv4(84))
    for view in (window, bytearray(window), memoryview(window)):
        assert prove(view)["encrypted_length"] == 96


@pytest.mark.parametrize("build", [rx_form, tx_form, lambda p: keepalive()])
def test_wrong_key_is_none(build):
    assert prove(build(ipv4(84)), key=OTHER_KEY) is None


@pytest.mark.parametrize("build", [rx_form, tx_form, lambda p: keepalive()])
def test_wrong_receiver_index_is_none(build):
    assert prove(build(ipv4(84)), index=INDEX ^ 1) is None


@pytest.mark.parametrize("build, tag_at", [(rx_form, 16 + 96), (tx_form, 16 + 96),
                                           (lambda p: keepalive(), 16)])
def test_flipped_tag_is_none(build, tag_at):
    window = bytearray(build(ipv4(84)))
    window[tag_at + 5] ^= 0x01
    assert prove(window) is None


@pytest.mark.parametrize("build", [rx_form, tx_form])
def test_truncated_window_is_none(build):
    window = build(ipv4(84))
    assert prove(window[:16 + 96 + 16]) is not None  # exactly the message
    for cut in (16 + 96 + 15, 16 + 96, 40, 31, 16, 0):
        assert prove(window[:cut]) is None


def test_garbage_windows_are_none_and_never_raise():
    assert prove(bytes(rp.WG_WINDOW_BYTES)) is None
    assert rp.wireguard_prove_at(chacha, KEY, header() + bytes(4096), None) is None
    assert rp.wireguard_prove_at(chacha, KEY, header() + b"\xff" * 4096, None) is None
    assert rp.wireguard_prove_at(chacha, KEY, b"\x01\x00\x00\x00" + rand(200), None) is None
    assert rp.wireguard_prove_at(chacha, KEY[:16], keepalive(), None) is None
    for seed in range(64):
        window = header(counter=seed) + rand(seed * 37 % 300)
        assert rp.wireguard_prove_at(chacha, KEY, window, None) is None


def test_ipv4_claiming_more_than_the_window_is_none():
    packet = bytearray(ipv4(84))
    packet[2:4], packet[10:12] = struct.pack(">H", 60000), b"\x00\x00"
    words = sum(struct.unpack(">10H", bytes(packet[:20])))
    while words >> 16:
        words = (words & 0xFFFF) + (words >> 16)
    packet[10:12] = struct.pack(">H", ~words & 0xFFFF)
    assert rp.wireguard_ip_packet(bytes(packet[:64]))[1] == 60000
    assert prove(header() + bytes(packet) + rand(200)) is None


def test_rx_padding_must_be_zeros():
    window = bytearray(rx_form(ipv4(84)))
    window[16 + 84] = 0x55  # the first padding byte of a decrypted packet
    assert prove(window) is None


def test_the_passed_in_primitive_is_the_one_used():
    calls = []

    class Spy:
        def __getattr__(self, name):
            calls.append(name)
            return getattr(chacha, name)

    assert rp.wireguard_prove_at(Spy(), KEY, rx_form(ipv4(84)), INDEX) is not None
    assert {"chacha20_block", "poly1305_mac", "chacha20_xor"} <= set(calls)


# --------------------------------------------------------------------------- ip packets


def test_ip_packet_parse():
    assert rp.wireguard_ip_packet(ipv4(84)[:64]) == (4, 84, 1)
    assert rp.wireguard_ip_packet(ipv6(104)[:64]) == (6, 104, 58)
    bad_sum = bytearray(ipv4(84)[:64])
    bad_sum[11] ^= 1
    assert rp.wireguard_ip_packet(bad_sum) is None
    assert rp.wireguard_ip_packet(ipv6(104, next_header=200)[:64]) is None
    assert rp.wireguard_ip_packet(ipv4(84)[:19]) is None
    assert rp.wireguard_ip_packet(b"\x46" + ipv4(84)[1:22]) is None  # options cut off
    assert rp.wireguard_ip_packet(bytes(64)) is None


# --------------------------------------------------------------------------- search


def memory_with(runs):
    return rp.Memory(runs)


def decoys():
    """Bytes holding ``04 00 00 00`` sites that are not data messages, or not ours."""
    return b"".join([
        b"\x04\x00\x00\x00\x01\x00\x00\x00" + bytes(40),            # index with zero bytes
        b"\x04\x00\x00\x00" + rand(4) + b"\xff" * 8 + rand(40),       # counter >= counter_max
        header(0x11223344, 7) + rand(80),                             # a site, garbage after
        rx_form(ipv4(84), key=OTHER_KEY, index=0x55667788, counter=3),  # another key's packet
        keepalive(key=OTHER_KEY, index=0x99AABBCC, counter=9),
    ])


def test_search_finds_the_index_unknown_packet_among_decoys():
    lead = decoys()
    memory = memory_with([(0x10000, lead), (0x7F0000, rand(100) + tx_form(ipv6(104)))])
    found = rp.wireguard_search(chacha, memory, KEY)
    assert found["form"] == "ciphertext" and found["va"] == 0x7F0000 + 100
    assert found["receiver_index"] == INDEX
    sites = rp.wireguard_sites(memory)
    assert [s[2] for s in sites] == [0x11223344, 0x55667788, 0x99AABBCC, INDEX]
    assert rp.wireguard_search(chacha, memory, OTHER_KEY)["form"] == "plaintext"


def test_search_receiver_indices_restrict_the_sites():
    memory = memory_with([(0x1000, decoys() + rx_form(ipv4(84)))])
    assert rp.wireguard_search(chacha, memory, KEY, receiver_indices=[1, 2]) is None
    assert rp.wireguard_search(chacha, memory, KEY, receiver_indices={INDEX})["va"] > 0x1000


def test_search_caps_are_honoured():
    memory = memory_with([(0x1000, decoys() + rx_form(ipv4(84), counter=5000))])
    assert rp.wireguard_search(chacha, memory, KEY) is not None
    assert rp.wireguard_search(chacha, memory, KEY, caps={"max_sites": 3}) is None
    assert rp.wireguard_search(chacha, memory, KEY, caps={"counter_max": 4096}) is None
    assert rp.wireguard_search(chacha, memory, KEY, caps={"counter_max": 5001}) is not None


def test_search_deadline_stops_the_search():
    memory = memory_with([(0x1000, decoys() + rx_form(ipv4(84)))])
    assert rp.wireguard_search(chacha, memory, KEY, deadline=time.monotonic() - 1) is None
    assert rp.wireguard_search(chacha, memory, KEY, deadline=time.monotonic() + 60) is not None


def test_search_does_not_join_runs():
    message = rx_form(ipv4(84), trailer=0)
    split = memory_with([(0x1000, rand(32) + message[:60]), (0x9000, message[60:])])
    assert rp.wireguard_search(chacha, split, KEY) is None
    joined = memory_with([(0x1000, rand(32) + message)])
    assert rp.wireguard_search(chacha, joined, KEY)["va"] == 0x1000 + 32


def test_sites_are_cached_per_target_and_caps():
    memory = memory_with([(0x1000, decoys() + rx_form(ipv4(84)))])
    first = rp.wireguard_sites(memory)
    assert rp.wireguard_sites(memory) is first
    assert rp.wireguard_sites(memory, {"max_sites": 2}) == first[:2]
    assert rp.wireguard_sites(memory, {"max_sites": 0}) == []
    other = memory_with([(0x1000, decoys() + rx_form(ipv4(84)))])
    assert rp.wireguard_sites(other) is not first and rp.wireguard_sites(other) == first


def test_site_pattern_counter_bounds():
    top = (1 << 64) - 1
    for counter_max in (1, 255, 256, 1 << 32, 1 << 64, 1 << 70):
        counters = [c for c in (counter_max - 1, counter_max, top) if c <= top]
        memory = memory_with([(0, b"".join(header(counter=c) + rand(32) for c in counters))])
        found = rp.wireguard_sites(memory, {"counter_max": counter_max})
        assert [s[3] for s in found] == [c for c in counters if c < counter_max], counter_max


# --------------------------------------------------------------------------- detail


def test_detail_format_and_derived():
    found = dict(prove(rx_form(ipv4(84))), va=0x7F12345000)
    detail, derived = rp.wireguard_detail(found)
    assert detail == ("packet-residue:W:plaintext:counter=24:va=0x7f12345000; "
                      "receiver_index 0x4f97c0d0; 96-byte packet (IPv4)")
    assert derived == {"protocol": "wireguard", "mode": "W", "form": "plaintext",
                       "counter": 24, "receiver_index": "0x4f97c0d0", "encrypted_length": 96,
                       "ip_version": 4, "ip_length": 84, "ip_protocol": 1,
                       "va": "0x7f12345000"}


def test_detail_without_va_and_keepalive():
    detail, derived = rp.wireguard_detail(prove(keepalive()))
    assert detail == ("packet-residue:W:keepalive:counter=24; receiver_index 0x4f97c0d0; "
                      "0-byte packet (keepalive)")
    assert "va" not in derived and derived["protocol"] == "wireguard"


def test_ssh_section_is_untouched():
    assert rp.DEFAULTS == {"seq_max": 1024, "max_backoff": 64, "counter_radius": 512,
                           "counter_align": 4, "max_counters": 128, "max_packets": 20000,
                           "max_residues": 4096, "max_partners": 64}
    found = rp.match("A", 3, 0x1000, struct.pack(">IB", 12, 4) + b"\x05" + bytes(10), "mac")
    assert rp.residue_detail(found)[0] == (
        "packet-residue:A:seq=3:va=0x1000; mac key; type 5, 12-byte packet")


def test_pure_primitive_matches_independent_seal_for_random_keys():
    for _ in range(8):
        key, counter = os.urandom(32), int.from_bytes(os.urandom(4), "little")
        window = tx_form(ipv4(84), key=key, counter=counter)
        assert prove(window, key=key)["counter"] == counter

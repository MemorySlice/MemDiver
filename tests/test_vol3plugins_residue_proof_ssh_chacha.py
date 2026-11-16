"""SSH ``chacha20-poly1305@openssh.com`` section of ``residue_proof`` (packet-residue mode P).

Known-answer packets are built with ``cryptography``'s ChaCha20 (16-byte nonce = block
counter LE64 || seq BE64, the original DJB layout) and Poly1305 -- independent of the
pure-Python ``chacha`` primitive the code under test is handed -- in the two forms a packet
stays in memory: ``wire`` (enc_len || ciphertext || tag) and ``in-place`` (plain length ||
plaintext || tag, dropbear's read buffer).
"""
import hashlib
import random
import struct
import time

import pytest

from memdiver.vol3plugins.linux.secrets import chacha
from memdiver.vol3plugins.linux.secrets import residue_proof as rp
from tests import _ssh_chacha_fixtures as F

pytest.importorskip("cryptography")

KEY = hashlib.sha512(b"ssh chacha20-poly1305 residue key").digest()  # K_2 || K_1
OTHER = hashlib.sha512(b"another chacha20-poly1305 key").digest()
BASE = 0x7F1200000000
SIZE = 1 << 16
SITE = 0x2010


def wire(key=KEY, seq=5, **packet):
    return F.wire(key, seq, **packet)


def in_place(key=KEY, seq=5, **packet):
    return F.in_place(key, seq, **packet)


def filler(size=SIZE, seed=11):
    """Heap-like bytes: random 32-byte words between runs of zeros."""
    rng = random.Random(seed)
    data = bytearray(size)
    for offset in range(0, size, 64):
        if rng.random() < 0.5:
            data[offset:offset + 32] = bytes(rng.getrandbits(8) for _ in range(32))
    return data


def memory_with(*placed, size=SIZE):
    data = filler(size)
    for offset, blob in placed:
        data[offset:offset + len(blob)] = blob
    return rp.Memory([(BASE, bytes(data))])


def search(memory, key=KEY, **kwargs):
    return rp.ssh_chacha_search(chacha, memory, key, **kwargs)


# -- positives --------------------------------------------------------------------------------


def test_the_independent_builder_agrees_with_the_primitive():
    nonce12 = bytes(4) + struct.pack(">Q", 9)
    assert chacha.chacha20_block(KEY[32:], 0, nonce12) == F.stream(KEY[32:], 0, 9, bytes(64))


def test_wire_form_is_proven_with_its_sequence_number():
    hits = search(memory_with((SITE, wire(seq=7))))
    assert len(hits) == 1, hits
    hit = hits[0]
    assert (hit["form"], hit["seq"], hit["va"], hit["position"]) == ("wire", 7, BASE + SITE, SITE)
    assert hit["length"] == len(F.plain_packet()) and hit["msg_type"] == 94


def test_in_place_form_is_proven_by_re_encrypting():
    hits = search(memory_with((SITE, in_place(seq=10, msg_type=80, body=b"\x00\x00\x00\x04ping"))))
    assert [(h["form"], h["seq"], h["va"], h["msg_type"]) for h in hits] == [
        ("in-place", 10, BASE + SITE, 80)]


def test_an_eight_byte_packet_is_proven():
    """OpenSSH sends L = 8 (empty payload, 6 bytes of padding): length_min is 8."""
    packet = wire(seq=15, msg_type=82, body=b"", padding=6)
    assert len(packet) == 4 + 8 + 16
    assert [(h["seq"], h["length"]) for h in search(memory_with((SITE, packet)))] == [(15, 8)]


def test_both_forms_are_reported_wire_first_and_limit_caps_them():
    memory = memory_with((0x4008, in_place(seq=3)), (SITE, wire(seq=1)), (0x6010, wire(seq=2)))
    hits = search(memory)
    assert [(h["form"], h["seq"]) for h in hits] == [("wire", 1), ("wire", 2), ("in-place", 3)]
    assert [h["seq"] for h in search(memory, limit=1)] == [1]
    assert len(search(memory, caps={"max_hits": 2})) == 2


def test_forms_selects_the_searches():
    memory = memory_with((SITE, wire(seq=1)), (0x4008, in_place(seq=3)))
    assert [h["form"] for h in search(memory, forms=("in-place",))] == ["in-place"]
    assert [h["form"] for h in search(memory, forms=("wire",))] == ["wire"]


# -- negatives --------------------------------------------------------------------------------


@pytest.mark.parametrize("build", [wire, in_place])
def test_wrong_k1_finds_nothing(build):
    assert search(memory_with((SITE, build()))), "precondition"
    assert search(memory_with((SITE, build())), key=KEY[:32] + OTHER[32:]) == []


@pytest.mark.parametrize("build", [wire, in_place])
def test_wrong_k2_finds_nothing(build):
    assert search(memory_with((SITE, build())), key=OTHER[:32] + KEY[32:]) == []


@pytest.mark.parametrize("build", [wire, in_place])
@pytest.mark.parametrize("bit", [0, 255, 256, 511])
def test_one_bit_off_key_finds_nothing(build, bit):
    assert search(memory_with((SITE, build(seq=4))), key=F.flip(KEY, bit)) == []


@pytest.mark.parametrize("build", [wire, in_place])
def test_seq_outside_the_window_finds_nothing_until_it_is_covered(build):
    memory = memory_with((SITE, build(seq=40)))
    assert search(memory, caps={"seq_max": 40}) == []
    assert [h["seq"] for h in search(memory, caps={"seq_max": 41})] == [40]


@pytest.mark.parametrize("build", [wire, in_place])
def test_truncated_tag_finds_nothing(build):
    packet = build(seq=2)
    data = bytes(filler(4096)) + packet[:-1]
    assert search(rp.Memory([(BASE, data)])) == []
    assert search(rp.Memory([(BASE, data + packet[-1:])]))[0]["seq"] == 2


@pytest.mark.parametrize("build", [wire, in_place])
def test_a_packet_split_across_runs_finds_nothing(build):
    packet = build(seq=2)
    runs = [(BASE, bytes(64) + packet[:20]), (BASE + 0x10000, packet[20:] + bytes(64))]
    assert search(rp.Memory(runs)) == []


def test_corrupted_tag_finds_nothing():
    packet = bytearray(wire(seq=3))
    packet[-1] ^= 1
    assert search(memory_with((SITE, bytes(packet)))) == []


def test_absent_and_other_lengths_find_nothing():
    assert search(memory_with()) == []
    assert search(memory_with((SITE, wire())), key=KEY[:32]) == []
    assert search(rp.Memory([])) == []


def test_length_bounds_are_parameters():
    memory = memory_with((SITE, wire(seq=1)), (0x4008, in_place(seq=2)))
    length = len(F.plain_packet())
    assert search(memory, caps={"length_max": length - 8}) == []
    assert search(memory, caps={"length_min": length + 8}) == []
    assert [h["form"] for h in search(memory, caps={"inplace_length_max": length - 8})] == ["wire"]


# -- budget and deadline ----------------------------------------------------------------------


def test_a_past_deadline_finds_nothing():
    memory = memory_with((SITE, wire()), (0x4008, in_place(seq=6)))
    assert search(memory, deadline=time.monotonic() - 1) == []


def test_max_sites_and_max_inplace_cap_the_work():
    memory = memory_with((0xF000, wire(seq=1)), (0x4008, in_place(seq=2)))
    assert [h["form"] for h in search(memory)] == ["wire", "in-place"]
    tables = rp.SshChachaKey(chacha, KEY, 1024)
    sites = rp.ssh_chacha_wire_sites(memory, tables, 1 << 20)
    before = sum(1 for position, _ in sites if position < 0xF000)
    assert search(memory, caps={"max_sites": before}, forms=("wire",)) == []
    assert search(memory, caps={"max_sites": before + 1}, forms=("wire",))
    assert len(rp.ssh_chacha_inplace_sites(memory, dict(rp.SSHCP_DEFAULTS, max_inplace=1))) <= 1


def _eager_wire_sites(memory, tables, max_sites):
    """The prefilter as first built: both alignments in full, sorted, then cut."""
    blob, prefixes, sites = memory.blob, tables.prefixes, []
    for align in (0, 1):
        end = align + (len(blob) - align) // 2 * 2
        if end - align < 2:
            continue
        words = memoryview(blob)[align:end].cast("H")
        sites.extend((align + 2 * i, prefixes[w]) for i, w in enumerate(words) if w in prefixes)
    sites.sort(key=lambda site: site[0])
    return sites[:max_sites]


@pytest.mark.parametrize("size", [0, 1, 2, 3, 4097, 4096])
@pytest.mark.parametrize("max_sites", [1, 7, 1 << 20])
def test_lazy_wire_sites_are_the_eager_list(size, max_sites):
    """The merged lazy prefilter yields the IDENTICAL ordered list, also for a key whose
    length pad starts 00 00 (a prefix every zero word matches) and for odd lengths."""
    tables = rp.SshChachaKey(chacha, KEY, 1024)
    zero = rp.SshChachaKey(chacha, KEY, 1024)
    zero.prefixes.setdefault(0, [3])
    data = bytearray(filler(size, seed=size))
    data[size // 3:size // 3 + 64] = bytes(64)
    for keyed in (tables, zero):
        for memory in (rp.Memory([(BASE, bytes(data))]),
                       rp.Memory([(BASE, bytes(data[:size // 2])),
                                  (BASE + 0x10000, bytes(data[size // 2:]))])):
            expected = _eager_wire_sites(memory, keyed, max_sites)
            assert rp.ssh_chacha_wire_sites(memory, keyed, max_sites) == expected
            assert list(rp._sshcp_wire_site_iter(memory, keyed, max_sites)) == expected


def test_the_wire_search_consumes_the_prefilter_lazily():
    """A hit is yielded before the sites after it are produced (a 00 00 prefix key on a
    mostly-zero process no longer builds a list of every zero word first)."""
    memory = memory_with((SITE, wire(seq=1)))
    tables = rp.SshChachaKey(chacha, KEY, 1024)
    assert not isinstance(rp._sshcp_wire_site_iter(memory, tables, 1 << 20), list)
    hits = rp._sshcp_search_wire(memory, tables, dict(rp.SSHCP_DEFAULTS), None)
    assert next(hits)["position"] == SITE


def test_inplace_sites_are_cached_per_target():
    memory = memory_with((0x4008, in_place(seq=2)))
    caps = dict(rp.SSHCP_DEFAULTS)
    assert rp.ssh_chacha_inplace_sites(memory, caps) is rp.ssh_chacha_inplace_sites(memory, caps)


# -- detail -----------------------------------------------------------------------------------


def test_detail_names_mode_form_seq_and_va():
    hit = search(memory_with((SITE, wire(seq=7))))[0]
    detail, derived = rp.ssh_chacha_detail(hit, count=3)
    assert detail.startswith("packet-residue:P:wire:seq=7:va=0x%x; chacha20-poly1305" % (
        BASE + SITE))
    assert detail.endswith("; 3 packet(s)")
    assert derived["mode"] == "P" and derived["form"] == "wire" and derived["packets"] == 3
    assert derived["cipher"] == "chacha20-poly1305@openssh.com"


def test_a_site_in_the_last_bytes_of_memory_is_skipped_not_raised():
    """Regression: a prefilter site 2-3 bytes before the end has no 4-byte length."""
    tables = rp.SshChachaKey(chacha, KEY, 1024)
    prefix = struct.pack("=H", next(iter(tables.prefixes)))
    for tail in (prefix, prefix + b"\x01"):
        assert search(rp.Memory([(BASE, bytes(filler(256)) + tail)])) == []

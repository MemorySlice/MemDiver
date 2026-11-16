"""Packet-residue proof: SSH keys proven by a packet they authenticated, left in memory.

This is the ONE implementation behind the ``packet-residue`` format oracle
(``oracles/formats/packet_residue.py``, which documents the modes and verdicts) and the
memory-only tier of ``memdiver.ssh``.

RFC 4253 binary packets with ``aes*-ctr`` and ``hmac-sha2-256``: ``uint32 packet_length ||
byte padding_length || payload || padding``, ``(packet_length + 4) % 16 == 0``,
``4 <= padding_length < packet_length - 1``, a known message number in byte 5, and the tag
``HMAC(mac_key, uint32_be(seq) || packet)``.

* Mode ``A`` (:meth:`ResidueSearch.mode_a`) -- a MAC key alone: a plaintext packet followed
  directly by its tag.
* Mode ``C`` (:meth:`ResidueSearch.mode_c_as_mac` / :meth:`ResidueSearch.mode_c_as_enc`) --
  a MAC key and an AES key together: ciphertext followed by its tag, decrypted with the AES
  key and a counter block found within ``counter_radius`` bytes of the key's schedule.

Self-contained (see ``__init__``): standard library only, no sibling import. The AES
primitive (this directory's ``aes`` module: ``expand_key``, ``swap_words``,
``kernel_key_dec``, ``ecb_encrypt``) is passed in by the caller. A match is a plain dict
(:func:`residue_detail` renders it); no match is ``None`` -- never evidence against a key.

Work is capped by ``caps`` (:data:`DEFAULTS`) and, optionally, a ``deadline``
(``time.monotonic()`` value) after which every search stops and finds nothing.

Each mode has ONE match generator yielding every match (:meth:`ResidueSearch.mode_a_matches`,
:meth:`ResidueSearch.pair_matches`, :func:`wireguard_matches`, mode P's ``_sshcp_matches``);
the proofs take its first match. Full per-packet records for export are built from the same
generators outside this primitive (``vol3plugins/linux/packet_records.py``), so a generated
plugin that only proves does not carry them.

WireGuard (the ``# --- wireguard`` section at the end, mode ``W``): a transport key proven
by a data message it authenticated, still in memory (a kernel skb or a wireguard-go
buffer): decrypted in place, as on the wire (ciphertext), or as a keepalive.
The ChaCha20-Poly1305 primitive (this directory's ``chacha`` module) is passed in as
``chacha``, as ``aes`` is above; its caps are :data:`WG_DEFAULTS`.

SSH ``chacha20-poly1305@openssh.com`` (the ``# --- ssh chacha20-poly1305`` section, mode
``P``): a 64-byte key proven by a packet it authenticated, as on the wire or decrypted in
place with its tag kept (:func:`ssh_chacha_search`, caps :data:`SSHCP_DEFAULTS`), with the
same ``chacha`` primitive.
"""
import bisect
import hashlib
import heapq
import hmac
import re
import struct
import time
import weakref
from itertools import islice

MAC_KEY_LENGTHS = (32,)  # hmac-sha2-256
ENC_KEY_LENGTHS = (16, 24, 32)  # aes128/192/256-ctr
TAG_BYTES = 32
BLOCK = 16
PACKET_MIN, PACKET_MAX = 12, 35000
#: A tag with more zero bytes than this is a zeroed buffer, not a MAC (skipped).
MAX_ZERO_TAG_BYTES = 8
#: ... or fewer distinct bytes than this (a random 32-byte tag has ~26 on average).
MIN_DISTINCT_TAG_BYTES = 16
#: Ciphertext is uniformly random: one holding this many zero bytes in a row is not one.
ZERO_RUN = bytes(8)
#: SSH message numbers a residue packet may carry (RFC 4250 section 4.1 + the OpenSSH
#: extensions): transport, kex, userauth, connection. Byte 5 of a packet must be one, which
#: rejects ~85% of chance headers before any HMAC is spent on them.
SSH_MESSAGE_TYPES = frozenset(list(range(1, 8)) + [20, 21] + list(range(30, 35))
                              + list(range(50, 67)) + list(range(80, 83)) + list(range(90, 101)))
#: A counter window with more zeros or fewer distinct bytes than this is not a random IV.
MAX_ZERO_COUNTER_BYTES, MIN_DISTINCT_COUNTER_BYTES = 2, 12
DEFAULTS = {"seq_max": 1024, "max_backoff": 64, "counter_radius": 512, "counter_align": 4,
            "max_counters": 128, "max_packets": 20000, "max_residues": 4096, "max_partners": 64}
#: Bytes searched of the schedule after round key 0 (as ``derived-state``).
SCHEDULE_NEEDLE_BYTES = 32
_RESIDUE_LOW_BYTES = b"".join(re.escape(bytes([b])) for b in range(PACKET_MIN % BLOCK, 256, BLOCK))
#: A plaintext header: packet_length < 0x8900 with (L + 4) % 16 == 0, padding_length >= 4.
_RESIDUE_PLAIN_HEADER = re.compile(
    b"(?=\\x00\\x00[\\x00-\\x88][" + _RESIDUE_LOW_BYTES + b"][\\x04-\\xff])", re.DOTALL)


def _residue_expired(deadline):
    """Whether the ``time.monotonic()`` *deadline* (``None``: none) has passed."""
    return deadline is not None and time.monotonic() > deadline


# --------------------------------------------------------------------------- memory


class Memory:
    """The target's runs joined into one buffer: one ``bytes.find`` per needle, not per run.

    A position is an offset into :attr:`blob`; a match only counts inside one run.
    """

    def __init__(self, runs):
        self.blob = b"".join(bytes(data) for _start, data in runs)
        self.starts, self.offsets, offset = [], [], 0
        for start, data in runs:
            self.starts.append(start)
            self.offsets.append(offset)
            offset += len(data)

    def run_of(self, position):
        return bisect.bisect_right(self.offsets, position) - 1

    def span(self, index):
        """``(lo, hi)`` blob offsets of run *index*."""
        last = index + 1 == len(self.offsets)
        return self.offsets[index], len(self.blob) if last else self.offsets[index + 1]

    def va(self, position):
        index = self.run_of(position)
        return self.starts[index] + position - self.offsets[index]

    def inside(self, position, length):
        """Whether ``[position, +length)`` lies in one run."""
        return position + length <= self.span(self.run_of(position))[1]

    def find_all(self, needle, limit=16):
        """Positions of *needle* (wholly inside one run), at most *limit*."""
        hits, position = [], self.blob.find(needle)
        while position != -1 and len(hits) < limit:
            if self.inside(position, len(needle)):
                hits.append(position)
            position = self.blob.find(needle, position + 1)
        return hits


def plausible_header(header):
    """A decrypted 6-byte packet start: length, padding length and message type."""
    length, padding, msg_type = struct.unpack(">IBB", header)
    return (PACKET_MIN <= length <= PACKET_MAX and (length + 4) % BLOCK == 0
            and 4 <= padding < length - 1 and msg_type in SSH_MESSAGE_TYPES)


def plausible_tag(tag):
    return tag.count(0) <= MAX_ZERO_TAG_BYTES and len(set(tag)) >= MIN_DISTINCT_TAG_BYTES


def packet_at(memory, position, header):
    """``(packet, tag)`` at *position* whose (decrypted) 6-byte *header* is plausible."""
    if len(header) != 6 or not plausible_header(header):
        return None
    end = position + 4 + struct.unpack(">I", header[:4])[0]
    if not memory.inside(position, end + TAG_BYTES - position):
        return None
    tag = memory.blob[end:end + TAG_BYTES]
    if not plausible_tag(tag):
        return None
    return memory.blob[position:end], tag


def plaintext_packets(memory, limit):
    """``[(va, packet, tag)]``: plaintext packet headers with a plausible tag right after,
    shortest first (a chance header mostly claims a long packet, and HMAC cost grows with it)."""
    packets = []
    for match in _RESIDUE_PLAIN_HEADER.finditer(memory.blob):
        position = match.start()
        packet = packet_at(memory, position, memory.blob[position:position + 6])
        if packet is not None:
            packets.append((memory.va(position),) + packet)
            if len(packets) >= limit:
                break
    packets.sort(key=lambda item: (len(item[1]), item[0]))
    return packets


# --------------------------------------------------------------------------- MAC


def seq_macs(mac_key, seq_max):
    """``HMAC(mac_key)`` already fed ``uint32_be(seq)``, for seq ``0..seq_max-1``."""
    base = hmac.new(bytes(mac_key), digestmod=hashlib.sha256)
    keyed = []
    for seq in range(seq_max):
        state = base.copy()
        state.update(struct.pack(">I", seq))
        keyed.append(state)
    return keyed


def matching_seq(keyed, packet, tag):
    """The sequence number whose tag over *packet* is *tag*, or ``None``."""
    for seq, state in enumerate(keyed):
        mac = state.copy()
        mac.update(packet)
        if mac.digest() == tag:
            return seq
    return None


# --------------------------------------------------------------------------- AES-CTR


def schedule_sites(aes, memory, key):
    """``[(aes_key, encoding, schedule_position)]`` of the candidate's AES schedules.

    A candidate is tried as the key (``natural`` / ``word-swapped`` schedule) and as the
    word-swapped form of the key (``swapped-candidate``: libtomcrypt keeps only ``rk[]``).
    """
    sites = []
    unswapped = aes.swap_words(key)
    for aes_key, encoding, schedule in (
            (key, "natural", aes.expand_key(key)),
            (key, "word-swapped", aes.swap_words(aes.expand_key(key))),
            (unswapped, "swapped-candidate", aes.swap_words(aes.expand_key(unswapped)))):
        needle = schedule[len(key):len(key) + SCHEDULE_NEEDLE_BYTES]
        for position in memory.find_all(needle):
            sites.append((aes_key, encoding, position - len(key)))
    return sites


def plausible_counter(window):
    return (window.count(0) <= MAX_ZERO_COUNTER_BYTES
            and len(set(window)) >= MIN_DISTINCT_COUNTER_BYTES)


def schedule_words(aes, aes_key):
    """Every 4-byte word of the key's encryption and decryption schedules, both byte
    orders: a counter window holding one is schedule state, not a counter."""
    words = set()
    for blob in (aes.expand_key(aes_key), aes.kernel_key_dec(aes_key, "little"),
                 aes.kernel_key_dec(aes_key, "big")):
        for encoded in (blob, aes.swap_words(blob)):
            words.update(encoded[i:i + 4] for i in range(0, len(encoded), 4))
    return words


def counter_windows(aes, memory, schedule_at, aes_key, caps):
    """``[(position, counter)]`` near a schedule (same run), nearest first, holding no
    schedule word."""
    radius, align = caps["counter_radius"], caps["counter_align"]
    lo, hi = memory.span(memory.run_of(schedule_at))
    excluded = schedule_words(aes, aes_key)
    first = max(lo, schedule_at - radius) // align * align
    found, seen = [], set()
    for position in range(max(first, lo), min(hi - BLOCK, schedule_at + radius) + 1, align):
        window = memory.blob[position:position + BLOCK]
        in_schedule = any(window[i:i + 4] in excluded for i in range(0, BLOCK, 4))
        if in_schedule or window in seen or not plausible_counter(window):
            continue
        seen.add(window)
        found.append((position, window))
    found.sort(key=lambda item: (abs(item[0] - schedule_at), item[0]))
    return found[:caps["max_counters"]]


def keystream(aes, aes_key, counter, blocks):
    """AES-CTR keystream of *blocks* blocks from the 128-bit big-endian *counter*."""
    counters = b"".join(((counter + i) % (1 << 128)).to_bytes(BLOCK, "big")
                        for i in range(blocks))
    return aes.ecb_encrypt(aes_key, counters)


def xor(data, pad):
    return (int.from_bytes(data, "big") ^ int.from_bytes(pad, "big")).to_bytes(len(data), "big")


def window_keystreams(aes, aes_key, window, max_backoff):
    """``[(backoff, counter, first_block)]``: the residue's first block 0..max_backoff
    blocks before the live counter *window*."""
    live = int.from_bytes(window, "big")
    first = (live - max_backoff) % (1 << 128)
    blocks = keystream(aes, aes_key, first, max_backoff + 1)
    return [(max_backoff - i, (first + i) % (1 << 128), blocks[i * BLOCK:(i + 1) * BLOCK])
            for i in range(max_backoff, -1, -1)]


def ciphertext_packets(aes, memory, bounds, aes_key, counter, first_block):
    """Residues ``(va, packet, tag)`` starting in ``bounds = (lo, hi)`` whose block 0
    decrypts to a plausible header under the keystream block *first_block*."""
    blob, (lo, hi) = memory.blob, bounds
    needle = first_block[:2]  # packet_length < 2^16: its high bytes are zero
    position = blob.find(needle, lo, hi)
    while position != -1:
        head = blob[position:position + 6]
        packet = (packet_at(memory, position, xor(head, first_block[:6]))
                  if len(head) == 6 else None)
        if packet is not None and ZERO_RUN not in packet[0]:
            ciphertext, tag = packet
            pad = keystream(aes, aes_key, counter, len(ciphertext) // BLOCK)
            yield memory.va(position), xor(ciphertext, pad), tag
        position = blob.find(needle, position + 1, hi)


def search_order(memory, position):
    """Blob ranges to search: the run holding *position* first, then the rest."""
    lo, hi = memory.span(memory.run_of(position))
    return [(lo, hi)] + [r for r in ((0, lo), (hi, len(memory.blob))) if r[0] < r[1]]


class Lazy:
    """A re-iterable view of a generator: items are produced once and remembered."""

    def __init__(self, iterator):
        self._iterator = iterator
        self._seen = []

    def __iter__(self):
        index = 0
        while True:
            if index < len(self._seen):
                yield self._seen[index]
                index += 1
                continue
            try:
                item = next(self._iterator)
            except StopIteration:
                return
            self._seen.append(item)


# --------------------------------------------------------------------------- search


def match(mode, seq, va, packet, role, extra=None):
    """A residue match: what was proven and from which packet."""
    return {"mode": mode, "seq": seq, "va": va, "packet": packet, "role": role,
            "extra": dict(extra or {})}


def residue_detail(found, protocol="ssh"):
    """``(detail, derived)`` of a match, e.g. ``packet-residue:C:seq=3:va=0x...; ...``."""
    packet, extra = found["packet"], found["extra"]
    derived = dict(extra, protocol=protocol, mode=found["mode"], seq=found["seq"],
                   va="0x%x" % found["va"], role=found["role"],
                   packet_length=len(packet) - 4, msg_type=packet[5])
    detail = "packet-residue:%s:seq=%d:va=0x%x; %s key; type %d, %d-byte packet" % (
        found["mode"], found["seq"], found["va"], found["role"], packet[5], len(packet) - 4)
    if found["mode"] == "C":
        detail += "; partner %s %s; counter %s -%d block(s); %s" % (
            derived["partner_role"], derived["partner"], derived["counter_va"],
            derived["backoff"], derived["encoding"])
    return detail, derived


class ResidueSearch:
    """Mode A / mode C over one target's readable runs, with per-target caches.

    ``bind(runs)`` once per target (re-binding the same runs object keeps the caches);
    each mode returns a :func:`match` dict or ``None``.
    """

    def __init__(self, aes, caps=None, deadline=None):
        self.aes = aes
        self.caps = dict(DEFAULTS, **(caps or {}))
        self.deadline = deadline
        self.memory = None
        self._runs = None
        self._cache = {}

    def bind(self, runs):
        """Per-target caches are valid for one runs object (the caller's per-target read)."""
        if runs is not self._runs:
            self._runs, self.memory, self._cache = runs, Memory(runs), {}
        return self

    def expired(self):
        return _residue_expired(self.deadline)

    def partners(self, key, found):
        """The first ``max_partners`` other candidates, in the caller's order."""
        partners, seen = [], {key}
        for other in found:
            other = bytes(other)
            if other not in seen:
                seen.add(other)
                partners.append(other)
                if len(partners) >= self.caps["max_partners"]:
                    break
        return partners

    def _cached(self, name, key, build):
        slot = (name, key)
        if slot not in self._cache:
            self._cache[slot] = build()
        return self._cache[slot]

    # -- mode A ---------------------------------------------------------------

    def mode_a(self, key):
        """A plaintext packet with *key*'s tag right after it."""
        found = next(self.mode_a_matches(key), None)
        return None if found is None else match("A", found[0], found[1], found[2], "mac")

    def mode_a_matches(self, key):
        """Every plaintext packet with *key*'s tag right after it, shortest first, as
        ``(seq, va, packet, tag)``; stops past the deadline."""
        packets = self._cached("plain", None, lambda: plaintext_packets(
            self.memory, self.caps["max_packets"]))
        keyed = seq_macs(key, self.caps["seq_max"])
        for va, packet, tag in packets:
            if self.expired():
                return
            seq = matching_seq(keyed, packet, tag)
            if seq is not None:
                yield seq, va, packet, tag

    # -- mode C ---------------------------------------------------------------

    def mode_c_as_mac(self, key, partners):
        """*key* as the MAC key of a residue decrypted with one of the AES *partners*."""
        for partner in partners:
            if len(partner) in ENC_KEY_LENGTHS:
                found = self.pair(partner, [key], "mac", partner)
                if found is not None:
                    return found
        return None

    def mode_c_as_enc(self, key, partners):
        """*key* as the AES key of a residue whose tag one of the MAC *partners* checks."""
        macs = [m for m in partners if len(m) in MAC_KEY_LENGTHS]
        return self.pair(key, macs, "enc", None) if macs else None

    def pair(self, enc_key, macs, role, partner):
        """Mode C over *enc_key*'s residues against every MAC key in *macs*: the first
        :meth:`pair_matches` match."""
        for seq, va, plaintext, _tag, how, mac_key in self.pair_matches(enc_key, macs):
            other = partner if partner is not None else mac_key
            return match("C", seq, va, plaintext, role,
                         dict(how, partner=other[:4].hex(),
                              partner_role="enc" if role == "mac" else "mac"))
        return None

    def pair_matches(self, enc_key, macs):
        """Every residue of *enc_key* whose tag a MAC key in *macs* checks (the first such
        key), as ``(seq, va, plaintext, tag, how, mac_key)``; a MAC key's HMAC states are
        built only once a residue needs them."""
        keyed = {}
        for va, plaintext, tag, how in self._residues(enc_key):
            for mac_key in macs:
                if mac_key not in keyed:
                    keyed[mac_key] = seq_macs(mac_key, self.caps["seq_max"])
                seq = matching_seq(keyed[mac_key], plaintext, tag)
                if seq is not None:
                    yield seq, va, plaintext, tag, how, mac_key
                    break

    def _residues(self, enc_key):
        return self._cached("cipher", enc_key, lambda: Lazy(self._decrypted(enc_key)))

    def _decrypted(self, enc_key):
        """``(va, plaintext, tag, how)`` near every schedule site, at most max_residues."""
        produced = 0
        for site in schedule_sites(self.aes, self.memory, enc_key):
            for item in self._site_residues(*site):
                yield item
                produced += 1
                if produced >= self.caps["max_residues"]:
                    return

    def _site_residues(self, aes_key, encoding, schedule_at):
        """Residues for one schedule site: its own run first, then the rest of memory."""
        memory, backoff_max = self.memory, self.caps["max_backoff"]
        windows = [(memory.va(position), window_keystreams(self.aes, aes_key, window,
                                                           backoff_max))
                   for position, window in counter_windows(self.aes, memory, schedule_at,
                                                           aes_key, self.caps)]
        for bounds in search_order(memory, schedule_at):
            for counter_va, streams in windows:
                for backoff, counter, first in streams:
                    if self.expired():
                        return
                    for va, plaintext, tag in ciphertext_packets(self.aes, memory, bounds,
                                                                 aes_key, counter, first):
                        yield va, plaintext, tag, {"encoding": encoding, "backoff": backoff,
                                                   "counter_va": "0x%x" % counter_va}


# --------------------------------------------------------------------------- wireguard
#
# A WireGuard data message (type 4): ``04 00 00 00 || receiver_index (LE32) || counter
# (LE64) || ChaCha20-Poly1305(key, nonce = 4 zero bytes || LE64(counter), AD empty)`` over
# the inner IP packet zero-padded to a multiple of 16 bytes, the padding capped at the MTU,
# so the encrypted length L is in ``[ip_length, align16(ip_length)]``. Poly1305's one-time
# key is the first 32 bytes of ChaCha20 block 0, the data keystream starts at block 1, and
# the tag is ``Poly1305(otk, ct || pad16(ct) || LE64(0) || LE64(L))``. Three forms stay in
# memory with the original tag right after the (padded) packet:
#
# * ``plaintext``  -- decrypted in place by the receiver (kernel ``decrypt_packet``,
#   wireguard-go ``Open(content[:0], ...)``): header || plaintext || tag; the tag is
#   recomputed by re-encrypting the plaintext. Every kernel hit measured is this form.
# * ``ciphertext`` -- as on the wire: the sender's buffer after encrypting in place
#   (kernel ``encrypt_packet``, wireguard-go ``Seal(header, ...)``), or a receive buffer
#   not decrypted in place (measured in wireguard-go for received messages): header ||
#   ciphertext || tag; block 1 decrypts the IP header (the length), the tag is checked
#   over the ciphertext.
# * ``keepalive``  -- an empty plaintext, header || tag.
#
# The form does not tell the direction. In every form the key is the one for messages TO
# receiver_index: the receiving key of the keypair whose LOCAL index it is, which is the
# sending key of the peer's keypair whose REMOTE index it is. A caller that knows the
# keypair's indices names the role; an index-unknown search cannot.
#
# An inner packet is plausible when it is IPv4 with a valid header checksum or IPv6 with a
# known next header; its padding must decrypt to zeros. A mismatch is never evidence
# against a key: the buffer may have been reused, or the packet rewritten after decryption.

WG_DATA_PREFIX = b"\x04\x00\x00\x00"  # message type 4 (transport data), 3 reserved zeros
WG_HEADER_BYTES = 16  # prefix || receiver_index (LE32) || counter (LE64)
WG_TAG_BYTES = 16
WG_PADDING = 16
WG_IP_MAX = 65535
#: Bytes a caller reads from a header to verify any message: header, the longest padded
#: IP packet (align16(65535)), tag. A shorter window proves only the packets it holds.
WG_WINDOW_BYTES = WG_HEADER_BYTES + -(-WG_IP_MAX // WG_PADDING) * WG_PADDING + WG_TAG_BYTES
WG_FORMS = ("keepalive", "plaintext", "ciphertext")
#: Caps of :func:`wireguard_search`: a header site's counter must be below ``counter_max``
#: (a keypair sends for at most 180 s, REJECT_AFTER_TIME), and at most ``max_sites``
#: sites per target are tried, in memory order.
WG_DEFAULTS = {"counter_max": 1 << 32, "max_sites": 4096}
#: IPv6 next headers an inner packet may start with: hop-by-hop, IPv4/IPv6 in IPv6, TCP,
#: UDP, routing, fragment, GRE, ESP, AH, ICMPv6, no-next-header, destination options,
#: SCTP, UDP-Lite.
WG_IPV6_NEXT_HEADERS = frozenset((0, 4, 6, 17, 41, 43, 44, 47, 50, 51, 58, 59, 60, 132, 136))
_WG_KEY_BYTES = 32
#: A ChaCha20 block (WireGuard and SSH chacha20-poly1305 alike).
_RESIDUE_CHACHA_BLOCK = 64
#: A Poly1305 tag (16 bytes) is uniform: one with more zero bytes or fewer distinct bytes
#: is not one (WireGuard and SSH chacha20-poly1305 alike).
_RESIDUE_POLY1305_TAG_BYTES = 16
_RESIDUE_POLY1305_MAX_ZERO_TAG_BYTES, _RESIDUE_POLY1305_MIN_DISTINCT_TAG_BYTES = 4, 10
#: Per-target header sites of :func:`wireguard_sites`, keyed by the bound :class:`Memory`.
_WG_SITE_CACHE = weakref.WeakKeyDictionary()


def wireguard_needle(receiver_index):
    """The 8 bytes every data message to *receiver_index* starts with."""
    return WG_DATA_PREFIX + struct.pack("<I", receiver_index)


def _wg_checksum_ok(header):
    """Whether an IPv4 header's ones-complement sum (checksum included) is 0xffff."""
    total = sum(struct.unpack(">%dH" % (len(header) // 2), header))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total == 0xFFFF


def wireguard_ip_packet(head):
    """``(ip_version, ip_length, ip_protocol)`` of a plausible IP packet start, or ``None``.

    IPv4: version 4, IHL >= 5, total length >= the header, a valid header checksum.
    IPv6: version 6, a next header in :data:`WG_IPV6_NEXT_HEADERS`, 40 + payload length.
    """
    head = bytes(head)
    if len(head) < 20:
        return None
    version = head[0] >> 4
    if version == 4:
        header_length = (head[0] & 15) * 4
        total = struct.unpack(">H", head[2:4])[0]
        if (header_length < 20 or len(head) < header_length or total < header_length
                or not _wg_checksum_ok(head[:header_length])):
            return None
        return 4, total, head[9]
    if version == 6 and len(head) >= 40 and head[6] in WG_IPV6_NEXT_HEADERS:
        return 6, 40 + struct.unpack(">H", head[4:6])[0], head[6]
    return None


def _residue_plausible_poly1305_tag(tag):
    return (len(tag) == _RESIDUE_POLY1305_TAG_BYTES
            and tag.count(0) <= _RESIDUE_POLY1305_MAX_ZERO_TAG_BYTES
            and len(set(tag)) >= _RESIDUE_POLY1305_MIN_DISTINCT_TAG_BYTES)


_wg_plausible_tag = _residue_plausible_poly1305_tag


def _wg_tag(chacha, otk, ciphertext):
    """RFC 8439 2.8 with an empty AD: Poly1305 over ct || pad16 || LE64(0) || LE64(len)."""
    length = len(ciphertext)
    return chacha.poly1305_mac(otk, ciphertext + bytes(-length % WG_PADDING)
                               + struct.pack("<QQ", 0, length))


def _wg_keystream(chacha, key, nonce, offset, length):
    """*length* bytes of the data keystream (block 1 onward) from byte *offset*."""
    first = offset // _RESIDUE_CHACHA_BLOCK
    last = (offset + length - 1) // _RESIDUE_CHACHA_BLOCK
    stream = chacha.chacha20_xor(key, 1 + first, nonce,
                                 bytes((last - first + 1) * _RESIDUE_CHACHA_BLOCK))
    skip = offset - first * _RESIDUE_CHACHA_BLOCK
    return stream[skip:skip + length]


def _wg_lengths(window, ip_length, zeros):
    """Encrypted lengths to try, longest first: ``ip_length + p`` for ``p`` zero padding
    bytes (at most *zeros*, up to align16), whose tag fits in *window* and is plausible."""
    lengths = []
    for padding in range(min(-ip_length % WG_PADDING, zeros), -1, -1):
        end = WG_HEADER_BYTES + ip_length + padding
        if end + WG_TAG_BYTES <= len(window) and _wg_plausible_tag(
                bytes(window[end:end + WG_TAG_BYTES])):
            lengths.append(ip_length + padding)
    return lengths


def _wg_zero_run(data):
    return len(data) - len(data.lstrip(b"\x00"))


def _wg_found(form, length, packet):
    version, ip_length, protocol = packet if packet is not None else (None, 0, None)
    return {"form": form, "encrypted_length": length, "ip_version": version,
            "ip_length": ip_length, "ip_protocol": protocol}


def _wg_keepalive(chacha, key, nonce, otk, window):
    tag = bytes(window[WG_HEADER_BYTES:WG_HEADER_BYTES + WG_TAG_BYTES])
    return _wg_found("keepalive", 0, None) if _wg_tag(chacha, otk, b"") == tag else None


def _wg_plaintext(chacha, key, nonce, otk, window):
    """header || plaintext || tag: re-encrypt the plaintext, recompute the tag."""
    start = WG_HEADER_BYTES
    packet = wireguard_ip_packet(window[start:start + _RESIDUE_CHACHA_BLOCK])
    if packet is None:
        return None
    ip_length = packet[1]
    padding = bytes(window[start + ip_length:start + ip_length + WG_PADDING - 1])
    lengths = _wg_lengths(window, ip_length, _wg_zero_run(padding))
    if not lengths:
        return None
    ciphertext = chacha.chacha20_xor(key, 1, nonce, bytes(window[start:start + lengths[0]]))
    for length in lengths:
        tag = bytes(window[start + length:start + length + WG_TAG_BYTES])
        if _wg_tag(chacha, otk, ciphertext[:length]) == tag:
            return _wg_found("plaintext", length, packet)
    return None


def _wg_ciphertext(chacha, key, nonce, otk, window):
    """header || ciphertext || tag: block 1 decrypts the IP header, padding decrypts to
    zeros, the tag is checked over the ciphertext."""
    start = WG_HEADER_BYTES
    first = bytes(window[start:start + _RESIDUE_CHACHA_BLOCK])
    head = xor(first, chacha.chacha20_block(key, 1, nonce)[:len(first)])
    packet = wireguard_ip_packet(head)
    if packet is None:
        return None
    ip_length = packet[1]
    padding = bytes(window[start + ip_length:start + ip_length + -ip_length % WG_PADDING])
    zeros = _wg_zero_run(xor(padding, _wg_keystream(chacha, key, nonce, ip_length,
                                                    len(padding)))) if padding else 0
    for length in _wg_lengths(window, ip_length, zeros):
        tag = bytes(window[start + length:start + length + WG_TAG_BYTES])
        if _wg_tag(chacha, otk, bytes(window[start:start + length])) == tag:
            return _wg_found("ciphertext", length, packet)
    return None


def _wg_header(window, receiver_index):
    """``(receiver_index, counter)`` of a data-message header at ``window[0:16]``."""
    if len(window) < WG_HEADER_BYTES + WG_TAG_BYTES:
        return None
    header = bytes(window[:WG_HEADER_BYTES])
    if header[:4] != WG_DATA_PREFIX:
        return None
    index, counter = struct.unpack("<IQ", header[4:])
    if receiver_index is not None and index != receiver_index:
        return None
    return index, counter


def wireguard_prove_at(chacha, key, window, receiver_index=None):
    """The data message at ``window[0:16]`` authenticated under *key*, or ``None``.

    *window* (bytes / bytearray / memoryview) starts at a header and should run
    :data:`WG_WINDOW_BYTES` (or to the end of readable memory). With *receiver_index* the
    header must carry it. Tries the forms of :data:`WG_FORMS` and returns ``{"form",
    "receiver_index", "counter", "encrypted_length", "ip_version", "ip_length",
    "ip_protocol"}`` (``ip_*`` are ``None`` / 0 for a keepalive). Never raises on garbage
    or a truncated window; ``None`` is never evidence against the key.
    """
    header = _wg_header(window, receiver_index)
    key = bytes(key)
    if header is None or len(key) != _WG_KEY_BYTES:
        return None
    index, counter = header
    nonce = bytes(4) + struct.pack("<Q", counter)
    otk = chacha.chacha20_block(key, 0, nonce)[:32]
    for attempt in (_wg_keepalive, _wg_plaintext, _wg_ciphertext):
        found = attempt(chacha, key, nonce, otk, window)
        if found is not None:
            return dict(found, receiver_index=index, counter=counter)
    return None


def _wg_site_pattern(counter_max):
    """A header whose counter's high bytes (zero below *counter_max*) are zero."""
    zero_high = max(0, 8 - -(-max(counter_max - 1, 1).bit_length() // 8))
    return re.compile(re.escape(WG_DATA_PREFIX) + b"(?=.{%d}\\x00{%d})" % (12 - zero_high,
                                                                           zero_high), re.DOTALL)


def _wg_random_index(raw):
    """A receiver index is random (``get_random_u32`` / crypto/rand): at most one zero
    byte and at least three distinct bytes."""
    return raw.count(0) <= 1 and len(set(raw)) >= 3


def wireguard_sites(memory, caps=None):
    """``[(position, end, receiver_index, counter)]``: data-message header sites in a bound
    :class:`Memory`, in memory order, at most ``max_sites``; ``end`` is the end of the
    site's run. Cached per target and caps, so many keys on one target scan it once."""
    caps = dict(WG_DEFAULTS, **(caps or {}))
    slot = (caps["counter_max"], caps["max_sites"])
    cached = _WG_SITE_CACHE.setdefault(memory, {})
    if slot not in cached:
        cached[slot] = _wg_scan_sites(memory, caps["counter_max"], caps["max_sites"])
    return cached[slot]


def _wg_scan_sites(memory, counter_max, max_sites):
    sites, blob = [], memory.blob
    for found in _wg_site_pattern(counter_max).finditer(blob):
        if len(sites) >= max_sites:
            break
        position = found.start()
        index_raw = blob[position + 4:position + 8]
        counter = struct.unpack("<Q", blob[position + 8:position + 16])[0]
        if (counter >= counter_max or not _wg_random_index(index_raw)
                or not memory.inside(position, WG_HEADER_BYTES + WG_TAG_BYTES)):
            continue
        end = memory.span(memory.run_of(position))[1]
        sites.append((position, end, struct.unpack("<I", index_raw)[0], counter))
    return sites


def wireguard_search(chacha, memory, key, receiver_indices=None, caps=None, deadline=None):
    """The first data message in a bound :class:`Memory` that *key* authenticated, with
    its ``va``, or ``None`` (also past *deadline*, a ``time.monotonic()`` value).

    The receiver index need not be known: every :func:`wireguard_sites` site is tried, or
    only those whose index is in *receiver_indices* when given.
    """
    for position, _window, found in wireguard_matches(chacha, memory, key, receiver_indices,
                                                      caps, deadline):
        return dict(found, va=memory.va(position))
    return None


def wireguard_matches(chacha, memory, key, receiver_indices=None, caps=None, deadline=None):
    """EVERY data message in a bound :class:`Memory` that *key* authenticated, in memory
    order, as ``(position, window, found)`` (*found* as :func:`wireguard_prove_at`); stops
    past *deadline*. Sites as :func:`wireguard_search`."""
    wanted = None if receiver_indices is None else frozenset(receiver_indices)
    view = memoryview(memory.blob)
    for position, end, index, _counter in wireguard_sites(memory, caps):
        if _residue_expired(deadline):
            return
        if wanted is not None and index not in wanted:
            continue
        window = view[position:min(end, position + WG_WINDOW_BYTES)]
        found = wireguard_prove_at(chacha, key, window, index)
        if found is not None:
            yield position, window, found


def wireguard_detail(found):
    """``(detail, derived)`` of a WireGuard match, e.g. ``packet-residue:W:plaintext:
    counter=3:va=0x...; receiver_index 0x...; 96-byte packet (IPv4)``.

    ``va`` is optional (:func:`wireguard_prove_at` has none; a caller may set its own)."""
    form, length = found["form"], found["encrypted_length"]
    derived = {"protocol": "wireguard", "mode": "W", "form": form, "counter": found["counter"],
               "receiver_index": "0x%08x" % found["receiver_index"],
               "encrypted_length": length, "ip_version": found["ip_version"],
               "ip_length": found["ip_length"], "ip_protocol": found["ip_protocol"]}
    where = ""
    if found.get("va") is not None:
        derived["va"] = "0x%x" % found["va"]
        where = ":va=" + derived["va"]
    kind = "IPv%d" % found["ip_version"] if found["ip_version"] else "keepalive"
    detail = "packet-residue:W:%s:counter=%d%s; receiver_index %s; %d-byte packet (%s)" % (
        form, found["counter"], where, derived["receiver_index"], length, kind)
    return detail, derived


# --------------------------------------------------------------------------- ssh chacha20-poly1305
#
# OpenSSH's ``chacha20-poly1305@openssh.com`` (PROTOCOL.chacha20poly1305), mode ``P``: one
# 64-byte key ``K_2 (bytes 0..31, payload) || K_1 (bytes 32..63, length)``, the 8-byte
# nonce is the sequence number ``n`` as a big-endian u64, ChaCha20 is the original DJB
# variant (64-bit block counter; ``chacha20_block`` with a 12-byte nonce of 4 zero bytes ||
# BE64(n) is the same function for counters < 2^32). A packet is
# ``enc_len (4) || ciphertext (L) || tag (16)``:
#
# * ``enc_len = uint32_be(L) XOR ChaCha20(K_1, n, block 0)[0:4]``,
# * ``ciphertext = (padding_length || payload || padding) XOR ChaCha20(K_2, n, block 1..)``,
# * ``tag = Poly1305(ChaCha20(K_2, n, block 0)[0:32], enc_len || ciphertext)``,
#
# with ``L % 8 == 0``. Two forms stay in memory with the tag right after the packet:
#
# * ``wire``     -- as sent / received (OpenSSH's input and output sshbufs, dropbear's write
#   buffers). The length check selects ``n``: ``L`` decrypted under ``K_1`` must be a
#   plausible length for some ``n < seq_max``; only then is a Poly1305 tag computed.
# * ``in-place`` -- decrypted in place, the tag kept (dropbear's read buffer): the PLAIN
#   length, the plaintext, the tag. It is re-encrypted for every ``n < seq_max`` (the
#   length cannot select it) and the tag recomputed; candidates are plain-length headers
#   with a plausible padding length and message number, shortest first.
#
# A miss is never evidence against a key: the buffers may have been reused or wiped.

SSHCP_KEY_BYTES = 64
SSHCP_TAG_BYTES = 16
SSHCP_FORMS = ("wire", "in-place")
#: Caps of :func:`ssh_chacha_search`: sequence numbers ``0..seq_max-1``; the packet length
#: ``L`` (excluding the 4-byte length) in ``length_min..length_max`` and a multiple of 8
#: (OpenSSH sends 8-byte packets: an empty payload with 6 bytes of padding); an in-place
#: candidate at most ``inplace_length_max`` bytes (it is re-encrypted ``seq_max`` times);
#: at most ``max_sites`` wire header sites, ``max_inplace`` in-place candidates per target
#: and ``max_hits`` hits per search.
SSHCP_DEFAULTS = {"seq_max": 1024, "length_min": 8, "length_max": 35000,
                  "inplace_length_max": 1024, "max_sites": 1 << 20, "max_inplace": 4096,
                  "max_hits": 64}
_SSHCP_LENGTH_MULTIPLE = 8
#: Per-target in-place candidates of :func:`ssh_chacha_inplace_sites`, keyed by the Memory.
_SSHCP_SITE_CACHE = weakref.WeakKeyDictionary()
#: A plain-length header: ``00 00 xx yy`` (L < 0x8900, L % 8 == 0), padding length >= 4,
#: then a known message number.
_SSHCP_PLAIN_HEADER = re.compile(
    b"(?=\\x00\\x00[\\x00-\\x88]["
    + b"".join(re.escape(bytes([b])) for b in range(0, 256, _SSHCP_LENGTH_MULTIPLE))
    + b"][\\x04-\\xff]["
    + b"".join(re.escape(bytes([t])) for t in sorted(SSH_MESSAGE_TYPES)) + b"])", re.DOTALL)


def _sshcp_nonce(seq):
    """The 12-byte RFC 8439 nonce equal to the DJB nonce BE64(seq) with counter high = 0."""
    return bytes(4) + struct.pack(">Q", seq)


def _sshcp_length_ok(length, caps):
    return (length % _SSHCP_LENGTH_MULTIPLE == 0
            and caps["length_min"] <= length <= caps["length_max"])


class SshChachaKey:
    """Per-key tables of one 64-byte key: the K_1 length key stream for every sequence
    number (and its first two bytes, the wire prefilter), Poly1305 keys and K_2 payload key
    streams computed on first use."""

    def __init__(self, chacha, key, seq_max):
        self.chacha, self.seq_max = chacha, seq_max
        self.k2, self.k1 = bytes(key[:32]), bytes(key[32:SSHCP_KEY_BYTES])
        self.length_pads = []
        self.prefixes = {}
        for seq in range(seq_max):
            pad = chacha.chacha20_block(self.k1, 0, _sshcp_nonce(seq))[:4]
            self.length_pads.append(struct.unpack(">I", pad)[0])
            self.prefixes.setdefault(struct.unpack("=H", pad[:2])[0], []).append(seq)
        self._poly, self._stream = {}, {}

    def poly_key(self, seq):
        if seq not in self._poly:
            self._poly[seq] = self.chacha.chacha20_block(self.k2, 0, _sshcp_nonce(seq))[:32]
        return self._poly[seq]

    def payload_stream(self, seq, length):
        """The first *length* bytes of K_2's key stream (block 1 onward) for *seq*."""
        stream = self._stream.get(seq, b"")
        if len(stream) < length:  # whole blocks; extend, never recompute
            more = -(-length // _RESIDUE_CHACHA_BLOCK) * _RESIDUE_CHACHA_BLOCK - len(stream)
            stream += _wg_keystream(self.chacha, self.k2, _sshcp_nonce(seq), len(stream), more)
            self._stream[seq] = stream
        return stream[:length]

    def tag(self, seq, message):
        return self.chacha.poly1305_mac(self.poly_key(seq), message)


def ssh_chacha_wire_sites(memory, tables, max_sites):
    """``[(position, [seq, ...])]``: positions whose first two bytes equal the K_1 length
    pad's for some sequence number (a length below 2^16 has zero high bytes), in memory
    order, at most *max_sites*. One dict lookup per 16-bit word at both alignments."""
    return list(_sshcp_wire_site_iter(memory, tables, max_sites))


def _sshcp_wire_site_iter(memory, tables, max_sites):
    """:func:`ssh_chacha_wire_sites`, lazily: the two alignments merged in memory order, so
    a search that stops early (a hit, the deadline) scans no further."""
    blob, prefixes = memory.blob, tables.prefixes

    def aligned(align):
        end = align + (len(blob) - align) // 2 * 2
        if end - align < 2:
            return iter(())
        words = memoryview(blob)[align:end].cast("H")
        return ((align + 2 * i, prefixes[w]) for i, w in enumerate(words) if w in prefixes)

    return islice(heapq.merge(aligned(0), aligned(1), key=lambda site: site[0]), max_sites)


def _sshcp_wire_at(memory, tables, position, seqs, caps):
    """``(seq, length)`` of a wire-form packet at *position* the key authenticated."""
    blob = memory.blob
    raw = blob[position:position + 4]
    if len(raw) < 4:  # a site in the last 3 bytes of memory
        return None
    word = struct.unpack(">I", raw)[0]
    for seq in seqs:
        length = word ^ tables.length_pads[seq]
        if not _sshcp_length_ok(length, caps):
            continue
        end = position + 4 + length
        if not memory.inside(position, 4 + length + SSHCP_TAG_BYTES):
            continue
        tag = blob[end:end + SSHCP_TAG_BYTES]
        if not _residue_plausible_poly1305_tag(tag) or ZERO_RUN in blob[position + 4:end]:
            continue
        if tables.tag(seq, blob[position:end]) == tag:
            return seq, length
    return None


def ssh_chacha_inplace_sites(memory, caps):
    """``[(position, length)]``: plain-length headers (padding length >= 4 and below the
    length, a known message number) with a plausible tag after the packet, shortest first,
    at most ``max_inplace``. Cached per target and caps (they do not depend on the key)."""
    slot = (caps["length_min"], min(caps["length_max"], caps["inplace_length_max"]),
            caps["max_inplace"])
    cached = _SSHCP_SITE_CACHE.setdefault(memory, {})
    if slot not in cached:
        cached[slot] = _sshcp_scan_inplace(memory, slot)
    return cached[slot]


def _sshcp_scan_inplace(memory, slot):
    length_min, length_max, max_inplace = slot
    blob, sites = memory.blob, []
    for found in _SSHCP_PLAIN_HEADER.finditer(blob):
        position = found.start()
        length = struct.unpack(">I", blob[position:position + 4])[0]
        if not length_min <= length <= length_max or blob[position + 4] > length - 2:
            continue
        end = position + 4 + length
        if (memory.inside(position, 4 + length + SSHCP_TAG_BYTES)
                and _residue_plausible_poly1305_tag(blob[end:end + SSHCP_TAG_BYTES])):
            sites.append((position, length))
    sites.sort(key=lambda site: (site[1], site[0]))
    return sites[:max_inplace]


def _sshcp_inplace_at(memory, tables, position, length, deadline):
    """The sequence number under which the in-place packet at *position* re-encrypts to
    its tag, or ``None``."""
    blob = memory.blob
    plaintext = blob[position + 4:position + 4 + length]
    tag = blob[position + 4 + length:position + 4 + length + SSHCP_TAG_BYTES]
    for seq in range(tables.seq_max):
        if seq % 64 == 0 and _residue_expired(deadline):
            return None
        enc_len = struct.pack(">I", length ^ tables.length_pads[seq])
        ciphertext = xor(plaintext, tables.payload_stream(seq, length))
        if tables.tag(seq, enc_len + ciphertext) == tag:
            return seq
    return None


def _sshcp_hit(memory, form, position, seq, length, padding_and_type):
    padding, msg_type = padding_and_type
    return {"form": form, "position": position, "va": memory.va(position), "seq": seq,
            "length": length, "padding": padding, "msg_type": msg_type}


def ssh_chacha_search(chacha, memory, key, caps=None, deadline=None, limit=None,
                      forms=SSHCP_FORMS):
    """Packets in a bound :class:`Memory` that the 64-byte *key* authenticated: a list of
    ``{"form", "position", "va", "seq", "length", "padding", "msg_type"}``, wire form
    first, each in memory order (in-place shortest first), at most *limit* (default
    ``max_hits``). Past *deadline* (a ``time.monotonic()`` value) the search stops; hits
    found before it are kept (each is a proof). An empty list is never evidence against
    the key; a key of another length finds nothing."""
    return _ssh_chacha_hits(chacha, memory, key, caps, deadline, limit, forms)[0]


def _ssh_chacha_hits(chacha, memory, key, caps=None, deadline=None, limit=None,
                     forms=SSHCP_FORMS):
    """``(hits, tables)``: :func:`ssh_chacha_search`'s hits and the key's
    :class:`SshChachaKey` (``None`` for a key it does not search), for a caller that
    expands the hits without rebuilding the tables."""
    caps = dict(SSHCP_DEFAULTS, **(caps or {}))
    key = bytes(key)
    limit = caps["max_hits"] if limit is None else limit
    if len(key) != SSHCP_KEY_BYTES or limit < 1:
        return [], None
    tables = SshChachaKey(chacha, key, caps["seq_max"])
    return list(islice(_sshcp_matches(memory, tables, caps, deadline, forms), limit)), tables


def _sshcp_matches(memory, tables, caps, deadline, forms):
    """Every hit, wire form first (in memory order), then in-place (shortest first)."""
    if "wire" in forms:
        for hit in _sshcp_search_wire(memory, tables, caps, deadline):
            yield hit
    if "in-place" in forms:
        for hit in _sshcp_search_inplace(memory, tables, caps, deadline):
            yield hit


def _sshcp_search_wire(memory, tables, caps, deadline):
    sites = _sshcp_wire_site_iter(memory, tables, caps["max_sites"])
    for count, (position, seqs) in enumerate(sites):
        if count % 256 == 0 and _residue_expired(deadline):
            return
        found = _sshcp_wire_at(memory, tables, position, seqs, caps)
        if found is None:
            continue
        seq, length = found
        head = memory.blob[position + 4:position + 6]
        plain = xor(head, tables.payload_stream(seq, 2))
        yield _sshcp_hit(memory, "wire", position, seq, length, (plain[0], plain[1]))


def _sshcp_search_inplace(memory, tables, caps, deadline):
    for position, length in ssh_chacha_inplace_sites(memory, caps):
        if _residue_expired(deadline):
            return
        seq = _sshcp_inplace_at(memory, tables, position, length, deadline)
        if seq is None:
            continue
        head = memory.blob[position + 4:position + 6]
        yield _sshcp_hit(memory, "in-place", position, seq, length, (head[0], head[1]))


def ssh_chacha_detail(found, count=None):
    """``(detail, derived)`` of a mode-P match, e.g. ``packet-residue:P:wire:seq=7:
    va=0x...; chacha20-poly1305 64-byte key; type 4, 128-byte packet``. *count*, when
    given, is the number of packets found (``found`` is the first)."""
    derived = {"protocol": "ssh", "mode": "P", "cipher": "chacha20-poly1305@openssh.com",
               "form": found["form"], "seq": found["seq"], "va": "0x%x" % found["va"],
               "packet_length": found["length"], "msg_type": found["msg_type"]}
    detail = "packet-residue:P:%s:seq=%d:va=%s; chacha20-poly1305 64-byte key; type %d, " \
             "%d-byte packet" % (found["form"], found["seq"], derived["va"], found["msg_type"],
                                 found["length"])
    if count is not None:
        derived["packets"] = count
        detail += "; %d packet(s)" % count
    return detail, derived

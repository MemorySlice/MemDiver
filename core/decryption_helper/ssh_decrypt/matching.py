"""Matching key material to a direction and decrypting it."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, Iterator, List, Optional, Set, Tuple

from .iv_recovery import (MAX_REWIND_BLOCKS, first_message_guesses, known_continuation, recover_ctr_iv,
                          rewound_counters)
from .keys import KeyMaterial, fits_cipher
from .openers import AesCtrOpener, ChaChaPolyOpener, OpenedPacket
from .pcap import ReassembledStream
from .wire import (CHACHA, DIRECTIONS, MAC_ALGORITHMS, MAX_PACKET_LENGTH, MSG_NAMES, MSG_NEWKEYS,
                   known_message_number, read_u32)


def structurally_sound(packet: OpenedPacket) -> bool:
    payload = packet.payload
    return 4 <= packet.padding < packet.length and bool(payload) and known_message_number(payload[0])


def packet_accepted(packet: Optional[OpenedPacket], etm: bool) -> bool:
    """A checked tag/MAC, or the structure where no MAC key was exported.

    An encrypt-then-MAC tag covers the ciphertext only, so it proves the keys but
    not the counter: such a packet must also decrypt to a sound structure.
    """
    if packet is None or packet.verified is False:
        return False
    return (packet.verified and not etm) or structurally_sound(packet)


@dataclass
class DirectionPlan:
    name: str
    stream: ReassembledStream
    start: int
    first_seq: int
    cipher: str
    mac: Optional[str]

    @property
    def etm(self) -> bool:
        return bool(self.mac) and MAC_ALGORITHMS[self.mac][2]

    @property
    def mac_length(self) -> int:
        return MAC_ALGORITHMS[self.mac][1] if self.mac else 0

    @property
    def ciphertext_start(self) -> int:
        return self.start + (4 if self.etm else 0)

    @property
    def clear_length(self) -> Optional[int]:
        """The first packet's length field, which encrypt-then-MAC sends in the clear."""
        data = self.stream.data
        return read_u32(data, self.start) if self.etm and self.start + 4 <= len(data) else None

    @property
    def max_packet_length(self) -> int:
        return len(self.stream.data) - self.start - 4 - self.mac_length

    def make_opener(self, key: bytes, iv: Optional[bytes], mac_key: Optional[bytes]):
        if self.cipher == CHACHA:
            return ChaChaPolyOpener(key)
        return AesCtrOpener(key, iv or bytes(16), self.mac or "", mac_key)


@dataclass
class KeyTrial:
    """One way to apply a key set to a direction: the IV and where it came from."""
    iv: Optional[bytes]
    iv_source: str = ""  # long form for the listing; "" for ChaCha20
    iv_short: str = ""   # short form for the summary; "" when the IV was used as exported
    rewound_blocks: int = 0


def key_trials(plan: DirectionPlan, material: KeyMaterial) -> Iterator[KeyTrial]:
    """Yield the ways to try a key set on a direction, cheapest first."""
    if plan.cipher == CHACHA:
        yield KeyTrial(None)
        return
    for iv in material.ivs:
        yield KeyTrial(iv, "exported IV")
    if material.mac_key is not None:
        for iv in material.ivs:
            yield from rewound_iv_trials(plan, material.enc_key, iv)
    yield from known_plaintext_trials(plan, material.enc_key)


def known_plaintext_trials(plan: DirectionPlan, key: bytes) -> Iterator[KeyTrial]:
    """The IV recovered from a known first message: for a bare key, or when every exported IV failed."""
    recovered = recover_iv_for(plan, key)
    if recovered is not None:
        iv, label = recovered
        yield KeyTrial(iv, "IV recovered from a known first message (%s)" % label, "known-plaintext IV")


def rewound_iv_trials(plan: DirectionPlan, key: bytes, live_iv: bytes) -> Iterator[KeyTrial]:
    """The IV field may hold the live CTR counter rather than the initial one.

    OpenSSH serializes its session state for the privilege-separated child with
    cipher_get_keyiv(), which writes the current counter back into the IV
    field. Count back block by block; only rewinds whose first block decrypts to
    a plausible packet start are tried, and the first packet's MAC decides.
    """
    first_block = plan.stream.data[plan.ciphertext_start:plan.ciphertext_start + 16]
    if len(first_block) < 16:
        return
    for blocks, iv in rewound_counters(key, live_iv, first_block, candidate_rewinds(plan), plan.etm,
                                       plan.clear_length, plan.max_packet_length):
        yield KeyTrial(iv, "exported IV is a live CTR counter, rewound %d blocks to the first packet"
                       % blocks, "rewound live counter", blocks)


def candidate_rewinds(plan: DirectionPlan) -> List[int]:
    """Block counts to rewind. With encrypt-then-MAC the lengths are in the clear, so
    the counter can only have been taken at a packet boundary."""
    if plan.etm:
        return etm_packet_boundaries(plan)
    return list(range(1, min((len(plan.stream.data) - plan.start) // 16, MAX_REWIND_BLOCKS) + 1))


def etm_packet_boundaries(plan: DirectionPlan) -> List[int]:
    """Cumulative CTR blocks after each encrypt-then-MAC packet (lengths are cleartext)."""
    data, position, blocks, boundaries = plan.stream.data, plan.start, 0, []
    while position + 4 <= len(data) and blocks < MAX_REWIND_BLOCKS:
        length = read_u32(data, position)
        if length % 16 or not 16 <= length <= MAX_PACKET_LENGTH:
            break
        blocks += length // 16
        boundaries.append(blocks)
        position += 4 + length + plan.mac_length
    return boundaries


def recover_iv_for(plan: DirectionPlan, key: bytes) -> Optional[Tuple[bytes, str]]:
    """Try each known first message of this direction against a bare AES key."""
    max_length = min(plan.max_packet_length, 8192)
    ciphertext = plan.stream.data[plan.ciphertext_start:plan.ciphertext_start + 32]
    for label, prefixes in first_message_guesses(plan.name, plan.etm, max_length):
        iv = recover_ctr_iv(key, ciphertext, encrypted_part(prefixes, plan.etm, plan.clear_length),
                            known_continuation(plan.etm))
        if iv is not None:
            return iv, label
    return None


def encrypted_part(prefixes: Iterable[bytes], etm: bool, clear_length: Optional[int]) -> Iterable[bytes]:
    """With encrypt-then-MAC the length field is sent in the clear: keep the guesses
    with the observed length and drop the field from the known plaintext."""
    if not etm:
        return prefixes
    return (prefix[4:] for prefix in prefixes if read_u32(prefix) == clear_length)


@dataclass
class KeyMatch:
    """The key set and trial that opened a direction's first packet, and that packet."""
    material: KeyMaterial
    trial: KeyTrial
    opener: object  # positioned after the first packet (AES-CTR keeps its counter)
    first_packet: OpenedPacket


def fits_direction(material: KeyMaterial, direction: str) -> bool:
    """A key set of a known direction is never tried on the other one."""
    return material.direction not in DIRECTIONS or material.direction == direction


def candidate_key_sets(plan: DirectionPlan, materials: List[KeyMaterial],
                       preferred_pids: Set[int]) -> List[KeyMaterial]:
    """Unused key sets of this cipher and direction, the connection's processes first.

    A key set belongs to one direction of one connection, so a matched one is skipped.
    """
    candidates = [material for material in materials
                  if not material.matched and fits_direction(material, plan.name)
                  and fits_cipher(material, plan.cipher)]
    candidates.sort(key=lambda material: not (material.pids & preferred_pids))
    return candidates


def find_key_material(plan: DirectionPlan, materials: List[KeyMaterial],
                      preferred_pids: Set[int]) -> Optional[KeyMatch]:
    """Return the first key set (and how it was applied) whose first packet checks."""
    data = plan.stream.data
    for material in candidate_key_sets(plan, materials, preferred_pids):
        for trial in key_trials(plan, material):
            opener = plan.make_opener(material.enc_key, trial.iv, material.mac_key)
            packet = opener.open(data, plan.start, plan.first_seq)
            if packet_accepted(packet, plan.etm):
                return KeyMatch(material, trial, opener, packet)
    return None


def trial_labels(plan: DirectionPlan, trial: KeyTrial, verified: Optional[bool]) -> Tuple[str, str]:
    """(short, long) label: how the IV was found and what checked the first packet."""
    if verified is None:
        check_short, check = "structure only", "MAC not checked (no MAC key exported)"
    elif plan.cipher == CHACHA:
        check_short, check = "Poly1305", "Poly1305 tag checked on every packet"
    else:
        check_short, check = "HMAC", "%s checked on every packet" % plan.mac
    short = ", ".join(part for part in (trial.iv_short, check_short) if part)
    return short, "; ".join(part for part in (trial.iv_source, check) if part)


@dataclass
class DecryptedPacket:
    direction: str
    seq: int
    time: float
    packet_length: int
    payload: bytes
    verified: Optional[bool]


def decrypt_direction(plan: DirectionPlan, match: KeyMatch) -> Tuple[List[DecryptedPacket], str]:
    """Decrypt packet after packet until the stream ends or a check fails.

    The first packet was already opened (and accepted) by find_key_material.
    """
    data, position, seq = plan.stream.data, plan.start, plan.first_seq
    packets: List[DecryptedPacket] = []
    packet: Optional[OpenedPacket] = match.first_packet
    while True:
        problem = rejection(packet, plan.etm, seq, len(data) - position)
        if problem:
            return packets, problem
        packets.append(DecryptedPacket(plan.name, seq, plan.stream.time_at(position),
                                       packet.length, packet.payload, packet.verified))
        position, seq = packet.end, (seq + 1) & 0xFFFFFFFF
        if packet.payload[:1] == bytes([MSG_NEWKEYS]):
            return packets, ("stopped: rekey (NEWKEYS at seq %d); the next keys are not in this export"
                             % (seq - 1))
        if position >= len(data):
            break
        packet = match.opener.open(data, position, seq)
    if plan.stream.hole:
        return packets, "stopped: hole in the TCP stream"
    return packets, "complete: end of the captured stream"


def rejection(packet: Optional[OpenedPacket], etm: bool, seq: int, remaining: int) -> str:
    """Why a packet ends the decryption ("" if it is accepted)."""
    if packet is None:
        return "stopped: %d trailing bytes are not a complete packet" % remaining
    if packet.verified is False:
        return "stopped: tag/MAC mismatch at seq %d" % seq
    if not packet_accepted(packet, etm):
        return "stopped: structure check failed at seq %d" % seq
    return ""


def counter_snapshot_note(plan: DirectionPlan, trial: KeyTrial, packets: List[DecryptedPacket]) -> str:
    """Say after which packet the exported (live) CTR counter was taken."""
    if not trial.rewound_blocks:
        return ""
    length_field = 0 if plan.etm else 4
    consumed = 0
    for packet in packets:
        consumed += (packet.packet_length + length_field) // 16
        if consumed == trial.rewound_blocks:
            return "exported IV = the CTR counter right after seq %d (%s)" % (
                packet.seq, MSG_NAMES.get(packet.payload[0], "MSG_%d" % packet.payload[0]))
    return ("exported IV is %d blocks past the initial counter, not at a captured packet boundary"
            % trial.rewound_blocks)

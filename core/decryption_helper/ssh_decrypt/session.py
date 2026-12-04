"""One SSH connection end to end."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

from .keys import KeyMaterial, load_key_material
from .matching import (DecryptedPacket, DirectionPlan, counter_snapshot_note, decrypt_direction,
                       find_key_material, trial_labels)
from .pcap import TcpConnection, collect_tcp_connections, format_endpoint
from .transport import Negotiated, SshHalf, negotiate, parse_half
from .wire import AES_CTR_KEY_LENGTHS, CHACHA, DIRECTIONS, MAC_ALGORITHMS


@dataclass
class DirectionResult:
    material: Optional[KeyMaterial] = None
    iv: Optional[bytes] = None  # AES-CTR: the initial counter that opened the first packet
    method: str = ""
    short_method: str = ""
    note: str = ""
    packets: List[DecryptedPacket] = field(default_factory=list)
    status: str = ""

    @property
    def verified_count(self) -> int:
        return sum(1 for packet in self.packets if packet.verified)


@dataclass
class SshConnection:
    index: int
    tcp: TcpConnection
    halves: Dict[str, SshHalf]
    negotiated: Optional[Negotiated] = None
    results: Dict[str, DirectionResult] = field(default_factory=dict)
    problem: str = ""

    @property
    def label(self) -> str:
        return "%s -> %s" % (format_endpoint(self.tcp.client), format_endpoint(self.tcp.server))

    @property
    def matched_pids(self) -> List[Tuple[int, str]]:
        owners = set()
        for result in self.results.values():
            if result.material is not None:
                owners.update(result.material.owners)
        return sorted(owners)


def plan_direction(connection: SshConnection, direction: str) -> Tuple[Optional[DirectionPlan], str]:
    half, negotiated = connection.halves[direction], connection.negotiated
    cipher, mac = negotiated.cipher[direction], negotiated.mac[direction]
    if half.encrypted_start is None:
        return None, "no NEWKEYS in this direction"
    if cipher != CHACHA and cipher not in AES_CTR_KEY_LENGTHS:
        return None, "cipher %s is not supported" % cipher
    if cipher != CHACHA and mac not in MAC_ALGORITHMS:
        return None, "MAC %s is not supported" % mac
    first_seq = 0 if negotiated.strict_kex else half.clear_packets
    return DirectionPlan(direction, half.stream, half.encrypted_start, first_seq, cipher, mac), ""


def decrypt_one_direction(connection: SshConnection, direction: str, materials: List[KeyMaterial],
                          preferred_pids: Set[int], decrypt: bool = True) -> DirectionResult:
    """Match a key set to one direction; with ``decrypt`` also decrypt every packet."""
    plan, problem = plan_direction(connection, direction)
    if plan is None:
        return DirectionResult(status="not decrypted: " + problem)
    match = find_key_material(plan, materials, preferred_pids)
    if match is None:
        return DirectionResult(status="not decrypted: no exported key set fits the first encrypted packet")
    match.material.matched = True
    result = DirectionResult(match.material, match.trial.iv)
    result.short_method, result.method = trial_labels(plan, match.trial, match.first_packet.verified)
    if decrypt:
        result.packets, result.status = decrypt_direction(plan, match)
        result.note = counter_snapshot_note(plan, match.trial, result.packets)
    return result


def transport_problem(halves: Dict[str, SshHalf]) -> str:
    """Why the cleartext part of a connection does not allow decryption ("" if it does)."""
    if not all(half.version for half in halves.values()):
        return "no SSH identification exchange in the capture"
    malformed = ["%s: %s" % (direction, half.problem) for direction, half in halves.items() if half.problem]
    if malformed:
        return "; ".join(malformed)
    if not all(half.kexinit for half in halves.values()):
        return "no complete KEXINIT exchange in the capture"
    return ""


def analyse_connection(index: int, tcp: TcpConnection, materials: List[KeyMaterial],
                       decrypt: bool = True) -> SshConnection:
    halves = {direction: parse_half(tcp.stream(direction)) for direction in DIRECTIONS}
    connection = SshConnection(index, tcp, halves)
    connection.problem = transport_problem(halves)
    if connection.problem:
        return connection
    connection.negotiated = negotiate(halves["c2s"].kexinit, halves["s2c"].kexinit)
    preferred: Set[int] = set()
    for direction in DIRECTIONS:
        result = decrypt_one_direction(connection, direction, materials, preferred, decrypt)
        connection.results[direction] = result
        if result.material is not None:
            preferred |= result.material.pids
    return connection


def analyse_capture(keys_json: str, pcap: str,
                    decrypt: bool = True) -> Tuple[List[KeyMaterial], List[SshConnection]]:
    """Load the key export and match it to every TCP connection of the capture.

    With ``decrypt=False`` only the first packet of each direction is opened
    (enough to tie a key set and IV to it); nothing else is decrypted.
    """
    materials = load_key_material(keys_json)
    connections = [analyse_connection(index, tcp, materials, decrypt)
                   for index, tcp in enumerate(collect_tcp_connections(pcap), start=1)]
    return materials, connections

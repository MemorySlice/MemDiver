"""QUIC half of the pcap resource: UDP associations -> TLS 1.3 sessions over QUIC.

``TlsPcapResource`` reads TLS records out of reassembled TCP streams. A TLS 1.3
handshake can equally run inside QUIC (RFC 9001) -- browsers and Cronet-based
apps put a large share of their HTTPS traffic there -- and the secrets are the
same TLS 1.3 traffic secrets, so a key recovered from memory is verified against
a QUIC connection exactly the way it is against a TCP one: derive the packet key
from the candidate, decrypt a captured packet, accept on a valid AEAD tag. This
module supplies the parse half of that; ``ResourceOracle._check_quic`` the
verify half; ``core.kdf_quic`` the shared arithmetic.

What is read from a capture
---------------------------
* **Associations.** Datagrams are grouped by UDP 4-tuple. An association counts
  as QUIC once it carries a long-header packet of a version MemDiver can name
  (the same predicate protocol detection uses); everything else on UDP (DNS,
  STUN, ...) is ignored without a trace, exactly as ``read_flows`` ignores it.
* **Who is the client.** The sender of the first Initial packet. Its
  Destination Connection ID is the one the Initial keys derive from; a Retry
  from the server restarts that with the client's next Initial.
* **Handshake facts.** The Initial packets are opened with the public Initial
  keys (``core.kdf_quic.derive_quic_initial_keys``), their CRYPTO frames are
  reassembled by offset (clients split a large ClientHello over several
  Initials and may reorder the fragments), and the ClientHello random plus the
  ServerHello random and cipher suite are read from the two streams. A
  HelloRetryRequest is skipped in favour of the real ServerHello.
* **Protected packets.** Every Handshake, 0-RTT and 1-RTT packet is kept with
  its header (first byte still protected), the protected remainder, and its
  POSITION in its direction's packet-number space -- the oracle's estimate of the
  packet number, see ``core.kdf_quic.candidate_packet_numbers``. Coalesced
  packets are split on the long-header Length field; a short-header packet's
  Destination Connection ID length is the peer's Source Connection ID length.

What is NOT read
----------------
Connection migration (a connection that changes its 4-tuple continues as an
association with no Initial and is dropped), QUIC versions other than v1 and v2
(reported as ``unsupported_quic_version``), and packets after a key update
(only the first ``max_records_per_direction`` packets per direction are ever
turned into challenges, long before any implementation updates its keys).

Every association the parser recognises as QUIC but cannot use is reported
through the resource's ``_note_skipped`` with a ``transport="quic"`` context key,
so a QUIC session that verifies nothing is never an unexplained zero.
"""

from __future__ import annotations

import logging
from typing import Any, Callable, Dict, Iterator, List, NamedTuple, Optional, Tuple

from memdiver.core.kdf_quic import (
    MIN_PROTECTED_LEN,
    PACKET_0RTT,
    PACKET_1RTT,
    PACKET_HANDSHAKE,
    PACKET_INITIAL,
    PACKET_RETRY,
    QUIC_VERSIONS,
    QuicVersionParams,
    derive_quic_initial_keys,
    open_packet,
)
from memdiver.core.kdf_tls import TLS13_CIPHER_SUITES
from memdiver.engine.resources.tls_pcap import (
    PcapParseError,
    _DpktError,
    _ip_str,
    _link_payload,
    _open_reader,
)

try:
    import dpkt
except ImportError:  # pragma: no cover - dpkt is a base dependency
    dpkt = None  # type: ignore[assignment]

logger = logging.getLogger("memdiver.engine.resources.quic_pcap")

FlowKey = Tuple[str, int, str, int]
ConnectionKey = Tuple[Tuple[str, int], ...]

#: Initial packets opened per direction to find the hellos. A ClientHello with a
#: post-quantum key share spans two or three Initials; servers send theirs in one
#: or two. Eight leaves room for retransmissions without decrypting a long tail.
_MAX_INITIALS_PER_DIRECTION = 8

#: TLS handshake message types read out of the CRYPTO streams.
_HS_CLIENT_HELLO = 1
_HS_SERVER_HELLO = 2

#: The ServerHello.random that marks a HelloRetryRequest (RFC 8446 §4.1.3).
_HRR_RANDOM = bytes.fromhex(
    "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c"
)

#: Bytes of a ClientHello needed for its random: type(1) length(3) version(2)
#: random(32). Enough even when the rest of the message never arrived.
_CLIENT_RANDOM_END = 38

#: Packet-number spaces; 0-RTT and 1-RTT share the application-data space
#: (RFC 9000 §12.3), which matters for the position estimate of 1-RTT packets.
_SPACE_OF = {
    PACKET_INITIAL: "initial",
    PACKET_HANDSHAKE: "handshake",
    PACKET_0RTT: "application",
    PACKET_1RTT: "application",
}

#: Directions, in the order challenges are emitted (matches ``_directions``).
_CLIENT, _SERVER = 0, 1

#: Skip reason for an association that speaks only QUIC versions this parser
#: has no packet protection for (drafts, grease). Joins the reasons
#: ``TlsPcapResource`` already reports.
REASON_UNSUPPORTED_QUIC_VERSION = "unsupported_quic_version"


class QuicPacket(NamedTuple):
    """One protected packet, as the oracle needs it."""

    kind: str          #: PACKET_HANDSHAKE / PACKET_0RTT / PACKET_1RTT
    header: bytes      #: up to the packet number; first byte still protected
    protected: bytes   #: packet number + payload + AEAD tag, still protected
    expected_pn: int   #: position in this direction's packet-number space


class QuicSession:
    """One TLS 1.3 session recovered from a QUIC connection.

    Carries the same identity attributes ``_TlsSession`` does
    (``client_random``, ``server_random``, ``cipher_code``, ``version`` -- always
    ``"13"``, QUIC has no other TLS version) so the resource's session filter and
    summaries treat both alike; ``client_packets`` / ``server_packets`` take the
    place of the record lists.
    """

    __slots__ = (
        "client_random",
        "server_random",
        "cipher_code",
        "version",
        "quic_version",
        "client_packets",
        "server_packets",
        "client_key",
    )

    transport = "quic"

    def __init__(
        self,
        client_random: bytes,
        server_random: bytes,
        cipher_code: int,
        quic_version: QuicVersionParams,
        client_packets: List[QuicPacket],
        server_packets: List[QuicPacket],
        client_key: FlowKey,
    ) -> None:
        self.client_random = client_random
        self.server_random = server_random
        self.cipher_code = cipher_code
        self.version = "13"
        self.quic_version = quic_version
        self.client_packets = client_packets
        self.server_packets = server_packets
        self.client_key = client_key


NoteSkipped = Callable[..., None]


# --------------------------------------------------------------------------- #
# capture -> UDP associations
# --------------------------------------------------------------------------- #


def read_udp_associations(
    pcap_path: Any,
) -> Dict[ConnectionKey, List[Tuple[FlowKey, bytes]]]:
    """Group a capture's UDP datagrams by association, in capture order.

    The UDP sibling of :func:`~memdiver.engine.resources.tls_pcap.read_flows`,
    with the same link-layer handling (it reuses ``_link_payload``) and the same
    error funnel: every read failure becomes :class:`PcapParseError`. Each
    association keeps ``(directional flow key, payload)`` pairs in arrival order,
    because which side spoke first (the first Initial) is what identifies the
    client.
    """
    associations: Dict[ConnectionKey, List[Tuple[FlowKey, bytes]]] = {}
    try:
        with open(pcap_path, "rb") as handle:
            reader = _open_reader(handle)
            datalink = reader.datalink()
            for _ts, buf in reader:
                entry = _extract_udp(datalink, buf)
                if entry is None:
                    continue
                flow_key, payload = entry
                associations.setdefault(_connection_key(flow_key), []).append(
                    (flow_key, payload)
                )
    except FileNotFoundError as exc:
        raise PcapParseError(f"capture not found: {pcap_path!r}") from exc
    except (OSError, ValueError, *_DpktError) as exc:
        raise PcapParseError(f"could not read capture {pcap_path!r}: {exc}") from exc
    return associations


def _extract_udp(datalink: int, buf: bytes) -> Optional[Tuple[FlowKey, bytes]]:
    """Peel link/IP/UDP, returning ``(flow_key, payload)`` or None."""
    try:
        ip = _link_payload(datalink, buf)
        if ip is None:
            return None
        udp = ip.data
        if not isinstance(udp, dpkt.udp.UDP):
            return None
        payload = bytes(udp.data)
        if not payload:
            return None
        return (_ip_str(ip.src), udp.sport, _ip_str(ip.dst), udp.dport), payload
    except (dpkt.dpkt.UnpackError, AttributeError, KeyError):
        return None


def _connection_key(flow_key: FlowKey) -> ConnectionKey:
    """Both directions of an association hash the same (sorted endpoints)."""
    src_ip, src_port, dst_ip, dst_port = flow_key
    return tuple(sorted(((src_ip, src_port), (dst_ip, dst_port))))


def _nameable_quic_version(raw: bytes) -> Optional[int]:
    """The version of a QUIC long header MemDiver can name, else None.

    Delegates to protocol detection so the parser and the detector agree on
    what QUIC looks like (imported lazily: ``protocol_detect`` imports
    ``tls_pcap`` at module level).
    """
    from memdiver.engine.resources.protocol_detect import _quic_long_header_version

    return _quic_long_header_version(raw)


# --------------------------------------------------------------------------- #
# association -> session
# --------------------------------------------------------------------------- #


class _PendingPacket(NamedTuple):
    direction: int
    kind: str
    packet: bytes
    pn_offset: Optional[int]   #: None for short headers until the CID length is known
    expected_pn: int


class _AssociationWalk:
    """Mutable per-association state while its datagrams are walked in order."""

    def __init__(self) -> None:
        self.version: Optional[QuicVersionParams] = None
        self.client: Optional[FlowKey] = None
        self.odcid: Optional[bytes] = None
        self.scid: List[Optional[bytes]] = [None, None]
        self.crypto: List[Dict[int, bytes]] = [{}, {}]
        self.initials_opened = [0, 0]
        self.positions: Dict[Tuple[int, str], int] = {}
        self.pending: List[_PendingPacket] = []
        self.initial_keys: Dict[bytes, tuple] = {}
        self.unsupported_versions: set = set()

    def next_position(self, direction: int, kind: str) -> int:
        """The packet's position in its direction's packet-number space."""
        key = (direction, _SPACE_OF[kind])
        position = self.positions.get(key, 0)
        self.positions[key] = position + 1
        return position

    def keys_for(self, dcid: bytes) -> tuple:
        cached = self.initial_keys.get(dcid)
        if cached is None:
            cached = derive_quic_initial_keys(dcid, self.version)
            self.initial_keys[dcid] = cached
        return cached


def parse_quic_sessions(
    associations: Dict[ConnectionKey, List[Tuple[FlowKey, bytes]]],
    note_skipped: NoteSkipped,
) -> Tuple[List[QuicSession], int]:
    """Build one :class:`QuicSession` per usable QUIC association.

    Returns ``(sessions, flow_count)`` where ``flow_count`` is the number of
    directional UDP flows in associations recognised as QUIC -- the count the
    resource adds to its TCP ``flow_count``. Associations that are QUIC but
    unusable are reported through *note_skipped* (the resource's
    ``_note_skipped``) and dropped.
    """
    sessions: List[QuicSession] = []
    flow_count = 0
    for datagrams in associations.values():
        if not any(_nameable_quic_version(payload) is not None for _k, payload in datagrams):
            continue
        flow_count += len({flow_key for flow_key, _payload in datagrams})
        session = _build_session(datagrams, note_skipped)
        if session is not None:
            sessions.append(session)
    return sessions, flow_count


def _build_session(
    datagrams: List[Tuple[FlowKey, bytes]],
    note_skipped: NoteSkipped,
) -> Optional[QuicSession]:
    walk = _AssociationWalk()
    for flow_key, payload in datagrams:
        _walk_datagram(walk, flow_key, payload)

    report_key = walk.client or datagrams[0][0]
    if walk.version is None:
        versions = sorted(walk.unsupported_versions)
        note_skipped(
            REASON_UNSUPPORTED_QUIC_VERSION,
            report_key,
            transport="quic",
            quic_versions=[f"0x{v:08x}" for v in versions],
        )
        return None
    if walk.client is None:
        note_skipped("no_client_hello", report_key, transport="quic")
        return None

    client_random = _client_hello_random(_joined(walk.crypto[_CLIENT]))
    if client_random is None:
        note_skipped("no_client_hello", report_key, transport="quic")
        return None
    hello = _server_hello(_joined(walk.crypto[_SERVER]))
    if hello is None:
        note_skipped("no_server_hello", report_key, transport="quic")
        return None
    server_random, cipher_code = hello
    if cipher_code not in TLS13_CIPHER_SUITES:
        logger.info(
            "unsupported QUIC cipher suite 0x%04x — skipping session", cipher_code
        )
        note_skipped(
            "unsupported_cipher_suite", report_key,
            transport="quic", cipher_suite=cipher_code,
        )
        return None

    packets: Tuple[List[QuicPacket], List[QuicPacket]] = ([], [])
    for pending in walk.pending:
        packet = _resolve(walk, pending)
        if packet is not None:
            packets[pending.direction].append(packet)
    return QuicSession(
        client_random=client_random,
        server_random=server_random,
        cipher_code=cipher_code,
        quic_version=walk.version,
        client_packets=packets[_CLIENT],
        server_packets=packets[_SERVER],
        client_key=walk.client,
    )


def _walk_datagram(walk: _AssociationWalk, flow_key: FlowKey, data: bytes) -> None:
    """Split one datagram into its (coalesced) packets and file each one."""
    offset = 0
    try:
        while offset < len(data):
            first = data[offset]
            if not first & 0x80:
                _file_short(walk, flow_key, data[offset:])
                return  # a short-header packet runs to the end of the datagram
            consumed = _file_long(walk, flow_key, data, offset)
            if consumed is None:
                return
            offset = consumed
    except IndexError:
        return  # truncated datagram: keep what was already filed


def _direction(walk: _AssociationWalk, flow_key: FlowKey) -> Optional[int]:
    if walk.client is None:
        return None
    return _CLIENT if flow_key == walk.client else _SERVER


def _file_short(walk: _AssociationWalk, flow_key: FlowKey, packet: bytes) -> None:
    direction = _direction(walk, flow_key)
    if direction is None or walk.version is None:
        return  # no handshake seen yet: nothing to anchor a 1-RTT packet to
    walk.pending.append(
        _PendingPacket(
            direction, PACKET_1RTT, packet, None,
            walk.next_position(direction, PACKET_1RTT),
        )
    )


def _file_long(
    walk: _AssociationWalk, flow_key: FlowKey, data: bytes, start: int
) -> Optional[int]:
    """File one long-header packet; return the offset after it, or None to stop."""
    version_wire = int.from_bytes(data[start + 1 : start + 5], "big")
    params = QUIC_VERSIONS.get(version_wire)
    if params is None:
        if version_wire and _nameable_quic_version(data[start:]) is not None:
            walk.unsupported_versions.add(version_wire)
        return None  # version negotiation / unknown version: no length to skip by
    if walk.version is None:
        walk.version = params
    elif params is not walk.version:
        return None  # a compatible-version switch mid-capture; keep the first

    kind = params.long_types[(data[start] >> 4) & 0x03]
    pos = start + 5
    dcid_len = data[pos]
    dcid = data[pos + 1 : pos + 1 + dcid_len]
    pos += 1 + dcid_len
    scid_len = data[pos]
    scid = data[pos + 1 : pos + 1 + scid_len]
    pos += 1 + scid_len

    if kind == PACKET_RETRY:
        if walk.client is not None and flow_key != walk.client:
            # New Initial keys from the client's next Initial (its DCID is the
            # Retry's SCID); CRYPTO data from before the Retry is void.
            walk.odcid = None
            walk.crypto = [{}, {}]
            walk.initials_opened = [0, 0]
        return None  # a Retry runs to the end of the datagram

    if kind == PACKET_INITIAL:
        if walk.client is None:
            walk.client = flow_key
        token_len, pos = _varint(data, pos)
        pos += token_len
    direction = _direction(walk, flow_key)
    if direction is None:
        return None  # Handshake/0-RTT before any Initial: no client known yet

    length, pos = _varint(data, pos)
    end = pos + length
    if end > len(data):
        return None
    packet = data[start:end]
    pn_offset = pos - start
    if walk.scid[direction] is None:
        walk.scid[direction] = scid
    position = walk.next_position(direction, kind)

    if kind == PACKET_INITIAL:
        if direction == _CLIENT and walk.odcid is None:
            walk.odcid = dcid
        _open_initial(walk, direction, packet, pn_offset, position)
    else:
        walk.pending.append(_PendingPacket(direction, kind, packet, pn_offset, position))
    return end


def _open_initial(
    walk: _AssociationWalk, direction: int, packet: bytes, pn_offset: int, position: int
) -> None:
    """Open one Initial with the public keys and collect its CRYPTO fragments."""
    if walk.odcid is None or walk.initials_opened[direction] >= _MAX_INITIALS_PER_DIRECTION:
        return
    walk.initials_opened[direction] += 1
    keys = walk.keys_for(walk.odcid)[direction]
    plaintext = open_packet(keys, packet[:pn_offset], packet[pn_offset:], position)
    if plaintext is None:
        return
    for frag_offset, fragment in _crypto_frames(plaintext):
        walk.crypto[direction].setdefault(frag_offset, fragment)


def _resolve(walk: _AssociationWalk, pending: _PendingPacket) -> Optional[QuicPacket]:
    """Turn a filed packet into a :class:`QuicPacket`, or None if unusable."""
    pn_offset = pending.pn_offset
    if pn_offset is None:
        # A short header's DCID is the PEER's SCID from its long headers.
        peer_cid = walk.scid[_SERVER if pending.direction == _CLIENT else _CLIENT]
        if peer_cid is None:
            return None
        if pending.packet[1 : 1 + len(peer_cid)] != peer_cid:
            return None  # another connection ID (or trailing junk): not anchored
        pn_offset = 1 + len(peer_cid)
    protected = pending.packet[pn_offset:]
    if len(protected) < MIN_PROTECTED_LEN:
        return None  # too short to sample for header protection
    return QuicPacket(
        kind=pending.kind,
        header=pending.packet[:pn_offset],
        protected=protected,
        expected_pn=pending.expected_pn,
    )


# --------------------------------------------------------------------------- #
# frames and handshake messages
# --------------------------------------------------------------------------- #


def _varint(data: bytes, pos: int) -> Tuple[int, int]:
    """Decode a QUIC variable-length integer (RFC 9000 §16) at *pos*."""
    first = data[pos]
    length = 1 << (first >> 6)
    value = first & 0x3F
    for i in range(1, length):
        value = (value << 8) | data[pos + i]
    return value, pos + length


def _crypto_frames(plaintext: bytes) -> Iterator[Tuple[int, bytes]]:
    """Yield ``(offset, data)`` of every CRYPTO frame in an Initial payload.

    Initial packets may carry only PADDING, PING, ACK, CRYPTO and
    CONNECTION_CLOSE (RFC 9000 §12.4); the walk stops at anything else, keeping
    the fragments already read.
    """
    pos = 0
    try:
        while pos < len(plaintext):
            frame_type = plaintext[pos]
            if frame_type in (0x00, 0x01):           # PADDING, PING
                pos += 1
            elif frame_type in (0x02, 0x03):         # ACK, ACK_ECN
                _largest, pos = _varint(plaintext, pos + 1)
                _delay, pos = _varint(plaintext, pos)
                ranges, pos = _varint(plaintext, pos)
                _first, pos = _varint(plaintext, pos)
                for _ in range(2 * ranges):
                    _value, pos = _varint(plaintext, pos)
                if frame_type == 0x03:
                    for _ in range(3):
                        _value, pos = _varint(plaintext, pos)
            elif frame_type == 0x06:                 # CRYPTO
                frag_offset, pos = _varint(plaintext, pos + 1)
                length, pos = _varint(plaintext, pos)
                yield frag_offset, plaintext[pos : pos + length]
                pos += length
            else:                                    # CONNECTION_CLOSE or invalid
                return
    except IndexError:
        return


def _joined(fragments: Dict[int, bytes]) -> bytes:
    """The contiguous CRYPTO stream from offset 0 (stops at the first gap)."""
    out = bytearray()
    for frag_offset in sorted(fragments):
        if frag_offset > len(out):
            break
        out += fragments[frag_offset][len(out) - frag_offset :]
    return bytes(out)


def _handshake_messages(stream: bytes) -> Iterator[Tuple[int, bytes]]:
    """Yield ``(msg_type, body)`` for each complete handshake message."""
    pos = 0
    while pos + 4 <= len(stream):
        length = int.from_bytes(stream[pos + 1 : pos + 4], "big")
        if pos + 4 + length > len(stream):
            return
        yield stream[pos], stream[pos + 4 : pos + 4 + length]
        pos += 4 + length


def _client_hello_random(stream: bytes) -> Optional[bytes]:
    """ClientHello.random from the client's CRYPTO stream, or None.

    Needs only the first 38 bytes, so a ClientHello whose tail never reached
    the capture (or was never reassembled) still identifies its session.
    """
    if len(stream) < _CLIENT_RANDOM_END or stream[0] != _HS_CLIENT_HELLO:
        return None
    return stream[6:_CLIENT_RANDOM_END]


def _server_hello(stream: bytes) -> Optional[Tuple[bytes, int]]:
    """``(server_random, cipher_suite)`` of the real ServerHello, or None.

    A HelloRetryRequest is a ServerHello carrying a fixed random; it is
    skipped, and the ServerHello that follows the client's second ClientHello
    is the one that keys the session.
    """
    for msg_type, body in _handshake_messages(stream):
        if msg_type != _HS_SERVER_HELLO or len(body) < 35:
            continue
        random = body[2:34]
        if random == _HRR_RANDOM:
            continue
        sid_len = body[34]
        suite_at = 35 + sid_len
        if len(body) < suite_at + 2:
            return None
        return random, int.from_bytes(body[suite_at : suite_at + 2], "big")
    return None

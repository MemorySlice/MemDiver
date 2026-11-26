"""``memdiver.wireguard_go --dump-packets/--dump-pcap``: the packets and times to export.

Pure functions over one process's :class:`wireguard_go_engine.Memory` and its
:class:`wireguard_go_engine.Analysis` (no Volatility):

* :func:`packet_records` -- every WireGuard data message whose tag VERIFIES under a transport
  key that O_pkt proved (``direction_proven``), one ``residue_proof`` packet record per
  verifying copy (the engine's evidence keeps only the lowest VA; the export keeps them all),
  with ``va``, ``layer``, ``pid``, ``process``, ``session``, ``direction`` and ``key_label``.
* :func:`keypair_created` -- ``Keypair.created`` (Go ``time.Time`` at keypair + 1080: ``wall``
  uint64, ``ext`` int64): with ``hasMonotonic`` (bit 63) the wall clock is seconds since 1885
  in bits 30..62 plus nanoseconds in bits 0..29 and ``ext`` the monotonic reading (ns since
  process start); without it ``ext`` is seconds since year 1. Fed to the export as the key's
  birth (the synthetic-timestamp basis).
* :func:`last_handshake` -- ``Peer.lastHandshakeNano`` (Unix ns, CLOCK_REALTIME) at
  ``Peer + 424`` (``Peer = remoteStatic - 224``), the wireguard-go 0.0.2019+ 64-bit layout.

Module-level imports: standard library and siblings only.
"""
import struct
import time

from ..linux import packet_records as residue_records
from ..linux.secrets import chacha, packet_export, residue_proof
from . import wireguard_go_engine as engine

#: Per-process budget of the index-free site scan (as ``ssh_packets.EXPORT_BUDGET_S``).
EXPORT_BUDGET_S = 120.0
KEYPAIR_CREATED = 1080
PEER_LAST_HANDSHAKE_NANO = 424
_HAS_MONOTONIC = 1 << 63
_NSEC_MASK = (1 << 30) - 1
_WALL_SEC_SHIFT = 30
_WALL_SEC_MASK = (1 << 33) - 1
# Go: wallToInternal - unixToInternal (seconds from 1885-01-01 to 1970-01-01, negated) and
# the Unix offset of year 1 (absolute seconds of ext when hasMonotonic is clear).
def _days(year):
    return year * 365 + year // 4 - year // 100 + year // 400


_WALL_TO_UNIX = -((_days(1969) - _days(1884)) * 86400)
_ABSOLUTE_TO_UNIX = -_days(1969) * 86400
_PLAUSIBLE_UNIX = (946684800, 4102444800)   # 2000 .. 2100


def go_time(wall, ext):
    """Decode Go time fields as Unix seconds, nanoseconds, and optional monotonic time.

    Return ``None`` if the seconds are outside the accepted years or the
    nanosecond field is invalid.
    """
    nsec = wall & _NSEC_MASK
    if wall & _HAS_MONOTONIC:
        seconds = ((wall >> _WALL_SEC_SHIFT) & _WALL_SEC_MASK) + _WALL_TO_UNIX
        mono = ext
    else:
        seconds, mono = ext + _ABSOLUTE_TO_UNIX, None
    if not _PLAUSIBLE_UNIX[0] <= seconds < _PLAUSIBLE_UNIX[1] or nsec >= 1000000000:
        return None
    return seconds + nsec / 1e9, nsec, mono


def keypair_created(memory, keypair):
    """The ``key_birth`` block of ``Keypair.created``, or ``None`` when unreadable."""
    address = keypair.address + KEYPAIR_CREATED
    raw = memory.read(address, 16)
    if raw is None:
        return None
    wall, ext = struct.unpack("<Qq", raw)
    decoded = go_time(wall, ext)
    if decoded is None:
        return None
    epoch, nsec, mono = decoded
    clock = "realtime (Go time.Time wall%s)" % ("+mono" if mono is not None else "")
    source = "Keypair.created@%#x" % address
    if mono is not None:
        source += " (monotonic ext %d ns since process start)" % mono
    return {"value": "%d.%09d" % (int(epoch), nsec), "unit": "s", "clock": clock,
            "source": source, "wall_epoch": epoch,
            "conversion": "Go time.Time wall: seconds since 1885 (bits 30..62) + ns (bits 0..29)"
                          if mono is not None else "Go time.Time ext: seconds since year 1"}


def last_handshake(memory, handshake):
    """``Peer.lastHandshakeNano`` of a handshake's ``Peer`` as a time dict, or ``None``."""
    address = handshake.address + engine.LAYOUT.peer_from_remote_static + PEER_LAST_HANDSHAKE_NANO
    value = memory.qword(address)
    if not value or not _PLAUSIBLE_UNIX[0] * 10 ** 9 <= value < _PLAUSIBLE_UNIX[1] * 10 ** 9:
        return None
    return {"field": "Peer.lastHandshakeNano@%#x" % address, "clock": "realtime (Unix ns)",
            "value": value, "wall_utc": packet_export.utc(value / 1e9)}


def _session(pid, handshake):
    """``pid 4242 peer@0x...``: the session name of a peer's packets and times."""
    return "pid %s peer@%#x" % (pid, handshake.address)


def _sites(memory, index, cache):
    if index not in cache:
        cache[index] = memory.find_all(residue_proof.wireguard_needle(index),
                                       limit=engine.MAX_PACKET_SITES)
    return cache[index]


def _key_records(memory, key, index, sites, scan, deadline):
    """Every verifying copy of a data message to *index* sealed with *key*: the needle hits
    O_pkt already found (*sites*, ``Analysis.packet_sites``); an unknown index (zero) uses the
    engine's index-free site scan over the joined process (``scan.bound()``, joined at most
    once per process)."""
    if not index:
        return residue_records.wireguard_records(chacha, scan.bound(), key, deadline)
    found = []
    for va in _sites(memory, index, sites):
        record = residue_records.wireguard_packet_record(
            chacha, key, engine.packet_window(memory, va), index, va)
        if record is not None:
            found.append(record)
    return found


def packet_records(memory, analysis, pid=None, process=None, layer=None):
    """Packet records of every proven transport key of *analysis* (see the module doc)."""
    scan = engine._SiteScan(memory)
    deadline, records = time.monotonic() + EXPORT_BUDGET_S, []
    for handshake in engine.dedup(analysis.handshakes):
        session = _session(pid, handshake)
        for keypair in handshake.keypairs:
            birth = keypair_created(memory, keypair)
            for direction in keypair.present():
                if not engine.direction_proven(keypair, direction):
                    continue
                labels = {"pid": pid, "process": process, "layer": layer, "direction": direction,
                          "session": session, "implementation": "wireguard-go",
                          "key_label": "memdiver.wireguard_go %s %s %s" % (
                              session, keypair.slot, direction),
                          "key_birth": birth}
                for record in _key_records(memory, keypair.key(direction),
                                           keypair.index(direction), analysis.packet_sites,
                                           scan, deadline):
                    record.update(labels)
                    records.append(record)
    return records


def handshake_times(memory, analysis, pid=None):
    """``[{"session", "field", "clock", "value", "wall_utc"}]``: lastHandshakeNano per peer."""
    times = []
    for handshake in engine.dedup(analysis.handshakes):
        found = last_handshake(memory, handshake)
        if found is not None:
            found["session"] = _session(pid, handshake)
            times.append(found)
    return times

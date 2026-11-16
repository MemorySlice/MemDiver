"""Export tag-verified in-memory packets: raw files + a JSON index, and an opt-in pcapng.

Input: packet records from ``vol3plugins/linux/packet_records.py`` (``residue_records_a`` /
``residue_records_c`` / ``ssh_chacha_records`` / ``wireguard_records`` /
``wireguard_packet_record``), each a packet whose authentication tag the key VERIFIED. The
caller sets ``key_label``, ``direction``, ``pid``, ``process``, ``session``,
``implementation`` and ``key_birth`` on each record; *meta* holds only run-wide facts
(``capture``, ``tool``, ``time_reference``, ``session_start``, a default ``implementation``).
Nothing here reads a pcap or any traffic file: every byte comes from memory, and everything
that memory does not hold is invented and labelled so.

* :func:`write_raw_and_index` -- the default export: ``<n>.bin`` (the plaintext packet),
  ``<n>.wire.bin`` (its wire form, when known) and ``packets.json`` (:data:`INDEX_FORMAT`).
* :func:`write_pcapng` -- the optional pcapng (:data:`PCAPNG_FRAMING` says what is real).
* :func:`export_entries` -- the deduplicated, ordered packet entries both write.

Time. Memory keeps no per-packet time (a key's birth, a rekey, a last handshake at most), so
every packet time is SYNTHETIC: the packet's key-birth wall time when known, else the session
start, else the epoch (0), plus its order among packets sharing that base times 1 us; each
packet says ``timestamp_source: synthetic`` and which base it used. Real per-key / session
times go into the index with their clock and source, as the caller measured them.

Identity. Records with the same protocol, tag and sequence number are ONE packet (kernel
WireGuard keeps both peers in one image: one buffer verifies under the sender's send key and
the receiver's receive key; a packet may also sit in two buffers): the first record with a
known wire form (else the first record) is the packet, the other locations its ``copies``,
every key label is kept in ``keys``.

Safety. Existing files are never overwritten: a target holding export files is refused
(``{"status": "refused", "reason": ...}``), files are opened exclusive-create, and a write
error is reported the same way instead of raised. A record never carries key bytes (keys are
named by ``sha256(key)[:8]``) and only whitelisted record fields reach a file.

Self-contained like its siblings: standard library only, Python 3.8, no sibling import;
private names carry the ``_pe_`` prefix.
"""
import base64
import datetime
import json
import os
import re
import struct

INDEX_NAME = "packets.json"
INDEX_FORMAT = "memdiver-packet-export"
INDEX_VERSION = 1
NOTE = ("Packets recovered from memory and verified by their authentication tag under the "
        "named key. No pcap or traffic file was read. Every packet timestamp is synthetic "
        "(memory keeps no per-packet time); any pcapng framing (IP/TCP/UDP headers, TCP "
        "sequence numbers, addresses, ports) is synthetic.")
SHB_COMMENT = ("reconstructed from memory; synthetic headers and timestamps; no pcap or "
               "traffic file was read; packets verified by their authentication tag")
#: What the pcapng holds per protocol (also written into the index of a pcapng export).
PCAPNG_FRAMING = {
    "ssh": "interface ssh-synthetic-tcp: one synthetic IPv4/TCP stream per session and "
           "direction (192.0.2.0/24 addresses, port 22, invented seq/ack, PSH|ACK). The TCP "
           "payload is the DECRYPTED SSH binary packet (uint32 length || padding_length || "
           "payload || padding) without its MAC, i.e. the wire format of cipher/MAC 'none'. "
           "Each connection starts with one synthetic identification string per direction "
           "(SSH-2.0-MemDiver_synthetic, NOT from memory, labelled) so that Wireshark's SSH "
           "dissector parses the packets and shows their message codes (without them it "
           "shows every packet as 'Encrypted packet'). Ciphertext and tag stay in the raw "
           "export (<n>.wire.bin).",
    "wireguard": "interface wireguard-inner: the decrypted inner IP packet exactly as in "
                 "memory (only the timestamp is synthetic); interface "
                 "wireguard-synthetic-udp: the transport-data message as on the wire (header "
                 "|| ciphertext || tag) inside a synthetic IPv4/UDP datagram, port 51820.",
}
_PE_EXPORT_FILE = re.compile(r"^\d+(\.wire)?\.bin$")
_PE_LINKTYPE_RAW = 101  # LINKTYPE_RAW: the packet starts with an IPv4/IPv6 header
_PE_KEY_TIME_FIELDS = ("value", "unit", "clock", "source", "wall_utc", "conversion")
_PE_COMMON_FIELDS = ("protocol", "mode", "form", "plaintext_status")
_PE_SSH_FIELDS = ("packet_length", "padding_length", "payload_length", "msg_type", "key_role")
_PE_WG_FIELDS = ("receiver_index", "encrypted_length", "padding_length", "ip_version",
                 "ip_length", "ip_protocol")


# --------------------------------------------------------------------------- entries


def _pe_hex(value):
    return None if value is None else "0x%x" % value


def _pe_identity(record):
    return record["protocol"], bytes(record["tag"]), record["seq"]


def _pe_location(record):
    return {"va": _pe_hex(record.get("va")), "phys": _pe_hex(record.get("phys")),
            "layer": record.get("layer")}


def _pe_key_label(record):
    return {"fingerprint": record["key_fingerprint"], "label": record.get("key_label"),
            "direction": record.get("direction"), "proof_mode": record["mode"]}


def _pe_rank(record):
    """Primary choice within a packet's records: one whose wire form is known first."""
    return record.get("wire") is None


def _pe_group(records):
    """``[[record, ...]]``: records grouped by packet identity, first-seen order; within a
    group the records with a known wire form come first (stable), so the primary has one."""
    groups, order = {}, []
    for record in records:
        identity = _pe_identity(record)
        if identity not in groups:
            groups[identity] = []
            order.append(identity)
        groups[identity].append(record)
    return [sorted(groups[identity], key=_pe_rank) for identity in order]


def utc(epoch):
    """ISO-8601 UTC (microseconds, ``Z``) of a Unix time in seconds, or ``None``."""
    if epoch is None:
        return None
    moment = datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc)
    return moment.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _pe_epoch(time_info):
    """Seconds since the epoch of a time block's ``wall_epoch``, or ``None``."""
    if not time_info or time_info.get("wall_epoch") is None:
        return None
    return float(time_info["wall_epoch"])


def _pe_key_birth(record):
    """The record's key-birth block (:data:`_PE_KEY_TIME_FIELDS`) or ``None``."""
    birth = record.get("key_birth")
    if not birth:
        return None
    block = {field: birth.get(field) for field in _PE_KEY_TIME_FIELDS}
    if block["wall_utc"] is None:
        block["wall_utc"] = utc(_pe_epoch(birth))
    return block


def _pe_base(record, meta):
    """``(base_seconds, basis)`` of a packet's synthetic time."""
    for basis, block in (("key_birth", record.get("key_birth")),
                         ("session_start", meta.get("session_start"))):
        epoch = _pe_epoch(block)
        if epoch is not None:
            return epoch, basis
    return 0.0, "epoch-0"


def _pe_fields(record):
    names = _PE_SSH_FIELDS if record["protocol"] == "ssh" else _PE_WG_FIELDS
    return {name: record.get(name) for name in names}


def _pe_lengths(record):
    wire = record.get("wire")
    lengths = {"plaintext": len(record["plaintext"]), "wire": None if wire is None else len(wire)}
    if record["protocol"] == "ssh":
        lengths.update(packet=record.get("packet_length"), padding=record.get("padding_length"),
                       payload=record.get("payload_length"))
    else:
        lengths.update(encrypted=record.get("encrypted_length"), ip=record.get("ip_length"),
                       padding=record.get("padding_length"))
    return lengths


def _pe_entry(group, meta):
    primary = group[0]
    entry = {name: primary.get(name) for name in _PE_COMMON_FIELDS}
    entry.update(_pe_fields(primary))
    if entry.get("receiver_index") is not None:
        entry["receiver_index"] = "0x%08x" % entry["receiver_index"]
    entry["implementation"] = primary.get("implementation", meta.get("implementation"))
    for name in ("pid", "process", "session"):
        entry[name] = primary.get(name)
    entry["capture"] = meta.get("capture")
    entry["seq" if primary["protocol"] == "ssh" else "counter"] = primary["seq"]
    keys = []
    for record in group:
        label = _pe_key_label(record)
        if label not in keys:
            keys.append(label)
    entry["key"], entry["keys"] = keys[0], keys
    if primary.get("enc_key_fingerprint"):
        entry["enc_key_fingerprint"] = primary["enc_key_fingerprint"]
    entry["location"] = _pe_location(primary)
    entry["copies"] = _pe_copies(group)
    entry["lengths"] = _pe_lengths(primary)
    entry["tag"] = {"offset": primary.get("tag_offset"), "hex": bytes(primary["tag"]).hex()}
    entry["plaintext"] = {"b64": base64.b64encode(bytes(primary["plaintext"])).decode("ascii"),
                          "status": primary["plaintext_status"]}
    entry["_pe_record"] = primary
    return entry


def _pe_copies(group):
    seen, copies = {tuple(sorted(_pe_location(group[0]).items()))}, []
    for record in group[1:]:
        location = _pe_location(record)
        marker = tuple(sorted(location.items()))
        if marker not in seen:
            seen.add(marker)
            copies.append(dict(location, form=record.get("form")))
    return copies


def _pe_order_key(entry):
    record = entry["_pe_record"]
    return (entry["_pe_base"], record["protocol"], record["key_fingerprint"],
            str(entry["key"].get("direction")), record["seq"], record.get("va") or 0)


def export_entries(records, meta=None):
    """The packets of *records*: deduplicated by identity (protocol, tag, seq), ordered by
    synthetic time base / protocol / key / direction / seq, numbered from 1, each with its
    ``time`` block. JSON-ready except the private ``_pe_*`` keys (stripped on write)."""
    meta = dict(meta or {})
    entries = [_pe_entry(group, meta) for group in _pe_group(list(records))]
    for entry in entries:
        entry["_pe_base"], entry["_pe_basis"] = _pe_base(entry["_pe_record"], meta)
    entries.sort(key=_pe_order_key)
    order_in_base = {}
    for number, entry in enumerate(entries, 1):
        order = order_in_base.get(entry["_pe_base"], 0)
        order_in_base[entry["_pe_base"]] = order + 1
        entry["n"] = number
        entry["order"] = {"base_order": order, "seq": entry["_pe_record"]["seq"]}
        entry["time"] = _pe_time(entry, order)
    return entries


def _pe_time(entry, order):
    stamp_us = int(round(entry["_pe_base"] * 1000000)) + order
    return {"key_birth": _pe_key_birth(entry["_pe_record"]), "packet_time": None,
            "timestamp_source": "synthetic", "synthetic_basis": entry["_pe_basis"],
            "synthetic_timestamp_us": stamp_us,
            "synthetic_timestamp_utc": utc(stamp_us / 1000000.0)}


def _pe_public(entry):
    return {name: value for name, value in entry.items() if not name.startswith("_pe_")}


# --------------------------------------------------------------------------- raw + index


def _pe_dir_refusal(out_dir):
    if os.path.exists(out_dir) and not os.path.isdir(out_dir):
        return "%s exists and is not a directory" % out_dir
    if not os.path.isdir(out_dir):
        return None
    clashes = sorted(name for name in os.listdir(out_dir)
                     if name == INDEX_NAME or _PE_EXPORT_FILE.match(name))
    if clashes:
        return "%s already holds export files (%s%s); refusing to overwrite" % (
            out_dir, ", ".join(clashes[:3]), ", ..." if len(clashes) > 3 else "")
    return None


def _pe_write_new(path, data):
    with open(path, "xb") as handle:
        handle.write(data)


def _pe_result(status, reason=None, **fields):
    result = {"status": status, "reason": reason}
    result.update(fields)
    return result


def _pe_index(entries, meta, files):
    return {"format": INDEX_FORMAT, "version": INDEX_VERSION, "note": NOTE,
            "capture": meta.get("capture"), "generated_by": meta.get("tool"),
            "time_reference": meta.get("time_reference"),
            "session_start": meta.get("session_start"),
            "timestamp_policy": "synthetic: key-birth wall time, else session start, else "
                                "epoch 0, plus order among packets sharing that base x 1 us",
            "counts": {"packets": len(entries), "files": len(files) + 1},
            "packets": [_pe_public(entry) for entry in entries]}


def write_raw_and_index(records, out_dir, meta=None, entries=None):
    """Write ``<n>.bin`` (plaintext), ``<n>.wire.bin`` (wire form, when known) and
    ``packets.json`` for the verified *records* into *out_dir* (created if missing).
    *entries*: ``export_entries(records, meta)`` when the caller already has them.

    Returns ``{"status": "written", "reason": None, "out_dir", "index", "packets", "files"}``
    or ``{"status": "refused", "reason": ...}`` -- when *out_dir* already holds export files
    (never overwritten) or a write fails; never raises for either.
    """
    meta = dict(meta or {})
    refusal = _pe_dir_refusal(out_dir)
    if refusal is not None:
        return _pe_result("refused", refusal)
    entries = export_entries(records, meta) if entries is None else entries
    files = []
    try:
        os.makedirs(out_dir, exist_ok=True)
        for entry in entries:
            files.extend(_pe_write_entry_files(entry, out_dir))
        index_path = os.path.join(out_dir, INDEX_NAME)
        index = _pe_index(entries, meta, files)
        _pe_write_new(index_path, (json.dumps(index, indent=2, sort_keys=True) + "\n").encode())
    except OSError as error:
        return _pe_result("refused", "write failed: %s" % error, files=files)
    return _pe_result("written", out_dir=out_dir, index=index_path, packets=len(entries),
                      files=files + [index_path])


def _pe_write_entry_files(entry, out_dir):
    record, written = entry["_pe_record"], []
    name = "%d.bin" % entry["n"]
    _pe_write_new(os.path.join(out_dir, name), bytes(record["plaintext"]))
    written.append(os.path.join(out_dir, name))
    entry["files"] = {"plaintext": name, "wire": None}
    if record.get("wire") is not None:
        wire_name = "%d.wire.bin" % entry["n"]
        _pe_write_new(os.path.join(out_dir, wire_name), bytes(record["wire"]))
        written.append(os.path.join(out_dir, wire_name))
        entry["files"]["wire"] = wire_name
    return written


# --------------------------------------------------------------------------- pcapng


def _pe_option(code, value):
    value = value.encode("utf-8") if isinstance(value, str) else bytes(value)
    return struct.pack("<HH", code, len(value)) + value + bytes(-len(value) % 4)


def _pe_options(*options):
    return b"".join(_pe_option(code, value) for code, value in options) + bytes(4)


def _pe_block(block_type, body):
    length = 12 + len(body)
    return struct.pack("<II", block_type, length) + body + struct.pack("<I", length)


def _pe_section_header(comment):
    body = struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)
    body += _pe_options((1, comment), (4, "MemDiver packet_export"))
    return _pe_block(0x0A0D0D0A, body)


def _pe_interface(name, description):
    body = struct.pack("<HHI", _PE_LINKTYPE_RAW, 0, 0)
    body += _pe_options((2, name), (3, description), (9, b"\x06"))
    return _pe_block(0x00000001, body)


def _pe_packet(interface, stamp_us, data, comment):
    body = struct.pack("<IIIII", interface, stamp_us >> 32, stamp_us & 0xFFFFFFFF,
                       len(data), len(data))
    body += data + bytes(-len(data) % 4) + _pe_options((1, comment))
    return _pe_block(0x00000006, body)


def _pe_checksum(data):
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(">%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def _pe_ipv4(source, destination, protocol, payload):
    header = bytearray(struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 0, 0x4000, 64,
                                   protocol, 0, bytes(source), bytes(destination)))
    header[10:12] = struct.pack(">H", _pe_checksum(bytes(header)))
    return bytes(header) + payload


def _pe_pseudo(source, destination, protocol, segment):
    return bytes(source) + bytes(destination) + struct.pack(">BBH", 0, protocol, len(segment))


def _pe_udp(source, destination, port, payload):
    segment = bytearray(struct.pack(">HHHH", port, port, 8 + len(payload), 0) + payload)
    checksum = _pe_checksum(_pe_pseudo(source, destination, 17, segment) + bytes(segment))
    segment[6:8] = struct.pack(">H", checksum or 0xFFFF)
    return _pe_ipv4(source, destination, 17, bytes(segment))


def _pe_tcp(endpoints, seq, ack, payload):
    (source, sport), (destination, dport) = endpoints
    segment = bytearray(struct.pack(">HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF,
                                    ack & 0xFFFFFFFF, 5 << 4, 0x18, 65535, 0, 0) + payload)
    segment[16:18] = struct.pack(">H", _pe_checksum(
        _pe_pseudo(source, destination, 6, segment) + bytes(segment)))
    return _pe_ipv4(source, destination, 6, bytes(segment))


_PE_SSH_CLIENT, _PE_SSH_SERVER = bytes([192, 0, 2, 1]), bytes([192, 0, 2, 2])
_PE_WG_A, _PE_WG_B = bytes([192, 0, 2, 11]), bytes([192, 0, 2, 12])
_PE_MAX_IP_PAYLOAD = 65535 - 20 - 20  # IPv4 total length minus IP and TCP/UDP-ish headers


SSH_SYNTHETIC_BANNER = b"SSH-2.0-MemDiver_synthetic\r\n"


class _PeSshStreams:
    """Synthetic TCP state: one connection per SSH session (client port 50000 + i), seq per
    direction from an invented ISN of 1, ack = the other direction's next seq. A new
    connection first carries :data:`SSH_SYNTHETIC_BANNER` client-to-server and back."""

    def __init__(self):
        self.ports, self.next_seq = {}, {}

    def segments(self, entry, payload):
        """``[(data, is_banner)]``: the connection's banners when it is new, then *payload*."""
        key = entry["key"]
        direction = key.get("direction")
        session = entry.get("session") or entry.get("pid")
        if direction not in ("c2s", "s2c"):  # unknown: a pseudo-session of its own per key
            session, direction = ("key", key["fingerprint"]), "c2s"
        out = []
        if session not in self.ports:
            self.ports[session] = 50000 + len(self.ports)
            out = [(self._segment(session, way, SSH_SYNTHETIC_BANNER), True)
                   for way in ("c2s", "s2c")]
        return out + [(self._segment(session, direction, payload), False)]

    def _segment(self, session, direction, payload):
        client, server = (_PE_SSH_CLIENT, self.ports[session]), (_PE_SSH_SERVER, 22)
        ends = (client, server) if direction == "c2s" else (server, client)
        back = "s2c" if direction == "c2s" else "c2s"
        seq = self.next_seq.get((session, direction), 1)
        ack = self.next_seq.get((session, back), 1)
        self.next_seq[(session, direction)] = seq + len(payload)
        return _pe_tcp(ends, seq, ack, payload)


def _pe_wg_endpoints(entry, order):
    direction = entry["key"].get("direction")
    if direction not in ("send", "recv"):
        index = entry.get("receiver_index")
        direction = "send" if order.setdefault(index, len(order)) % 2 == 0 else "recv"
    return (_PE_WG_A, _PE_WG_B) if direction == "send" else (_PE_WG_B, _PE_WG_A)


_PE_BANNER_COMMENT = ("synthetic SSH identification string, NOT from memory (lets the SSH "
                      "dissector parse the packets); synthetic framing; synthetic timestamp")


def _pe_comment(entry, framing):
    seq_name = "seq" if entry["protocol"] == "ssh" else "counter"
    return "%s; synthetic timestamp; key %s; %s %d; form %s; export packet %d" % (
        framing, entry["key"]["fingerprint"], seq_name, entry["_pe_record"]["seq"],
        entry.get("form"), entry["n"])


def _pe_pcap_packets(entries):
    """``(interfaces, packets, skipped, banners)``: interface names in first-use order,
    ``(interface_name, stamp_us, data, comment)`` per pcapng packet block, the WireGuard
    entries whose wire form is unknown or too long to frame, and how many blocks are
    synthetic SSH banners (comment :data:`_PE_BANNER_COMMENT`)."""
    interfaces, packets, skipped, banners = [], [], 0, 0
    streams, wg_order = _PeSshStreams(), {}

    def emit(name, entry, data, framing, comment=None):
        if name not in interfaces:
            interfaces.append(name)
        packets.append((name, entry["time"]["synthetic_timestamp_us"], data,
                        comment or _pe_comment(entry, framing)))

    for entry in entries:
        record = entry["_pe_record"]
        if record["protocol"] == "ssh":
            for data, banner in streams.segments(entry, bytes(record["plaintext"])):
                banners += banner
                emit("ssh-synthetic-tcp", entry, data,
                     "synthetic framing (IPv4/TCP); decrypted SSH binary packet, MAC omitted",
                     _PE_BANNER_COMMENT if banner else None)
            continue
        if record["plaintext"]:
            emit("wireguard-inner", entry, bytes(record["plaintext"]),
                 "decrypted inner IP packet (bytes from memory, no synthetic framing)")
        wire = record.get("wire")
        if wire is None or len(wire) > _PE_MAX_IP_PAYLOAD:
            skipped += 1
            continue
        source, destination = _pe_wg_endpoints(entry, wg_order)
        emit("wireguard-synthetic-udp", entry, _pe_udp(source, destination, 51820, bytes(wire)),
             "synthetic framing (IPv4/UDP); WireGuard transport message as on the wire")
    return interfaces, packets, skipped, banners


_PE_INTERFACE_DESCRIPTIONS = {
    "ssh-synthetic-tcp": "SSH binary packets (decrypted, MAC omitted) in synthetic IPv4/TCP",
    "wireguard-inner": "decrypted WireGuard inner IP packets, bytes from memory",
    "wireguard-synthetic-udp": "WireGuard transport messages in synthetic IPv4/UDP",
}


def write_pcapng(records, path, meta=None, entries=None):
    """Write the verified *records* as pcapng to *path* (:data:`PCAPNG_FRAMING` says what is
    synthetic); *entries*: ``export_entries(records, meta)`` when the caller already has them.
    Returns ``{"status": "written", "reason": None, "path", "entries" (packets), "blocks"
    (pcapng packet blocks, banners included), "synthetic_banners", "interfaces",
    "skipped"}`` or ``{"status": "refused", "reason": ...}`` -- when *path* exists (never
    overwritten) or the write fails; never raises for either."""
    if os.path.lexists(path):
        return _pe_result("refused", "%s exists; refusing to overwrite" % path)
    entries = export_entries(records, meta) if entries is None else entries
    interfaces, packets, skipped, banners = _pe_pcap_packets(entries)
    blob = [_pe_section_header(SHB_COMMENT)]
    blob += [_pe_interface(name, _PE_INTERFACE_DESCRIPTIONS[name]) for name in interfaces]
    blob += [_pe_packet(interfaces.index(name), stamp, data, comment)
             for name, stamp, data, comment in packets]
    try:
        _pe_write_new(path, b"".join(blob))
    except OSError as error:
        return _pe_result("refused", "write failed: %s" % error)
    return _pe_result("written", path=path, entries=len(entries), blocks=len(packets),
                      synthetic_banners=banners, interfaces=interfaces, skipped=skipped)

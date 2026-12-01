"""Decrypt the WireGuard transport packets of a pcap with a plugin's exported transport keys.

Used by the corpus gate (C-WG5, C-WGGO3): the keys come from ``wireguard.wg-transport.json`` /
``wireguard_go.wg-transport.json`` (written by ``--export keylog``), the packets from the capture's
wire pcap. Standard library pcap parsing plus ``cryptography``'s ChaCha20Poly1305; never prints or
returns key bytes (only ``sha256`` prefixes).

A type-4 message (``type, 3 reserved, receiver index u32 LE, counter u64 LE, ciphertext+tag``)
carries the RECEIVER's index: the receiver's ``recv_key`` (its ``local_index``) and the sender's
``send_key`` (its ``remote_index``) both open it. Nonce = 4 zero bytes || counter (LE).
"""
import base64
import collections
import struct

from tests._wg_go_corpus import sha256_prefix

PCAP_MAGIC = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">",
              b"\x4d\x3c\xb2\xa1": "<", b"\xa1\xb2\x3c\x4d": ">"}
LINKTYPE_ETHERNET = 1
ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_VLAN = 0x8100
IPPROTO_UDP = 17
WG_TRANSPORT = 4
WG_TRANSPORT_HEADER = 16


# A key's digest: the residency reports' sha256 prefix, so gate rows compare with either source.
fingerprint = sha256_prefix


def pcap_frames(path):
    """Yield the captured bytes of each frame of a classic (non-ng) Ethernet pcap."""
    with open(path, "rb") as handle:
        header = handle.read(24)
        order = PCAP_MAGIC.get(header[:4])
        if order is None:
            raise ValueError("%s: not a classic pcap (magic %s)" % (path, header[:4].hex()))
        linktype = struct.unpack(order + "I", header[20:24])[0]
        if linktype != LINKTYPE_ETHERNET:
            raise ValueError("%s: linktype %d, only Ethernet (1) is read" % (path, linktype))
        while True:
            record = handle.read(16)
            if len(record) < 16:
                return
            caplen = struct.unpack(order + "I", record[8:12])[0]
            yield handle.read(caplen)


def udp_payload(frame: bytes):
    """The UDP payload of an Ethernet/IPv4 frame (optionally VLAN-tagged), else None."""
    offset, ethertype = 14, struct.unpack_from(">H", frame, 12)[0] if len(frame) >= 14 else 0
    if ethertype == ETHERTYPE_VLAN and len(frame) >= 18:
        offset, ethertype = 18, struct.unpack_from(">H", frame, 16)[0]
    if ethertype != ETHERTYPE_IPV4 or len(frame) < offset + 20:
        return None
    ihl = (frame[offset] & 0x0F) * 4
    total = struct.unpack_from(">H", frame, offset + 2)[0]
    if frame[offset + 9] != IPPROTO_UDP:
        return None
    udp = offset + ihl
    end = min(len(frame), offset + total)
    return frame[udp + 8:end] if end >= udp + 8 else None


def keys_by_receiver(transport_doc: dict) -> dict:
    """``{receiver index: [(label, key)]}`` of every exported key (a key is exported only where
    that direction is ``proven``)."""
    out = collections.defaultdict(list)
    for pair in transport_doc["keypairs"]:
        for direction, index in (("recv", "local_index"), ("send", "remote_index")):
            if pair.get(direction + "_key") and pair.get(index) is not None:
                key = base64.b64decode(pair[direction + "_key"])
                out[int(pair[index])].append(("%s/%s" % (direction, fingerprint(key)), key))
    return out


def decrypt_transport(pcap_path, transport_doc: dict) -> dict:
    """``{"types": {msg type: n}, "transport": n, "decrypted": n, "by_receiver": {index: (packets,
    decrypted)}}``: every type-4 packet opened (ChaCha20-Poly1305 tag valid) by an exported key."""
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

    keys = {index: [(label, ChaCha20Poly1305(key)) for label, key in entries]
            for index, entries in keys_by_receiver(transport_doc).items()}
    types, by_receiver = collections.Counter(), collections.defaultdict(lambda: [0, 0])
    for frame in pcap_frames(pcap_path):
        payload = udp_payload(frame)
        if payload is None or len(payload) < 4:
            continue
        types[payload[0]] += 1
        if payload[0] != WG_TRANSPORT or len(payload) < WG_TRANSPORT_HEADER + 16:
            continue
        receiver, counter = struct.unpack_from("<IQ", payload, 4)
        nonce = bytes(4) + struct.pack("<Q", counter)
        tally = by_receiver[receiver]
        tally[0] += 1
        for _label, aead in keys.get(receiver, ()):
            try:
                aead.decrypt(nonce, payload[WG_TRANSPORT_HEADER:], None)
            except InvalidTag:
                continue
            tally[1] += 1
            break
    return {"types": dict(sorted(types.items())),
            "transport": sum(t[0] for t in by_receiver.values()),
            "decrypted": sum(t[1] for t in by_receiver.values()),
            "by_receiver": {k: tuple(v) for k, v in by_receiver.items()}}

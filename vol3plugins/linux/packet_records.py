"""Packet records: every packet a proven key authenticated, for export (``packet_export``).

Collected NEXT TO the ``residue_proof`` proofs, never instead of them, from the SAME match
generators (:meth:`ResidueSearch.mode_a_matches`, :meth:`ResidueSearch.pair_matches`,
``wireguard_matches``, mode P's hits), so a record and a proof can never disagree. A record
keeps what a proof computes and drops -- every match (not only the first), the tag, the
whole decrypted packet and, where the key allows it, the packet's wire form -- as a plain
dict:

``protocol`` (ssh / wireguard), ``mode`` (A / C / P / W), ``form``, ``key_fingerprint``
(:func:`key_fingerprint`: a record NEVER holds key bytes), ``va`` (``None`` for a window
read without one), ``phys`` / ``layer`` (``None``; a caller that knows them sets them),
``seq`` (SSH sequence number / WireGuard counter), ``tag`` (bytes) and ``tag_offset`` (from
the residue's first byte in memory), ``plaintext`` (SSH: the whole binary packet
``uint32 packet_length || padding_length || payload || padding``; WireGuard: the inner IP
packet without its zero padding, empty for a keepalive), ``plaintext_status`` (``in-memory``
when memory held it, ``decrypted`` when the key decrypted it), ``wire`` (the bytes as sent
-- SSH ``ciphertext || MAC`` / ``enc_len || ciphertext || tag``, WireGuard ``header ||
ciphertext || tag`` -- or ``None`` when only the MAC key is known, mode A) and the
protocol's lengths and header fields.

Not a ``secrets`` primitive: generated single-file plugins inline ``residue_proof`` to
PROVE, and do not carry this module. Module-level imports: standard library and siblings.
"""
import hashlib
import struct
from itertools import islice

from .secrets import residue_proof


def key_fingerprint(key):
    """The first 8 hex digits of SHA-256(*key*): names a key in an export, never reveals it."""
    return hashlib.sha256(bytes(key)).hexdigest()[:8]


def packet_record(protocol, mode, form, fingerprint, va, seq, tag, tag_offset, plaintext,
                  plaintext_status, wire, **fields):
    """One packet record (the layout is in the module doc)."""
    record = {"protocol": protocol, "mode": mode, "form": form, "key_fingerprint": fingerprint,
              "va": va, "phys": None, "layer": None, "seq": seq, "tag": bytes(tag),
              "tag_offset": tag_offset, "plaintext": bytes(plaintext),
              "plaintext_status": plaintext_status,
              "wire": None if wire is None else bytes(wire)}
    record.update(fields)
    return record


def _capped(matches, limit):
    """At most *limit* of *matches* (all for ``None``), consumed lazily."""
    return matches if limit is None else islice(matches, limit)


def _rec_ssh(mode, form, fingerprint, va, seq, packet, tag, status, wire, **fields):
    """An SSH record of the plaintext binary *packet* (``uint32 length || ...``)."""
    length, padding = struct.unpack(">IB", packet[:5])
    return packet_record("ssh", mode, form, fingerprint, va, seq, tag, len(packet), packet,
                         status, wire, packet_length=length, padding_length=padding,
                         payload_length=length - padding - 1, msg_type=packet[5], **fields)


def _rec_position(memory, va):
    """The blob offset of *va* in a bound ``Memory`` (``None`` outside every run)."""
    for index, start in enumerate(memory.starts):
        lo, hi = memory.span(index)
        if start <= va < start + hi - lo:
            return lo + va - start
    return None


# --------------------------------------------------------------------------- ssh A / C


def residue_records_a(search, key, limit=None):
    """Every mode-A packet of a bound ``ResidueSearch`` that MAC *key* authenticated, as
    packet records, at most *limit*. Uses (and fills) the search's per-target cache."""
    key = bytes(key)
    fingerprint = key_fingerprint(key)
    return [_rec_ssh("A", "plaintext", fingerprint, va, seq, packet, tag, "in-memory", None,
                     key_role="mac")
            for seq, va, packet, tag in _capped(search.mode_a_matches(key), limit)]


def residue_records_c(search, enc_key, mac_keys):
    """Every mode-C residue of AES *enc_key* whose tag one of *mac_keys* checks, as packet
    records (``key_fingerprint`` names the MAC key, ``enc_key_fingerprint`` the AES key),
    each residue once. Shares the search's cached residues with ``ResidueSearch.pair``."""
    enc_key = bytes(enc_key)
    enc_fingerprint, records, seen = key_fingerprint(enc_key), [], set()
    for seq, va, plaintext, tag, how, mac_key in search.pair_matches(
            enc_key, [bytes(mac_key) for mac_key in mac_keys]):
        if search.expired():
            break
        if (va, tag) in seen:
            continue
        seen.add((va, tag))
        position = _rec_position(search.memory, va)
        ciphertext = search.memory.blob[position:position + len(plaintext)]
        records.append(_rec_ssh("C", "ciphertext", key_fingerprint(mac_key), va, seq,
                                plaintext, tag, "decrypted", ciphertext + tag,
                                key_role="mac", enc_key_fingerprint=enc_fingerprint,
                                extra=dict(how)))
    return records


# --------------------------------------------------------------------------- ssh P


def _rec_sshcp(memory, tables, fingerprint, hit):
    """A record of one mode-P hit: the whole packet decrypted (wire form) or re-encrypted
    to its wire form (in-place)."""
    blob, position, seq, length = memory.blob, hit["position"], hit["seq"], hit["length"]
    end = position + 4 + length
    tag = blob[end:end + residue_proof.SSHCP_TAG_BYTES]
    stream = tables.payload_stream(seq, length)
    if hit["form"] == "wire":
        wire = blob[position:end] + tag
        packet = struct.pack(">I", length) + residue_proof.xor(blob[position + 4:end], stream)
        status = "decrypted"
    else:
        packet = blob[position:end]
        enc_len = struct.pack(">I", length ^ tables.length_pads[seq])
        wire = enc_len + residue_proof.xor(packet[4:], stream) + tag
        status = "in-memory"
    return _rec_ssh("P", hit["form"], fingerprint, hit["va"], seq, packet, tag, status, wire,
                    key_role="chacha20-poly1305")


def ssh_chacha_records(chacha, memory, key, deadline=None):
    """``residue_proof.ssh_chacha_search`` (same hits, same order) with every hit expanded
    to a packet record: the whole packet decrypted, its tag, its wire form."""
    hits, tables = residue_proof._ssh_chacha_hits(chacha, memory, key, deadline=deadline)
    fingerprint = key_fingerprint(key)
    return [_rec_sshcp(memory, tables, fingerprint, hit) for hit in hits]


# --------------------------------------------------------------------------- wireguard W


def _rec_wireguard(chacha, key, window, found, va):
    """A record of one proven data message (*found* from ``wireguard_prove_at``) at the
    start of *window*: the inner packet decrypted (ciphertext form) or the message
    re-encrypted to its wire form (plaintext form), the tag, the header fields."""
    length, start = found["encrypted_length"], residue_proof.WG_HEADER_BYTES
    nonce = bytes(4) + struct.pack("<Q", found["counter"])
    body = bytes(window[start:start + length])
    tag = bytes(window[start + length:start + length + residue_proof.WG_TAG_BYTES])
    converted = chacha.chacha20_xor(key, 1, nonce, body) if body else b""
    if found["form"] == "ciphertext":
        ciphertext, padded, status = body, converted, "decrypted"
    else:
        ciphertext, padded, status = converted, body, "in-memory"
    plaintext = padded[:found["ip_length"]]
    wire = bytes(window[:start]) + ciphertext + tag
    return packet_record("wireguard", "W", found["form"], key_fingerprint(key), va,
                         found["counter"], tag, start + length, plaintext, status, wire,
                         receiver_index=found["receiver_index"], encrypted_length=length,
                         padding_length=length - len(plaintext), ip_version=found["ip_version"],
                         ip_length=found["ip_length"], ip_protocol=found["ip_protocol"])


def wireguard_packet_record(chacha, key, window, receiver_index=None, va=None):
    """``residue_proof.wireguard_prove_at`` expanded to a packet record, or ``None`` when
    it proves nothing."""
    found = residue_proof.wireguard_prove_at(chacha, key, window, receiver_index)
    return None if found is None else _rec_wireguard(chacha, bytes(key), window, found, va)


def wireguard_records(chacha, memory, key, deadline=None, limit=None):
    """EVERY data message in a bound ``Memory`` that *key* authenticated at any header
    site (not only the first, as ``wireguard_search``), as packet records in memory order,
    at most *limit*; past *deadline* the records found so far are returned."""
    key = bytes(key)
    matches = residue_proof.wireguard_matches(chacha, memory, key, deadline=deadline)
    return [_rec_wireguard(chacha, key, window, found, memory.va(position))
            for position, window, found in _capped(matches, limit)]

"""Decrypt the WireGuard transport packets of a pcap with a plugin's exported transport keys.

Used by the corpus gate (C-WG5, C-WGGO3): the keys come from ``wireguard.wg-transport.json`` /
``wireguard_go.wg-transport.json`` (written by ``--export keylog``), the packets from the capture's
wire pcap. The decryption itself is the user-facing tool ``tools/wireguard/decrypt_pcap.py``
(one implementation); this module keeps the gate's interface on top of it and never prints or
returns key bytes (only ``sha256`` prefixes).

A type-4 message (``type, 3 reserved, receiver index u32 LE, counter u64 LE, ciphertext+tag``)
carries the RECEIVER's index: the receiver's ``recv_key`` (its ``local_index``) and the sender's
``send_key`` (its ``remote_index``) both open it. Nonce = 4 zero bytes || counter (LE).
"""
import collections
import importlib.util
import sys
from pathlib import Path

from tests._wg_go_corpus import sha256_prefix

TOOL_PATH = Path(__file__).resolve().parents[1] / "tools" / "wireguard" / "decrypt_pcap.py"
TOOL_MODULE = "memdiver_tools_wireguard_decrypt_pcap"


def load_tool():
    """The ``tools/wireguard/decrypt_pcap.py`` module (``tools/`` is not a package)."""
    if TOOL_MODULE not in sys.modules:
        spec = importlib.util.spec_from_file_location(TOOL_MODULE, TOOL_PATH)
        module = importlib.util.module_from_spec(spec)
        sys.modules[TOOL_MODULE] = module        # dataclasses resolve annotations via sys.modules
        spec.loader.exec_module(module)
    return sys.modules[TOOL_MODULE]


tool = load_tool()

# A key's digest: the residency reports' sha256 prefix, so gate rows compare with either source.
fingerprint = sha256_prefix


def pcap_frames(path):
    """Yield the captured bytes of each frame of a capture (pcap or pcapng)."""
    for frame in tool.read_capture(path):
        yield frame.data


def udp_payload(frame: bytes):
    """The UDP payload of an Ethernet/IPv4 frame (optionally VLAN-tagged), else None."""
    return tool.udp_payload(frame, tool.LINKTYPE_ETHERNET)


def keys_by_receiver(transport_doc: dict) -> dict:
    """``{receiver index: [(label, key)]}`` of every exported key (a key is exported only where
    that direction is ``proven``); the label carries the key's fingerprint, never the key."""
    out = collections.defaultdict(list)
    for index, keys in tool.keys_by_receiver(transport_doc).items():
        out[index].extend(("key/%s" % fingerprint(key), key) for key in keys)
    return out


def decrypt_transport(pcap_path, transport_doc: dict) -> dict:
    """``{"types": {msg type: n}, "transport": n, "decrypted": n, "by_receiver": {index: (packets,
    decrypted)}}``: every type-4 packet opened (ChaCha20-Poly1305 tag valid) by an exported key."""
    result = tool.decrypt_frames(tool.read_capture(pcap_path), tool.keys_by_receiver(transport_doc))
    return {"types": dict(sorted(result.message_types.items())),
            "transport": result.transport,
            "decrypted": result.decrypted,
            "by_receiver": {k: tuple(v) for k, v in result.by_receiver.items()}}

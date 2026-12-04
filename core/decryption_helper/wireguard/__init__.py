"""Decrypt the WireGuard transport packets of a wire capture with transport keys from memory.

Wireshark decrypts WireGuard transport data only when its key log holds the
ephemeral private key of the handshake. A finished handshake zeroes that key,
while the transport keys stay in memory. The MemDiver Volatility 3 plugins
``linux.wireguard`` and ``memdiver.wireguard_go`` export those keys. This
package opens the type-4 messages with them and returns the inner IP packets
with the timestamps of their wire packets; ``write_raw_pcap`` writes them to a
classic pcap (LINKTYPE_RAW) that Wireshark opens directly.

Modules: ``capture`` (pcap/pcapng input, UDP payloads, pcap output), ``keys``
(key exports), ``transport`` (decryption), ``report`` (counts and the
diagnosis when nothing opened). The command line surface is
``memdiver.cli._wireguard_decrypt_pcap``. Importing this package does not
import ``cryptography``.
"""

from __future__ import annotations

from .capture import (
    LINKTYPE_ETHERNET,
    LINKTYPE_LINUX_SLL,
    LINKTYPE_LINUX_SLL2,
    LINKTYPE_RAW,
    Frame,
    network_layer,
    read_capture,
    udp_payload,
    write_raw_pcap,
)
from .errors import InputError, KeyExportError
from .keys import keys_by_receiver, load_key_export
from .report import MESSAGE_NAMES, diagnosis, summary_lines
from .transport import (
    DecryptResult,
    decrypt_capture,
    decrypt_frames,
    inner_packet,
    inner_protocol,
    open_transport,
)

__all__ = [
    "LINKTYPE_ETHERNET", "LINKTYPE_LINUX_SLL", "LINKTYPE_LINUX_SLL2", "LINKTYPE_RAW",
    "MESSAGE_NAMES", "DecryptResult", "Frame", "InputError", "KeyExportError",
    "decrypt_capture", "decrypt_frames", "diagnosis", "inner_packet", "inner_protocol",
    "keys_by_receiver", "load_key_export", "network_layer", "open_transport",
    "read_capture", "summary_lines", "udp_payload", "write_raw_pcap",
]

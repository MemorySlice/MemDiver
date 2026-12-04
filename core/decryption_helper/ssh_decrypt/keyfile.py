"""Write the session-key file that ssh_session_keys.lua (Wireshark) reads.

The keys come from the memdiver.ssh.SSHKeys JSON export
(memory), never from a ground-truth sidecar. This converter reuses
the decrypter modules of this package unchanged: their TCP reassembly,
KEXINIT negotiation and key matching decide which exported key set belongs to
which connection and direction, and, for AES-CTR, which initial counter (IV)
opens the first encrypted packet (exported IV, rewound live OpenSSH counter,
or the known-plaintext IV recovery for Dropbear's bare AES keys). The pcap is
therefore an input here too: it is what ties a memory key to a connection.

The command line (``memdiver ssh keyfile``, the checkout script) is in
:mod:`memdiver.cli._ssh_keyfile`.

Key-file format (text, one line per direction per connection, mode 0600)::

    # memdiver-ssh-session-keys v1
    <client ip:port> <server ip:port> <c2s|s2c> <cipher> key=value ...

    keys present on a line:
      cookie=<32 hex>       client SSH_MSG_KEXINIT cookie (connection identity,
                            the same value Wireshark's SSH key log uses)
      mac=<name|->          negotiated MAC (- for an AEAD cipher)
      key=<hex>             AES-CTR: the cipher key
                            chacha20-poly1305@openssh.com: K_2, the payload
                            ("main") key = bytes 0..31 of the 64-byte key
      header_key=<64 hex>   chacha20-poly1305@openssh.com only: K_1, the
                            packet-length key = bytes 32..63
      iv=<32 hex>           AES-CTR only: the initial 128-bit counter
      pids=<pid,...>        every process that holds the key set (provenance)

IPv6 endpoints are written as [addr]:port. Lines starting with # are comments.
"""

from __future__ import annotations

from typing import Iterator, List, Optional

from .io import open_private
from .pcap import format_endpoint
from .session import DirectionResult, SshConnection, analyse_capture
from .wire import CHACHA

KEYFILE_MAGIC = "# memdiver-ssh-session-keys v1"
# The provenance comment is part of the v1 key-file text, kept byte-identical
# across the package move (it names the producer, not an import path).
KEYFILE_PROVENANCE = "# written by memdiver.core.decryption_helper.ssh_decrypt from a memdiver.ssh.SSHKeys JSON export"


def key_fields(cipher: str, result: DirectionResult) -> Optional[List[str]]:
    key = result.material.enc_key
    if cipher == CHACHA:
        return ["key=" + key[:32].hex(), "header_key=" + key[32:64].hex()]
    if result.iv is None:
        return None
    return ["key=" + key.hex(), "iv=" + result.iv.hex()]


def connection_lines(connection: SshConnection) -> Iterator[str]:
    cookie = connection.halves["c2s"].cookie
    for direction, result in connection.results.items():
        fields = key_fields(connection.negotiated.cipher[direction], result) if result.material else None
        if fields is None:
            continue
        pids = ",".join(str(pid) for pid in sorted(result.material.pids))
        yield " ".join([format_endpoint(connection.tcp.client), format_endpoint(connection.tcp.server),
                        direction, connection.negotiated.cipher[direction],
                        "cookie=" + (cookie.hex() if cookie else "-"),
                        "mac=" + (connection.negotiated.mac[direction] or "-")] + fields + ["pids=" + pids])


def build_keyfile(keys_json: str, pcap: str) -> List[str]:
    """Match the exported key sets to the capture (no packet decryption) and format them."""
    _, connections = analyse_capture(keys_json, pcap, decrypt=False)
    lines = [KEYFILE_MAGIC,
             KEYFILE_PROVENANCE,
             "# <client> <server> <direction> <cipher> cookie= mac= key= [header_key=|iv=] pids="]
    for connection in connections:
        lines.extend(connection_lines(connection))
    return lines


def save_keyfile(lines: List[str], out: str) -> int:
    """Write the key file lines to ``out`` (mode 0600); return the number of key lines."""
    with open_private(out) as handle:
        handle.write("\n".join(lines) + "\n")
    return sum(1 for line in lines if not line.startswith("#"))

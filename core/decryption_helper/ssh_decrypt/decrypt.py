"""Decrypt captured SSH sessions with the session keys memdiver.ssh exported.

Wireshark can decrypt an SSH session only from the shared secret K (for a
process that still holds a proven K, the Wireshark export of
``memdiver.ssh.SSHKeys`` writes its ``<cookie> SHARED_SECRET <K>`` key log),
and OpenSSH and Dropbear wipe K right after the key exchange. What stays in
memory is the derived session keys (cipher key, IV, MAC key per direction),
which ``memdiver.ssh.SSHKeys`` recovers. :func:`decrypt_capture` decrypts a
packet capture of the same machine directly with those keys, so it reads the
sessions Wireshark cannot. No plugin, oracle or validation gate reads a
capture.

Inputs
------
1. The JSON export of ``memdiver.ssh.SSHKeys`` with the unverified rows
   included: these are the rows that are not proven by a key-derivation
   oracle, such as OpenSSH's IV fields and Dropbear's bare AES keys. The
   decrypter verifies every key against the wire itself.

2. A classic libpcap capture (not pcapng; convert with
   ``editcap -F pcap <in.pcapng> <ssh_lo.pcap>``). Link types: Ethernet (1,
   also what tcpdump writes for Linux ``lo``), Linux cooked SLL (113) and
   SLL2 (276), raw IPv4/IPv6 (12, 14, 101, 228, 229).

The command line (``memdiver ssh decrypt-pcap``, the plugin invocation that
writes the JSON export, the checkout script) is documented in
:mod:`memdiver.cli._ssh_decrypt_pcap` and ``tools/ssh/README.md``. The
listing goes to the output file only. The command line prints a
per-connection summary (no key bytes) built from :mod:`.listing`.

Dependencies: the Python standard library and ``cryptography``.

What it does
------------
* Reassembles every TCP connection per direction (client = SYN sender,
  segments ordered by sequence number, retransmissions dropped), reads the
  identification lines and the cleartext binary packets up to the first
  ``SSH_MSG_NEWKEYS`` of each direction, parses both ``SSH_MSG_KEXINIT``
  messages and negotiates kex, cipher and MAC as RFC 4253 section 7.1 does.
  Strict KEX (``kex-strict-c/s-v00@openssh.com`` on both sides) resets the
  sequence numbers to 0 after NEWKEYS; otherwise they keep counting the
  cleartext packets.
* Tries every exported key set on the first encrypted packet of each
  direction and keeps the one that fits:

  - ``chacha20-poly1305@openssh.com``: the Poly1305 tag (OpenSSH
    PROTOCOL.chacha20poly1305; 64-byte key, main key = first half, header
    key = second half, nonce = 64-bit sequence number). Every tag is checked.
  - ``aes128/192/256-ctr`` with an exported IV and MAC key: the HMAC
    (``hmac-sha2-256``, ``hmac-sha2-512``, ``hmac-sha1`` and their
    ``-etm@openssh.com`` forms) over sequence number and packet. Every MAC
    is checked. The IV field of a privilege-separated OpenSSH ``sshd`` holds
    the live CTR counter, not the initial one (when sshd hands the session
    state to its post-auth child, ``cipher_get_keyiv()`` writes the current
    counter back into it). The endpoints' copies of a key set (same key and
    MAC key) are merged on load and every exported IV is tried. If none
    opens the first packet, each is rewound block by block (at most 4096
    blocks; only counters whose first block decrypts to a plausible packet
    start) until the first packet's MAC checks; the listing then says after
    which packet the counter was taken. An encrypt-then-MAC tag covers only
    the ciphertext, so with an ``-etm`` MAC every packet must also decrypt
    to a sound structure.
  - ``aesNNN-ctr`` with only a cipher key (Dropbear's libtomcrypt AES
    schedules: no IV, no MAC key, direction unknown): the initial CTR
    counter is recovered by known plaintext. The first encrypted packet of
    the client is ``SSH_MSG_SERVICE_REQUEST "ssh-userauth"``; the server's
    is ``SSH_MSG_SERVICE_ACCEPT "ssh-userauth"`` or ``SSH_MSG_EXT_INFO`` (first
    extension ``server-sig-algs``). For every padding/length
    guess, IV = AES-decrypt(K, C0 xor P0); a guess is accepted only if the
    second block then decrypts to the known continuation. The direction is
    then decrypted as one CTR stream. With an exported MAC key the MAC of
    every packet is checked. Without one each packet is checked for
    structure only (padding >= 4, block alignment, known message number):
    these packets are listed as ``mac:unchecked``.

* Writes a listing (mode 0600) with one header per connection and one line
  per decrypted packet (time, direction, sequence number, message, payload
  length, verification, a short decoded summary). Passwords in
  ``SSH_MSG_USERAUTH_REQUEST`` and keyboard-interactive responses are
  replaced by ``<password redacted, N bytes>``; key bytes are never printed.
* Reports a per-connection summary and the key sets that matched no
  connection. A key set of a known direction is tried on that direction only.

Limits
------
Decryption of a direction stops at a rekey (a second NEWKEYS: the next keys
are a different export), at a hole in the TCP stream, or at the first packet
whose tag, MAC or structure does not check. AES-GCM, umac and compression
are not implemented (compressed payloads are listed as they are).
"""

from __future__ import annotations

from typing import List, Tuple

from .keys import KeyMaterial
from .listing import write_listing
from .session import SshConnection, analyse_capture


def decrypt_capture(keys: str, pcap: str, out: str) -> Tuple[List[KeyMaterial], List[SshConnection]]:
    """Decrypt every SSH connection in ``pcap`` and write the listing (mode 0600) to ``out``.

    Returns the exported key sets and the analysed connections, for the summary.
    """
    materials, connections = analyse_capture(keys, pcap)
    write_listing(out, connections)
    return materials, connections

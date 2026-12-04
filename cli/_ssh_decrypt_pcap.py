"""``memdiver ssh decrypt-pcap``: run the SSH decrypter and print its console summary.

The decrypter is :mod:`memdiver.core.decryption_helper.ssh_decrypt.decrypt`
(what it decrypts, how it verifies, its limits). This module is its command
line surface: the console summary, and ``main()`` of the checkout script
``tools/ssh/decrypt_ssh_session_keys.py``.

Inputs
------
1. The JSON export of the plugin (``--export-unverified`` adds the rows that
   are not proven by a key-derivation oracle, such as OpenSSH's IV fields and
   Dropbear's bare AES keys; the decrypter verifies every key against the
   wire itself)::

       vol -p <plugin-dir> -s <symbols-dir> -f <memory.lime> -o <outdir> \\
           memdiver.ssh.SSHKeys --export json --export-unverified
       # -> <outdir>/ssh_keys.json

2. A classic libpcap capture (not pcapng; convert with
   ``editcap -F pcap <in.pcapng> <ssh_lo.pcap>``).

Usage
-----
::

    memdiver ssh decrypt-pcap <ssh_keys.json> <ssh_lo.pcap> --out <listing.txt>

``tools/ssh/decrypt_ssh_session_keys.py`` in a checkout takes the same
arguments. The listing goes to ``--out`` only; the console gets a
per-connection summary (no key bytes). A pcapng file or a file that is not a
capture exits with status 1 and the reason on stderr. See
``tools/ssh/README.md``.
"""

from __future__ import annotations

from typing import List, Optional

from memdiver.core.decryption_helper.ssh_decrypt.decrypt import decrypt_capture
from memdiver.core.decryption_helper.ssh_decrypt.keys import KeyMaterial
from memdiver.core.decryption_helper.ssh_decrypt.listing import (
    SUMMARY_HEADER,
    SUMMARY_ROW,
    summary_lines,
    totals_line,
    unused_key_set_lines,
)
from memdiver.core.decryption_helper.ssh_decrypt.session import SshConnection
from memdiver.core.service_errors import CapabilityError

from ._ssh_decrypt_args import DECRYPT_DESCRIPTION as DESCRIPTION
from ._ssh_decrypt_args import add_decrypt_arguments as add_arguments
from ._ssh_decrypt_args import run_main


def print_summary(connections: List[SshConnection], materials: List[KeyMaterial], out: str) -> None:
    print(SUMMARY_ROW % SUMMARY_HEADER)
    for connection in connections:
        print("\n".join(summary_lines(connection)))
    print(totals_line(connections))
    print("\n".join(unused_key_set_lines(materials)))
    print("Listing (mode 0600): %s" % out)


def decrypt_pcap(keys: str, pcap: str, out: str) -> int:
    """Decrypt every SSH connection in ``pcap``, write the listing, print the summary."""
    try:
        materials, connections = decrypt_capture(keys, pcap, out)
    except CapabilityError as error:  # e.g. a pcapng capture: the message, exit status 1
        raise SystemExit(error.message) from error
    print_summary(connections, materials, out)
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    return run_main(DESCRIPTION, add_arguments, decrypt_pcap, argv)

"""``memdiver ssh keyfile``: write the key file that ssh_session_keys.lua (Wireshark) reads.

The key file is built by :mod:`memdiver.core.decryption_helper.ssh_decrypt.keyfile`
(key matching and the key-file format). This module is its command line
surface: the console line, and ``main()`` of the checkout script
``tools/ssh/ssh_keyfile_from_memdiver.py``.

Usage::

    memdiver ssh keyfile <ssh_keys.json> <ssh_lo.pcap> --out <ssh_session_keys.txt>

``ssh_keys.json`` is the plugin's ``--export json --export-unverified``
output. ``tools/ssh/ssh_keyfile_from_memdiver.py`` in a checkout takes the
same arguments. See ``tools/ssh/README.md``.
"""

from __future__ import annotations

from typing import List, Optional

from memdiver.core.decryption_helper.ssh_decrypt.keyfile import build_keyfile, save_keyfile
from memdiver.core.service_errors import CapabilityError

from ._ssh_decrypt_args import KEYFILE_DESCRIPTION as DESCRIPTION
from ._ssh_decrypt_args import add_keyfile_arguments as add_arguments
from ._ssh_decrypt_args import run_main


def write_keyfile(keys: str, pcap: str, out: str) -> int:
    """Write the key file (mode 0600) and print how many key lines it holds."""
    try:
        lines = build_keyfile(keys, pcap)
    except CapabilityError as error:  # e.g. a pcapng capture: the message, exit status 1
        raise SystemExit(error.message) from error
    entries = save_keyfile(lines, out)
    print("wrote %d key lines (one per direction per connection) to %s (mode 0600)" % (entries, out))
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    return run_main(DESCRIPTION, add_arguments, write_keyfile, argv)

"""The arguments of ``memdiver ssh decrypt-pcap`` and ``memdiver ssh keyfile``.

Shared by the ``memdiver ssh`` parser (``cli/ssh.py``) and the standalone
entry points of the ``tools/ssh/`` scripts (``_ssh_decrypt_pcap.main`` and
``_ssh_keyfile.main``). Standard library only: ``memdiver`` builds its parser
from this module for every command, so it must not import ``cryptography``
or the decrypter (:mod:`memdiver.core.decryption_helper.ssh_decrypt`).
"""

from __future__ import annotations

import argparse
from typing import Callable, List, Optional

DECRYPT_DESCRIPTION = "Decrypt SSH sessions in a pcap with session keys exported by memdiver.ssh.SSHKeys."
KEYFILE_DESCRIPTION = "Write the session-key file that ssh_session_keys.lua (Wireshark) reads."
DECRYPT_KEYS_HELP = "ssh_keys.json from memdiver.ssh.SSHKeys --export json"
KEYFILE_KEYS_HELP = "ssh_keys.json from memdiver.ssh.SSHKeys --export json --export-unverified"
DECRYPT_OUT_HELP = "plaintext listing to write (mode 0600)"
KEYFILE_OUT_HELP = "key file to write (mode 0600)"

#: ``action(keys, pcap, out)`` returns the exit code.
IoAction = Callable[[str, str, str], int]


def add_io_arguments(parser: argparse.ArgumentParser, keys_help: str, out_help: str) -> None:
    """Add the ``keys`` and ``pcap`` inputs and the required ``--out``."""
    parser.add_argument("keys", help=keys_help)
    parser.add_argument("pcap", help="classic libpcap capture of the SSH traffic")
    parser.add_argument("--out", required=True, help=out_help)


def add_decrypt_arguments(parser: argparse.ArgumentParser) -> None:
    add_io_arguments(parser, DECRYPT_KEYS_HELP, DECRYPT_OUT_HELP)


def add_keyfile_arguments(parser: argparse.ArgumentParser) -> None:
    add_io_arguments(parser, KEYFILE_KEYS_HELP, KEYFILE_OUT_HELP)


def run_main(description: str, add_arguments: Callable[[argparse.ArgumentParser], None],
             action: IoAction, argv: Optional[List[str]] = None) -> int:
    """Parse ``argv`` for a standalone script and run ``action(keys, pcap, out)``."""
    parser = argparse.ArgumentParser(description=description)
    add_arguments(parser)
    args = parser.parse_args(argv)
    return action(args.keys, args.pcap, args.out)

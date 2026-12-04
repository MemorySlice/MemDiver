"""The arguments of ``memdiver wireguard decrypt-pcap``.

Shared by the ``memdiver wireguard`` parser (``cli/wireguard.py``) and the
standalone ``main()`` of ``tools/wireguard/decrypt_pcap.py``
(``_wireguard_decrypt_pcap.main``). Standard library only: ``memdiver``
builds its parser from this module for every command, so it must not import
``cryptography`` or the decrypter
(:mod:`memdiver.core.decryption_helper.wireguard`).
"""

from __future__ import annotations

import argparse

DESCRIPTION = ("Decrypt WireGuard transport packets of a wire capture with the transport "
               "keys exported by MemDiver's linux.wireguard or memdiver.wireguard_go plugin.")
EPILOG = ("Prints counts only, never key bytes. Exit status: 0 decrypted, 1 nothing "
          "decrypted, 2 bad input.")
KEY_EXPORT_REMEDY = "pass the *.wg-transport.json written by --export keylog"


def add_decrypt_arguments(parser: argparse.ArgumentParser) -> None:
    """Add the ``capture`` and ``key_export`` inputs and the required ``-o/--output``."""
    parser.add_argument("capture", help="wire capture of the WireGuard underlay (pcap or pcapng)")
    parser.add_argument("key_export", help="*.wg-transport.json from --export keylog, or "
                                           "wireguard_go.json from --export json")
    parser.add_argument("-o", "--output", required=True,
                        help="pcap to write the decrypted inner IP packets to")


def build_standalone_parser() -> argparse.ArgumentParser:
    """The parser of the checkout script ``tools/wireguard/decrypt_pcap.py``."""
    parser = argparse.ArgumentParser(description=DESCRIPTION, epilog=EPILOG)
    add_decrypt_arguments(parser)
    return parser

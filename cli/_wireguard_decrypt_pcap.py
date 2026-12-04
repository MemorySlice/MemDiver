"""``memdiver wireguard decrypt-pcap``: run the WireGuard decrypter and print its counts.

The decrypter is :mod:`memdiver.core.decryption_helper.wireguard` (inputs,
method, limits). This module is its command line surface: the console
output, the error wording, the exit status, and ``main()`` of the checkout
script ``tools/wireguard/decrypt_pcap.py``.

Usage::

    memdiver wireguard decrypt-pcap WIRE_CAPTURE KEY_EXPORT -o DECRYPTED_PCAP

KEY_EXPORT is ``wireguard.wg-transport.json`` (``linux.wireguard --export
keylog``), ``wireguard_go.wg-transport.json`` (``memdiver.wireguard_go
--export keylog``) or ``wireguard_go.json`` (``memdiver.wireguard_go
--export json``). Prints counts only, never key bytes. Exit status: 0 =
packets decrypted, 1 = no transport packet decrypted, 2 = bad input. See
``tools/wireguard/README.md``.
"""

from __future__ import annotations

import sys
from typing import List, Optional

from memdiver.core.decryption_helper.wireguard import (
    InputError,
    KeyExportError,
    decrypt_capture,
    diagnosis,
    summary_lines,
    write_raw_pcap,
)
from memdiver.core.decryption_helper.wireguard.errors import NOT_A_KEY_EXPORT, NOT_JSON

from ._wireguard_decrypt_args import KEY_EXPORT_REMEDY, build_standalone_parser

EXIT_DECRYPTED, EXIT_NOTHING_DECRYPTED, EXIT_BAD_INPUT = 0, 1, 2

_KEY_EXPORT_MESSAGES = {
    NOT_JSON: "%s: not JSON; " + KEY_EXPORT_REMEDY,
    NOT_A_KEY_EXPORT: "%s: not a MemDiver WireGuard key export; " + KEY_EXPORT_REMEDY,
}


def input_error_message(error: Exception) -> str:
    """The console wording of an unusable input: the core message plus this surface's remedy."""
    if isinstance(error, KeyExportError) and error.code in _KEY_EXPORT_MESSAGES:
        return _KEY_EXPORT_MESSAGES[error.code] % error.path
    return str(error)


def decrypt_pcap(capture: str, key_export: str, output: str) -> int:
    """Decrypt ``capture`` with ``key_export``, write ``output``, print the counts."""
    try:
        keys, result = decrypt_capture(capture, key_export)
    except (InputError, OSError) as error:
        print("error: %s" % input_error_message(error), file=sys.stderr)
        return EXIT_BAD_INPUT
    write_raw_pcap(output, result.packets)
    print("\n".join(summary_lines(result)))
    print("wrote %d decrypted packet(s) to %s" % (len(result.packets), output))
    problem = diagnosis(result, keys)
    if problem:
        print("error: %s" % problem, file=sys.stderr)
        return EXIT_NOTHING_DECRYPTED
    return EXIT_DECRYPTED


def main(argv: Optional[List[str]] = None) -> int:
    """Entry point of ``tools/wireguard/decrypt_pcap.py``: same arguments, same output."""
    args = build_standalone_parser().parse_args(argv)
    return decrypt_pcap(args.capture, args.key_export, args.output)
